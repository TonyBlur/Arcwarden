using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading.Channels;
using Arcwarden.Core;
using Microsoft.Win32.SafeHandles;

namespace Arcwarden;

internal sealed partial class WindowsSshAgent : IDisposable
{
    private const int Connections = 4;
    private const uint PipeAccessDuplex = 3;
    private const uint FirstPipeInstance = 0x00080000;
    private const uint Overlapped = 0x40000000;
    private const uint RejectRemoteClients = 8;
    private const int TokenLogonSid = 28;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly NamedPipeServerStream[] _pipes;
    private readonly Task _listeners;
    private int _disposed;

    internal WindowsSshAgent(Func<string, SshAgentProtocol> connect, string pipeName = "openssh-ssh-agent")
    {
        var logon = GetLogonSid();
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(logon, PipeAccessRights.FullControl, AccessControlType.Allow));
        var descriptor = security.GetSecurityDescriptorBinaryForm();

        var pipes = new List<NamedPipeServerStream>(Connections);
        try
        {
            for (var index = 0; index < Connections; index++)
                pipes.Add(CreatePipe(pipeName, descriptor, first: index == 0));
            _pipes = pipes.ToArray();
            _listeners = Task.WhenAll(_pipes.Select(pipe => ListenAsync(pipe, connect, _lifetime.Token)));
        }
        catch
        {
            foreach (var pipe in pipes) pipe.Dispose();
            _lifetime.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        // Close server pipe handles synchronously so rapid SSH Agent toggle/restart
        // does not collide with FILE_FLAG_FIRST_PIPE_INSTANCE (ERROR_ACCESS_DENIED).
        foreach (var pipe in _pipes)
        {
            try { pipe.Dispose(); }
            catch (Exception error) when (error is IOException or ObjectDisposedException or InvalidOperationException) { }
        }
        _ = _listeners.ContinueWith(listener =>
        {
            _ = listener.Exception;
            _lifetime.Dispose();
        }, TaskScheduler.Default);
    }

    private static async Task ListenAsync(NamedPipeServerStream pipe, Func<string, SshAgentProtocol> connect, CancellationToken token)
    {
        using (pipe)
        {
            while (!token.IsCancellationRequested)
            {
                var connected = false;
                try
                {
                    await pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
                    connected = true;
                    if (GetClientName(pipe) is { } name)
                        await RunConnectionAsync(pipe, connect(name), token).ConfigureAwait(false);
                }
                catch (Exception error) when (error is IOException or OperationCanceledException or UnauthorizedAccessException or ObjectDisposedException)
                {
                    if (error is ObjectDisposedException) break;
                }
                finally
                {
                    if (connected)
                    {
                        try { pipe.Disconnect(); }
                        catch (Exception error) when (error is IOException or InvalidOperationException or ObjectDisposedException) { }
                    }
                }
            }
        }
    }

    private static async Task RunConnectionAsync(Stream pipe, SshAgentProtocol protocol, CancellationToken token)
    {
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(token);
        var pending = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(2) { SingleReader = true, SingleWriter = true });
        var reader = ReadRequestsAsync(pipe, pending.Writer, connection.Token);
        var writer = WriteRepliesAsync(pipe, protocol, pending.Reader, connection.Token);
        await Task.WhenAny(reader, writer).ConfigureAwait(false);
        connection.Cancel();
        await Task.WhenAll(reader, writer).ConfigureAwait(false);
    }

    private static async Task ReadRequestsAsync(Stream pipe, ChannelWriter<byte[]> pending, CancellationToken token)
    {
        var header = new byte[4];
        while (!token.IsCancellationRequested)
        {
            using var read = CancellationTokenSource.CreateLinkedTokenSource(token);
            read.CancelAfter(TimeSpan.FromMinutes(2));
            if (await pipe.ReadAsync(header.AsMemory(0, 1), read.Token).ConfigureAwait(false) == 0) return;
            read.CancelAfter(TimeSpan.FromSeconds(10));
            await pipe.ReadExactlyAsync(header.AsMemory(1), read.Token).ConfigureAwait(false);
            var size = BinaryPrimitives.ReadUInt32BigEndian(header);
            if (size is 0 or > SshAgentProtocol.MaxMessageSize) throw new InvalidDataException("Invalid SSH agent message size.");
            var data = new byte[size];
            await pipe.ReadExactlyAsync(data, read.Token).ConfigureAwait(false);
            if (!pending.TryWrite(data)) throw new InvalidDataException("Too many pending SSH agent requests.");
        }
    }

    private static async Task WriteRepliesAsync(Stream pipe, SshAgentProtocol protocol, ChannelReader<byte[]> requests, CancellationToken token)
    {
        var header = new byte[4];
        await foreach (var request in requests.ReadAllAsync(token).ConfigureAwait(false))
        {
            using var exchange = CancellationTokenSource.CreateLinkedTokenSource(token);
            exchange.CancelAfter(TimeSpan.FromSeconds(45));
            var reply = await protocol.ReplyAsync(request, exchange.Token).ConfigureAwait(false);
            BinaryPrimitives.WriteUInt32BigEndian(header, (uint)reply.Length);
            await pipe.WriteAsync(header, exchange.Token).ConfigureAwait(false);
            await pipe.WriteAsync(reply, exchange.Token).ConfigureAwait(false);
        }
    }

    private static string? GetClientName(NamedPipeServerStream pipe)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var id) || id is 0 or > int.MaxValue) return null;
        try
        {
            using var process = Process.GetProcessById((int)id);
            return process.ProcessName;
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or Win32Exception) { return null; }
    }

    private static unsafe SecurityIdentifier GetLogonSid()
    {
        using var identity = WindowsIdentity.GetCurrent();
        // WindowsIdentity.Groups omits the logon SID. TokenLogonSid returns one
        // TOKEN_GROUPS entry followed by the SID to which it points.
        const int capacity = 128;
        var buffer = stackalloc byte[capacity];
        if (!GetTokenInformation(identity.AccessToken, TokenLogonSid, buffer, capacity, out _))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        var groups = (TokenLogonGroup*)buffer;
        if (groups->Count != 1 || groups->Sid == 0)
            throw new InvalidOperationException("The Windows logon SID is unavailable.");
        return new SecurityIdentifier(groups->Sid);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenLogonGroup
    {
        internal uint Count;
        internal nint Sid;
        internal uint Attributes;
    }

    private static unsafe NamedPipeServerStream CreatePipe(string name, byte[] descriptor, bool first)
    {
        fixed (byte* pointer = descriptor)
        {
            var security = new SecurityAttributes
            {
                Length = (uint)sizeof(SecurityAttributes),
                Descriptor = pointer,
            };
            var handle = CreateNamedPipe(@"\\.\pipe\" + name, PipeAccessDuplex | Overlapped | (first ? FirstPipeInstance : 0),
                RejectRemoteClients, Connections, 4096, 4096, 0, &security);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try { return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle); }
            catch { handle.Dispose(); throw; }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct SecurityAttributes
    {
        internal uint Length;
        internal byte* Descriptor;
        internal int Inherit;
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass, byte* buffer,
        int capacity, out uint size);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static unsafe partial SafePipeHandle CreateNamedPipe(string name, uint openMode, uint pipeMode, uint maxInstances,
        uint outputBuffer, uint inputBuffer, uint defaultTimeout, SecurityAttributes* security);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);
}
