using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Threading.Channels;
using Arcwarden.Core;

namespace Arcwarden;

internal static partial class BrowserBridge
{
    private const int MaxMessage = 64 * 1024;
    // Each browser profile can open an SDK port and a legacy port separately.
    private const int MaxConnections = 8;

    private static string PipeName(BrowserFamily family)
    {
        using var user = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        var name = $"Arcwarden.Browser.{family}.v2.{user.User!.Value}.{process.SessionId}";
        return AppStorage.PackageFamilyName is { } package ? $"{name}.{package}" : name;
    }

    public static bool TryRunNativeHost(string[] args)
    {
        if (args.Length == 0) return false;
        BrowserFamily family;
        if (args[0].StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase))
        {
            if (args[0] is not (ChromeOrigin or EdgeOrigin)) return true;
            family = BrowserFamily.Chromium;
        }
        else if (args.Length >= 2 && args[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            if (args.Length != 2 || !StringComparer.OrdinalIgnoreCase.Equals(args[0], Firefox.ManifestPath)
                || args[1] != FirefoxExtension) return true;
            family = BrowserFamily.Firefox;
        }
        else return false;

        if (Read(Target(family)) == BrowserRegistration.On)
            try { RelayAsync(family, BrowserHelloWindow.ParseParent(args)).GetAwaiter().GetResult(); }
            catch (Exception error) when (error is IOException or OperationCanceledException or TimeoutException or UnauthorizedAccessException) { }
        return true;
    }

    private static async Task RelayAsync(BrowserFamily family, nint parent)
    {
        using var pipe = new NamedPipeClientStream(".", PipeName(family), PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(1500).ConfigureAwait(false);
        var owner = new byte[sizeof(long)];
        BinaryPrimitives.WriteInt64LittleEndian(owner, parent.ToInt64());
        await pipe.WriteAsync(owner).ConfigureAwait(false);
        using var input = Console.OpenStandardInput();
        using var output = Console.OpenStandardOutput();
        using var stop = new CancellationTokenSource();
        await WriteFrameAsync(output, """{"command":"connected"}"""u8.ToArray(), stop.Token).ConfigureAwait(false);
        var requests = ForwardAsync(input, pipe, stop.Token);
        var replies = ForwardAsync(pipe, output, stop.Token);
        try { await (await Task.WhenAny(requests, replies).ConfigureAwait(false)).ConfigureAwait(false); }
        finally
        {
            stop.Cancel();
            // Inherited browser stdin may still be blocked in a synchronous
            // Windows read. Exit the proxy as soon as either peer closes.
            _ = Task.WhenAll(requests, replies).ContinueWith(task => _ = task.Exception,
                CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
        }
    }

    private static async Task ForwardAsync(Stream from, Stream to, CancellationToken cancellation)
    {
        while (await ReadFrameAsync(from, cancellation).ConfigureAwait(false) is { } body)
            await WriteFrameAsync(to, body, cancellation).ConfigureAwait(false);
    }

    public static Task ListenAsync(BrowserFamily family,
        Func<nint, Func<Func<byte[]?>, CancellationToken, Task>, BrowserUnlockConnection> connect,
        CancellationToken cancellation) =>
        Task.WhenAll(Enumerable.Range(0, MaxConnections).Select(_ => ListenOnPipeAsync(PipeName(family), connect, cancellation)));

    private static async Task ListenOnPipeAsync(string name,
        Func<nint, Func<Func<byte[]?>, CancellationToken, Task>, BrowserUnlockConnection> connect,
        CancellationToken cancellation)
    {
        while (!cancellation.IsCancellationRequested)
        {
            try
            {
                await using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, MaxConnections,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
                var owner = new byte[sizeof(long)];
                using (var hello = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
                {
                    hello.CancelAfter(TimeSpan.FromSeconds(3));
                    await pipe.ReadExactlyAsync(owner, hello.Token).ConfigureAwait(false);
                }
                using var connection = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                var connectionToken = connection.Token;
                var writeGate = new SemaphoreSlim(1, 1);
                var closed = 0;
                Task PushFrameAsync(Func<byte[]?> buildFrame, CancellationToken token) =>
                    WriteSerializedFrameAsync(pipe, writeGate, () => Volatile.Read(ref closed) != 0, buildFrame, connectionToken, token);
                using var protocol = connect((nint)BinaryPrimitives.ReadInt64LittleEndian(owner), PushFrameAsync);
                try
                {
                    await RunConnectionAsync(pipe, writeGate, () => Volatile.Read(ref closed) != 0, protocol, connection).ConfigureAwait(false);
                }
                finally
                {
                    connection.Cancel();
                    protocol.Dispose();
                    Volatile.Write(ref closed, 1);
                    await writeGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                    writeGate.Release();
                    writeGate.Dispose();
                }
            }
            catch (Exception error) when (error is IOException or OperationCanceledException or UnauthorizedAccessException
                or JsonException or FormatException or CryptographicException or InvalidOperationException or BitwardenException
                or ArgumentException)
            {
                if (!cancellation.IsCancellationRequested)
                    await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private static async Task RunConnectionAsync(Stream pipe, SemaphoreSlim writeGate, Func<bool> isClosed,
        BrowserUnlockConnection protocol, CancellationTokenSource connection)
    {
        // Continue reading while the UI waits for approval, so browser exit
        // cancels that request. Only one request touches the channel at a time.
        var pending = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(8) { SingleReader = true, SingleWriter = true });
        var reader = ReadRequestsAsync(pipe, pending.Writer, connection.Token);
        var writer = ReplyToRequestsAsync(pipe, writeGate, isClosed, protocol, pending.Reader, connection.Token);
        await Task.WhenAny(reader, writer).ConfigureAwait(false);
        connection.Cancel();
        await Task.WhenAll(reader, writer).ConfigureAwait(false);
    }

    private static async Task ReadRequestsAsync(Stream pipe, ChannelWriter<byte[]> pending, CancellationToken cancellation)
    {
        while (await ReadFrameAsync(pipe, cancellation, boundFrame: true).ConfigureAwait(false) is { } request)
            if (!pending.TryWrite(request)) throw new InvalidDataException("Too many queued browser messages.");
    }

    private static async Task ReplyToRequestsAsync(Stream pipe, SemaphoreSlim writeGate, Func<bool> isClosed,
        BrowserUnlockConnection protocol, ChannelReader<byte[]> pending, CancellationToken cancellation)
    {
        await foreach (var request in pending.ReadAllAsync(cancellation).ConfigureAwait(false))
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(60));
            var reply = await protocol.ReplyAsync(request, deadline.Token).ConfigureAwait(false);
            if (reply is not null)
                await WriteSerializedFrameAsync(pipe, writeGate, isClosed, () => reply, cancellation, deadline.Token).ConfigureAwait(false);
        }
    }

    private static async Task WriteSerializedFrameAsync(Stream pipe, SemaphoreSlim writeGate, Func<bool> isClosed,
        Func<byte[]?> buildFrame, CancellationToken connectionToken, CancellationToken callerToken)
    {
        if (isClosed()) return;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(connectionToken, callerToken);
        var token = linked.Token;
        try { await writeGate.WaitAsync(token).ConfigureAwait(false); }
        catch (ObjectDisposedException) { return; }
        try
        {
            if (isClosed()) return;
            token.ThrowIfCancellationRequested();
            if (buildFrame() is { } frame)
                await WriteFrameAsync(pipe, frame, token).ConfigureAwait(false);
        }
        finally
        {
            try { writeGate.Release(); }
            catch (ObjectDisposedException) { }
        }
    }

    private static async Task<byte[]?> ReadFrameAsync(Stream input, CancellationToken cancellation, bool boundFrame = false)
    {
        var header = new byte[4];
        if (await input.ReadAsync(header.AsMemory(0, 1), cancellation).ConfigureAwait(false) == 0) return null;
        using var deadline = boundFrame ? CancellationTokenSource.CreateLinkedTokenSource(cancellation) : null;
        deadline?.CancelAfter(TimeSpan.FromSeconds(10));
        var token = deadline?.Token ?? cancellation;
        await input.ReadExactlyAsync(header.AsMemory(1), token).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > MaxMessage) throw new InvalidDataException();
        var body = new byte[length];
        await input.ReadExactlyAsync(body, token).ConfigureAwait(false);
        return body;
    }

    private static async Task WriteFrameAsync(Stream output, byte[] body, CancellationToken cancellation)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await output.WriteAsync(header, cancellation).ConfigureAwait(false);
        await output.WriteAsync(body, cancellation).ConfigureAwait(false);
        await output.FlushAsync(cancellation).ConfigureAwait(false);
    }
}
