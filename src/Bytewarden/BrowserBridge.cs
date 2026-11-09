using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Bytewarden.Core;
using Microsoft.Win32;

namespace Bytewarden;

internal enum BrowserRegistration { Off, On, Conflict, Unavailable }

internal static class BrowserBridge
{
    private const int MaxMessage = 64 * 1024;
    // Each browser profile can open an SDK port and a legacy port separately.
    private const int MaxConnections = 8;
    private const string ChromeOrigin = "chrome-extension://nngceckbapebfimnlniiiahkandclblb/";
    private const string EdgeOrigin = "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/";
    private const string HostName = "com.8bit.bitwarden";
    private static readonly string[] RegistryPaths =
    [
        $@"Software\Google\Chrome\NativeMessagingHosts\{HostName}",
        $@"Software\Microsoft\Edge\NativeMessagingHosts\{HostName}",
    ];
    private static readonly string ManifestPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bytewarden", "browser-host.json");

    public static BrowserRegistration Read()
    {
        try
        {
            var owned = 0;
            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            using var user32 = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry32);
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var machine32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
            foreach (var path in RegistryPaths)
            {
                var target = RegisteredPath(user, path);
                if (target is not null && !StringComparer.OrdinalIgnoreCase.Equals(target, ManifestPath))
                    return BrowserRegistration.Conflict;
                if (RegisteredPath(user32, path) is { } alternate && !StringComparer.OrdinalIgnoreCase.Equals(alternate, ManifestPath)
                    || RegisteredPath(machine, path) is not null || RegisteredPath(machine32, path) is not null)
                    return BrowserRegistration.Conflict;
                if (target is not null) owned++;
            }
            return owned == RegistryPaths.Length && File.Exists(ManifestPath) ? BrowserRegistration.On : BrowserRegistration.Off;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        { return BrowserRegistration.Unavailable; }
    }

    public static BrowserRegistration Set(bool enabled)
    {
        var state = Read();
        if (enabled && state is BrowserRegistration.Conflict or BrowserRegistration.Unavailable) return state;
        try
        {
            if (!enabled)
            {
                UnregisterOwned();
                return Read();
            }

            Directory.CreateDirectory(Path.GetDirectoryName(ManifestPath)!);
            var manifest = JsonSerializer.Serialize(new
            {
                name = HostName,
                description = "Bytewarden Windows Hello bridge",
                path = Environment.ProcessPath,
                type = "stdio",
                allowed_origins = new[] { ChromeOrigin, EdgeOrigin },
            });
            var temporary = ManifestPath + ".tmp";
            File.WriteAllText(temporary, manifest);
            File.Move(temporary, ManifestPath, overwrite: true);

            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            foreach (var path in RegistryPaths)
            {
                using var key = user.CreateSubKey(path);
                var target = key.GetValue(null);
                if (target is not null && !StringComparer.OrdinalIgnoreCase.Equals(target as string, ManifestPath))
                {
                    UnregisterOwned();
                    return BrowserRegistration.Conflict;
                }
                key.SetValue(null, ManifestPath, RegistryValueKind.String);
            }
            return Read();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        {
            try { UnregisterOwned(); }
            catch (Exception rollback) when (rollback is IOException or UnauthorizedAccessException or SecurityException) { }
            return BrowserRegistration.Unavailable;
        }
    }

    private static void UnregisterOwned()
    {
        using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        foreach (var path in RegistryPaths)
        {
            using var key = user.OpenSubKey(path, writable: true);
            if (StringComparer.OrdinalIgnoreCase.Equals(key?.GetValue(null) as string, ManifestPath))
                key!.DeleteValue("", throwOnMissingValue: false);
        }
        File.Delete(ManifestPath);
    }

    private static string? RegisteredPath(RegistryKey root, string path)
    {
        using var key = root.OpenSubKey(path);
        return key?.GetValue(null)?.ToString();
    }

    private static string PipeName()
    {
        using var user = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        return $"Bytewarden.Browser.{user.User!.Value}.{process.SessionId}";
    }

    public static bool TryRunNativeHost(string[] args)
    {
        if (args.Length == 0 || !args[0].StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase)) return false;
        if (args[0] is ChromeOrigin or EdgeOrigin)
            try { RelayAsync().GetAwaiter().GetResult(); }
            catch (Exception error) when (error is IOException or OperationCanceledException or TimeoutException or UnauthorizedAccessException) { }
        return true;
    }

    private static async Task RelayAsync()
    {
        using var pipe = new NamedPipeClientStream(".", PipeName(), PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(1500).ConfigureAwait(false);
        using var input = Console.OpenStandardInput();
        using var output = Console.OpenStandardOutput();
        await WriteFrameAsync(output, """{"command":"connected"}"""u8.ToArray(), CancellationToken.None).ConfigureAwait(false);
        while (await ReadFrameAsync(input, CancellationToken.None).ConfigureAwait(false) is { } request)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(65));
            await WriteFrameAsync(pipe, request, deadline.Token).ConfigureAwait(false);
            var response = await ReadFrameAsync(pipe, deadline.Token, allowEmpty: true).ConfigureAwait(false);
            if (response is null) return;
            if (response.Length != 0) await WriteFrameAsync(output, response, deadline.Token).ConfigureAwait(false);
        }
    }

    public static Task ListenAsync(Func<BrowserUnlockConnection> connect, CancellationToken cancellation) =>
        Task.WhenAll(Enumerable.Range(0, MaxConnections).Select(_ => ListenOnPipeAsync(connect, cancellation)));

    private static async Task ListenOnPipeAsync(Func<BrowserUnlockConnection> connect, CancellationToken cancellation)
    {
        var name = PipeName();
        while (!cancellation.IsCancellationRequested)
        {
            try
            {
                await using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, MaxConnections,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
                using var protocol = connect();
                while (!cancellation.IsCancellationRequested)
                {
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                    deadline.CancelAfter(TimeSpan.FromMinutes(5));
                    var request = await ReadFrameAsync(pipe, deadline.Token).ConfigureAwait(false);
                    if (request is null) break;
                    deadline.CancelAfter(TimeSpan.FromSeconds(60));
                    var reply = await protocol.ReplyAsync(request, deadline.Token).ConfigureAwait(false);
                    // A zero-length reply is private to the pipe. The native
                    // port never sees acknowledgements for discarded frames.
                    await WriteFrameAsync(pipe, reply ?? [], deadline.Token).ConfigureAwait(false);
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

    private static async Task<byte[]?> ReadFrameAsync(Stream input, CancellationToken cancellation, bool allowEmpty = false)
    {
        var header = new byte[4];
        if (await input.ReadAsync(header.AsMemory(0, 1), cancellation).ConfigureAwait(false) == 0) return null;
        await input.ReadExactlyAsync(header.AsMemory(1), cancellation).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length == 0 && allowEmpty) return [];
        if (length is <= 0 or > MaxMessage) throw new InvalidDataException();
        var body = new byte[length];
        await input.ReadExactlyAsync(body, cancellation).ConfigureAwait(false);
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
