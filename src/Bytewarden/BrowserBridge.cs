using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Bytewarden.Core;
using Microsoft.Win32;

namespace Bytewarden;

internal enum BrowserRegistration { Off, On, Conflict, Unavailable }
internal enum BrowserFamily { Chromium, Firefox }
internal readonly record struct BrowserRegistrations(BrowserRegistration Chromium, BrowserRegistration Firefox)
{
    public BrowserRegistration this[BrowserFamily family] => family == BrowserFamily.Firefox ? Firefox : Chromium;
}

internal static class BrowserBridge
{
    private const int MaxMessage = 64 * 1024;
    // Each browser profile can open an SDK port and a legacy port separately.
    private const int MaxConnections = 8;
    private const string ChromeOrigin = "chrome-extension://nngceckbapebfimnlniiiahkandclblb/";
    private const string EdgeOrigin = "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/";
    private const string FirefoxExtension = "{446900e4-71c2-419f-a6a7-df9c091e268b}";
    private const string HostName = "com.8bit.bitwarden";
    private static readonly string ManifestDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bytewarden");
    private static readonly RegistrationTarget Chromium = new(Path.Combine(ManifestDirectory, "browser-host.json"),
        [
            $@"Software\Google\Chrome\NativeMessagingHosts\{HostName}",
            $@"Software\Microsoft\Edge\NativeMessagingHosts\{HostName}",
        ]);
    private static readonly RegistrationTarget Firefox = new(Path.Combine(ManifestDirectory, "firefox-host.json"),
        [$@"Software\Mozilla\NativeMessagingHosts\{HostName}"]);
    private sealed record RegistrationTarget(string ManifestPath, string[] RegistryPaths);

    public static BrowserRegistrations Read() => new(Read(Chromium), Read(Firefox));

    private static RegistrationTarget Target(BrowserFamily family) => family == BrowserFamily.Firefox ? Firefox : Chromium;

    private static BrowserRegistration Read(RegistrationTarget target)
    {
        try
        {
            var owned = 0;
            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            using var user32 = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry32);
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var machine32 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
            foreach (var path in target.RegistryPaths)
            {
                var registration = RegisteredPath(user, path);
                if (registration is not null && !StringComparer.OrdinalIgnoreCase.Equals(registration, target.ManifestPath))
                    return BrowserRegistration.Conflict;
                if (RegisteredPath(user32, path) is { } alternate && !StringComparer.OrdinalIgnoreCase.Equals(alternate, target.ManifestPath)
                    || RegisteredPath(machine, path) is not null || RegisteredPath(machine32, path) is not null)
                    return BrowserRegistration.Conflict;
                if (registration is not null) owned++;
            }
            return owned == target.RegistryPaths.Length && File.Exists(target.ManifestPath) ? BrowserRegistration.On : BrowserRegistration.Off;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        { return BrowserRegistration.Unavailable; }
    }

    public static BrowserRegistration Set(BrowserFamily family, bool enabled)
    {
        var target = Target(family);
        var state = Read(target);
        if (enabled && state is BrowserRegistration.Conflict or BrowserRegistration.Unavailable) return state;
        try
        {
            if (!enabled)
            {
                UnregisterOwned(target);
                return Read(target);
            }

            Directory.CreateDirectory(ManifestDirectory);
            var manifest = new JsonObject
            {
                ["name"] = HostName,
                ["description"] = "Bytewarden Windows Hello bridge",
                ["path"] = Environment.ProcessPath,
                ["type"] = "stdio",
            };
            if (family == BrowserFamily.Firefox)
                manifest["allowed_extensions"] = new JsonArray(JsonValue.Create(FirefoxExtension));
            else
                manifest["allowed_origins"] = new JsonArray(JsonValue.Create(ChromeOrigin), JsonValue.Create(EdgeOrigin));
            var temporary = target.ManifestPath + ".tmp";
            File.WriteAllText(temporary, manifest.ToJsonString());
            File.Move(temporary, target.ManifestPath, overwrite: true);

            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            foreach (var path in target.RegistryPaths)
            {
                using var key = user.CreateSubKey(path);
                var registration = key.GetValue(null);
                if (registration is not null && !StringComparer.OrdinalIgnoreCase.Equals(registration as string, target.ManifestPath))
                {
                    UnregisterOwned(target);
                    return BrowserRegistration.Conflict;
                }
                key.SetValue(null, target.ManifestPath, RegistryValueKind.String);
            }
            return Read(target);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SecurityException)
        {
            try { UnregisterOwned(target); }
            catch (Exception rollback) when (rollback is IOException or UnauthorizedAccessException or SecurityException) { }
            return BrowserRegistration.Unavailable;
        }
    }

    private static void UnregisterOwned(RegistrationTarget target)
    {
        using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        foreach (var path in target.RegistryPaths)
        {
            using var key = user.OpenSubKey(path, writable: true);
            if (StringComparer.OrdinalIgnoreCase.Equals(key?.GetValue(null) as string, target.ManifestPath))
                key!.DeleteValue("", throwOnMissingValue: false);
        }
        File.Delete(target.ManifestPath);
    }

    private static string? RegisteredPath(RegistryKey root, string path)
    {
        using var key = root.OpenSubKey(path);
        return key?.GetValue(null)?.ToString();
    }

    private static string PipeName(BrowserFamily family)
    {
        using var user = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        return $"Bytewarden.Browser.{family}.{user.User!.Value}.{process.SessionId}";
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
            try { RelayAsync(family).GetAwaiter().GetResult(); }
            catch (Exception error) when (error is IOException or OperationCanceledException or TimeoutException or UnauthorizedAccessException) { }
        return true;
    }

    private static async Task RelayAsync(BrowserFamily family)
    {
        using var pipe = new NamedPipeClientStream(".", PipeName(family), PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(1500).ConfigureAwait(false);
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

    public static Task ListenAsync(BrowserFamily family, Func<BrowserUnlockConnection> connect, CancellationToken cancellation) =>
        Task.WhenAll(Enumerable.Range(0, MaxConnections).Select(_ => ListenOnPipeAsync(PipeName(family), connect, cancellation)));

    private static async Task ListenOnPipeAsync(string name, Func<BrowserUnlockConnection> connect, CancellationToken cancellation)
    {
        while (!cancellation.IsCancellationRequested)
        {
            try
            {
                await using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, MaxConnections,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
                using var protocol = connect();
                await RunConnectionAsync(pipe, protocol, cancellation).ConfigureAwait(false);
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

    private static async Task RunConnectionAsync(Stream pipe, BrowserUnlockConnection protocol, CancellationToken cancellation)
    {
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        // Continue reading while the UI waits for approval, so browser exit
        // cancels that request. Only one request touches the channel at a time.
        var pending = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(8) { SingleReader = true, SingleWriter = true });
        var reader = ReadRequestsAsync(pipe, pending.Writer, connection.Token);
        var writer = ReplyToRequestsAsync(pipe, protocol, pending.Reader, connection.Token);
        await Task.WhenAny(reader, writer).ConfigureAwait(false);
        connection.Cancel();
        await Task.WhenAll(reader, writer).ConfigureAwait(false);
    }

    private static async Task ReadRequestsAsync(Stream pipe, ChannelWriter<byte[]> pending, CancellationToken cancellation)
    {
        while (await ReadFrameAsync(pipe, cancellation, boundFrame: true).ConfigureAwait(false) is { } request)
            if (!pending.TryWrite(request)) throw new InvalidDataException("Too many queued browser messages.");
    }

    private static async Task ReplyToRequestsAsync(Stream pipe, BrowserUnlockConnection protocol, ChannelReader<byte[]> pending,
        CancellationToken cancellation)
    {
        await foreach (var request in pending.ReadAllAsync(cancellation).ConfigureAwait(false))
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(60));
            var reply = await protocol.ReplyAsync(request, deadline.Token).ConfigureAwait(false);
            if (reply is not null) await WriteFrameAsync(pipe, reply, deadline.Token).ConfigureAwait(false);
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
