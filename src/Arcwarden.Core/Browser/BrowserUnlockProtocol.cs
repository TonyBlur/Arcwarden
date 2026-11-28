using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

// One instance per browser connection. A handshake is bound to a single account and extension.
public sealed class BrowserUnlockProtocol(
    Func<Guid, CancellationToken, Task<int>> status,
    Func<Guid, CancellationToken, Task<bool>> authenticate,
    Func<Guid, CancellationToken, Task<byte[]?>> unlock) : IDisposable
{
    internal const int Available = 0;
    internal const int UnlockNeeded = 1;
    internal const int HardwareUnavailable = 2;
    internal const int NotEnabled = 8;
    internal const int UnmatchedAccount = -1;

    private byte[]? _secret;
    private string? _appId;
    private Guid _userId;
    private readonly Dictionary<int, long> _seen = [];

    public async Task<byte[]> ReplyAsync(byte[] payload, CancellationToken cancellation)
    {
        using var envelope = JsonDocument.Parse(payload);
        return await ReplyAsync(envelope.RootElement, cancellation).ConfigureAwait(false);
    }

    internal async Task<byte[]> ReplyAsync(JsonElement envelope, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var appId = envelope.Text("appId");
        if (string.IsNullOrWhiteSpace(appId) || appId.Length > 128) throw new InvalidDataException();
        var message = envelope.Field("message");
        if (message.Text("command") == "setupEncryption")
            return SetUp(appId, message, cancellation);
        var secret = _secret;
        var encrypted = ReadEncryptedMessage(message);
        if (secret is null || appId != _appId || encrypted is null) return Invalidate(appId);

        byte[] clear;
        try { clear = BitwardenCrypto.Decrypt(encrypted, secret); }
        catch (Exception error) when (error is CryptographicException or FormatException or ArgumentException or BitwardenException)
        { return Invalidate(appId); }
        try
        {
            JsonDocument parsed;
            try { parsed = JsonDocument.Parse(clear); }
            catch (JsonException) { return Invalidate(appId); }
            using var request = parsed;
            var root = request.RootElement;
            var command = root.Text("command") ?? "";
            var id = root.Number("messageId");
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (root.Field("timestamp") is not { ValueKind: JsonValueKind.Number } timestamp ||
                !timestamp.TryGetInt64(out var stamp) || stamp < now - 10_000 || stamp > now + 10_000 ||
                id < 0 || _seen.ContainsKey(id))
                return Invalidate(appId);
            foreach (var expired in _seen.Where(item => item.Value < now - 20_000).Select(item => item.Key).ToArray())
                _seen.Remove(expired);
            if (_seen.Count >= 256) throw new InvalidDataException();
            _seen.Add(id, stamp);

            var matchingUser = Guid.TryParse(root.Text("userId"), out var requestedUser) && requestedUser == _userId;
            var availability = matchingUser
                ? await status(_userId, cancellation).ConfigureAwait(false) : UnmatchedAccount;
            byte[]? vaultKey = null;
            try
            {
                var accepted = false;
                int? state = null;
                switch (command)
                {
                    case "getBiometricsStatus":
                        state = availability switch
                        {
                            UnmatchedAccount => HardwareUnavailable,
                            UnlockNeeded => UnlockNeeded,
                            _ => Available,
                        };
                        break;
                    case "getBiometricsStatusForUser":
                        state = availability == UnmatchedAccount ? NotEnabled : availability;
                        break;
                    case "authenticateWithBiometrics":
                        if (availability == Available)
                            accepted = await authenticate(_userId, cancellation).ConfigureAwait(false);
                        break;
                    case "unlockWithBiometricsForUser":
                        if (availability == Available)
                            vaultKey = await unlock(_userId, cancellation).ConfigureAwait(false);
                        accepted = IsSupportedUserKey(vaultKey);
                        break;
                    default:
                        return Invalidate(appId);
                }

                cancellation.ThrowIfCancellationRequested();
                var response = Write(writer =>
                {
                    writer.WriteString("command", command);
                    writer.WriteNumber("messageId", id);
                    writer.WriteNumber("timestamp", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                    if (state is { } result) writer.WriteNumber("response", result);
                    else writer.WriteBoolean("response", accepted);
                    if (accepted && vaultKey is not null) writer.WriteBase64String("userKeyB64", vaultKey);
                });
                string wrapped;
                try { wrapped = BitwardenCrypto.EncryptMessage(response, secret); }
                finally { CryptographicOperations.ZeroMemory(response); }
                return Write(writer =>
                {
                    writer.WriteString("appId", appId);
                    writer.WriteNumber("messageId", id);
                    if (message.ValueKind == JsonValueKind.Object) WriteEncryptedMessage(writer, wrapped);
                    else writer.WriteString("message", wrapped);
                });
            }
            finally { if (vaultKey is not null) CryptographicOperations.ZeroMemory(vaultKey); }
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private static string? ReadEncryptedMessage(JsonElement message)
    {
        var encrypted = message.ValueKind == JsonValueKind.String ? message.GetString() : message.Text("encryptedString");
        if (encrypted?.StartsWith("2.", StringComparison.Ordinal) != true) return null;
        if (message.ValueKind == JsonValueKind.String) return encrypted;

        // Official browser extensions serialize EncString as an object. Authenticate
        // the canonical ciphertext and reject any conflicting redundant fields.
        var pieces = encrypted[2..].Split('|', 3);
        if (pieces.Length != 3 || (message.Field("encryptionType").ValueKind != JsonValueKind.Undefined
            && message.Number("encryptionType") != 2)
            || !Matches("iv", pieces[0]) || !Matches("data", pieces[1]) || !Matches("mac", pieces[2]))
            return null;
        return encrypted;

        bool Matches(string name, string value) =>
            message.Field(name).ValueKind == JsonValueKind.Undefined || message.Text(name) == value;
    }

    private static void WriteEncryptedMessage(Utf8JsonWriter writer, string wrapped)
    {
        var pieces = wrapped[2..].Split('|', 3);
        writer.WriteStartObject("message");
        writer.WriteString("encryptedString", wrapped);
        writer.WriteNumber("encryptionType", 2);
        writer.WriteString("iv", pieces[0]);
        writer.WriteString("data", pieces[1]);
        writer.WriteString("mac", pieces[2]);
        writer.WriteEndObject();
    }

    private byte[] Invalidate(string appId)
    {
        Dispose();
        return Command(appId, "invalidateEncryption");
    }

    private byte[] SetUp(string appId, JsonElement message, CancellationToken cancellation)
    {
        Dispose();
        if (!Guid.TryParse(message.Text("userId"), out var userId) || userId == Guid.Empty)
            return Command(appId, "wrongUserId");

        // An ephemeral transport key lets even a locked or signed-out desktop
        // return a status reply. Every authentication or unlock still checks the bound account.
        cancellation.ThrowIfCancellationRequested();
        if (message.Text("publicKey") is not { Length: > 0 and <= 4096 } publicKey) throw new InvalidDataException();
        var der = Convert.FromBase64String(publicKey);
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(der, out var bytesRead);
        if (bytesRead != der.Length || rsa.KeySize is < 2048 or > 4096) throw new InvalidDataException();
        _secret = RandomNumberGenerator.GetBytes(64);
        _appId = appId;
        _userId = userId;
        var encryptedSecret = rsa.Encrypt(_secret, RSAEncryptionPadding.OaepSHA1);
        return Write(writer =>
        {
            writer.WriteString("appId", appId);
            writer.WriteString("command", "setupEncryption");
            writer.WriteNumber("messageId", -1);
            writer.WriteBase64String("sharedSecret", encryptedSecret);
        });
    }

    internal static bool IsSupportedUserKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is 32 or 64) return true;
        try
        {
            BitwardenCoseCrypto.ValidateKey(key);
            return true;
        }
        catch (CryptographicException) { return false; }
    }

    public void Dispose()
    {
        if (_secret is not null) CryptographicOperations.ZeroMemory(_secret);
        _secret = null;
        _appId = null;
        _userId = Guid.Empty;
        _seen.Clear();
    }

    private static byte[] Command(string appId, string command) => Write(writer =>
    {
        writer.WriteString("appId", appId);
        writer.WriteString("command", command);
    });

    internal static byte[] Write(Action<Utf8JsonWriter> write)
    {
        using var buffer = new MemoryStream();
        try
        {
            using var writer = new Utf8JsonWriter(buffer);
            writer.WriteStartObject();
            write(writer);
            writer.WriteEndObject();
            writer.Flush();
            return buffer.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(buffer.GetBuffer().AsSpan(0, (int)buffer.Length)); }
    }
}
