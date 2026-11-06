using System.Security.Cryptography;
using System.Text.Json;

namespace Bytewarden.Core;

// One instance per browser connection. A handshake is bound to a single account and extension.
public sealed class BrowserUnlockProtocol(
    Func<Guid, CancellationToken, Task<int>> status,
    Func<Guid, CancellationToken, Task<bool>> authenticate,
    Func<Guid, CancellationToken, Task<byte[]?>> unlock) : IDisposable
{
    private byte[]? _secret;
    private string? _appId;
    private Guid _userId;
    private readonly Dictionary<int, long> _seen = [];

    public async Task<byte[]> ReplyAsync(byte[] payload, CancellationToken cancellation)
    {
        using var envelope = JsonDocument.Parse(payload);
        var appId = envelope.RootElement.Text("appId");
        if (string.IsNullOrWhiteSpace(appId) || appId.Length > 128) throw new InvalidDataException();
        var message = envelope.RootElement.Field("message");
        if (message.Text("command") == "setupEncryption")
            return await SetUpAsync(appId, message, cancellation).ConfigureAwait(false);
        var secret = _secret;
        var encrypted = message.ValueKind == JsonValueKind.String ? message.GetString() : null;
        if (secret is null || appId != _appId || encrypted is null)
            return Command(appId, "invalidateEncryption");

        var clear = BitwardenCrypto.Decrypt(encrypted, secret);
        try
        {
            using var request = JsonDocument.Parse(clear);
            var root = request.RootElement;
            var command = root.Text("command") ?? "";
            var id = root.Number("messageId");
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (root.Field("timestamp") is not { ValueKind: JsonValueKind.Number } timestamp ||
                !timestamp.TryGetInt64(out var stamp) || stamp < now - 10_000 || stamp > now + 10_000 ||
                id < 0 || _seen.ContainsKey(id))
                return Command(appId, "invalidateEncryption");
            foreach (var expired in _seen.Where(item => item.Value < now - 20_000).Select(item => item.Key).ToArray())
                _seen.Remove(expired);
            if (_seen.Count >= 256) throw new InvalidDataException();
            _seen.Add(id, stamp);

            var matchingUser = Guid.TryParse(root.Text("userId"), out var requestedUser) && requestedUser == _userId;
            var availability = await status(_userId, cancellation).ConfigureAwait(false);
            byte[]? vaultKey = null;
            try
            {
                var accepted = false;
                int? state = null;
                switch (command)
                {
                    case "getBiometricsStatus":
                        state = availability < 0 ? 2 : 0;
                        break;
                    case "getBiometricsStatusForUser":
                        state = matchingUser && availability >= 0 ? availability : 8;
                        break;
                    case "authenticateWithBiometrics":
                        if (availability >= 0) accepted = await authenticate(_userId, cancellation).ConfigureAwait(false);
                        break;
                    case "unlockWithBiometricsForUser":
                        if (matchingUser && availability == 0)
                            vaultKey = await unlock(_userId, cancellation).ConfigureAwait(false);
                        accepted = vaultKey is not null;
                        break;
                    default:
                        return Command(appId, "invalidateEncryption");
                }

                cancellation.ThrowIfCancellationRequested();
                var response = Write(writer =>
                {
                    writer.WriteString("command", command);
                    writer.WriteNumber("messageId", id);
                    writer.WriteNumber("timestamp", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                    if (state is { } result) writer.WriteNumber("response", result);
                    else writer.WriteBoolean("response", accepted);
                    if (vaultKey is not null) writer.WriteBase64String("userKeyB64", vaultKey);
                });
                string wrapped;
                try { wrapped = BitwardenCrypto.EncryptMessage(response, secret); }
                finally { CryptographicOperations.ZeroMemory(response); }
                return Write(writer =>
                {
                    writer.WriteString("appId", appId);
                    writer.WriteNumber("messageId", id);
                    writer.WriteString("message", wrapped);
                });
            }
            finally { if (vaultKey is not null) CryptographicOperations.ZeroMemory(vaultKey); }
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private async Task<byte[]> SetUpAsync(string appId, JsonElement message, CancellationToken cancellation)
    {
        Dispose();
        if (!Guid.TryParse(message.Text("userId"), out var userId)
            || await status(userId, cancellation).ConfigureAwait(false) < 0)
            return Command(appId, "wrongUserId");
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

    public void Dispose()
    {
        if (_secret is not null) CryptographicOperations.ZeroMemory(_secret);
        _secret = null;
        _appId = null;
        _seen.Clear();
    }

    private static byte[] Command(string appId, string command) => Write(writer =>
    {
        writer.WriteString("appId", appId);
        writer.WriteString("command", command);
    });

    private static byte[] Write(Action<Utf8JsonWriter> write)
    {
        using var buffer = new MemoryStream();
        using var writer = new Utf8JsonWriter(buffer);
        writer.WriteStartObject();
        write(writer);
        writer.WriteEndObject();
        writer.Flush();
        return buffer.ToArray();
    }
}
