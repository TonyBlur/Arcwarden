using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed record DeviceLoginRequest(Guid Id, DateTimeOffset Created, string PublicKey, string? DeviceType, IPAddress? Address)
{
    internal string Fingerprint(string email, IReadOnlyList<string> words) =>
        BitwardenFingerprint.Create(Convert.FromBase64String(PublicKey), email.ToLowerInvariant(), words);

    internal RSA OpenPublicKey()
    {
        var der = Convert.FromBase64String(PublicKey);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(der, out var count);
            if (count != der.Length || rsa.KeySize is < 2048 or > 4096) throw new CryptographicException();
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    internal static DeviceLoginRequest? Parse(JsonElement data, DateTimeOffset now)
    {
        var type = data.Field("authRequestType");
        if (type.ValueKind == JsonValueKind.Undefined) type = data.Field("type");
        if (!Guid.TryParse(data.Text("id"), out var id) || id == Guid.Empty
            || ItemTime(data.Text("creationDate")) is not { } created || created > now.AddMinutes(1) || now - created >= TimeSpan.FromMinutes(15)
            || data.Field("requestApproved").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined or JsonValueKind.False)
            || data.Field("responseDate").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
            || data.Field("key").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
            || type.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
                && (type.ValueKind != JsonValueKind.Number || !type.TryGetInt32(out var value) || value is not (0 or 1))
            || data.Text("publicKey") is not { Length: > 0 and <= 1024 } publicKey)
            return null;

        var device = data.Text("requestDeviceType");
        if (device is not { Length: > 0 and <= 80 } || device.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not (' ' or '-' or '_')))
            device = null;
        _ = IPAddress.TryParse(data.Text("requestIpAddress"), out var address);
        var request = new DeviceLoginRequest(id, created, publicKey, device, address);
        try { using var rsa = request.OpenPublicKey(); }
        catch (Exception error) when (error is CryptographicException or FormatException) { return null; }
        return request;
    }

    private static DateTimeOffset? ItemTime(string? value) =>
        DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var time) ? time : null;
}

public sealed partial class VaultSession
{
    internal Task<DeviceLoginRequest[]> ReadDeviceLoginRequestsAsync(CancellationToken cancellation)
    {
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        return WithAccessAsync(async token =>
        {
            var list = await _client.FetchDeviceDataAsync(_account, token, "auth-requests", cancellation).ConfigureAwait(false);
            if (list.Field("data").ValueKind != JsonValueKind.Array)
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var now = DateTimeOffset.UtcNow;
            var requests = list.Array("data").Select(data => DeviceLoginRequest.Parse(data, now))
                .OfType<DeviceLoginRequest>().GroupBy(request => request.Id).Where(group => group.Count() == 1)
                .Select(group => group.Single()).OrderByDescending(request => request.Created).ToArray();
            lock (_state)
                if (epoch != _itemAccessEpoch || _key is null) throw new VaultInputException();
            return requests;
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }

    internal Task RespondToDeviceLoginAsync(DeviceLoginRequest reviewed, Guid deviceId, bool approve, CancellationToken cancellation)
    {
        if (deviceId == Guid.Empty || reviewed.Id == Guid.Empty) throw new VaultInputException();
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        return WithAccessAsync(async token =>
        {
            var path = $"auth-requests/{reviewed.Id:D}";
            var response = await _client.FetchDeviceDataAsync(_account, token, path, cancellation).ConfigureAwait(false);
            if (DeviceLoginRequest.Parse(response, DateTimeOffset.UtcNow) is not { } current || current != reviewed)
                throw new VaultInputException();
            using var recipient = current.OpenPublicKey();
            string sealedKey;
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                if (epoch != _itemAccessEpoch || _key is null) throw new VaultInputException();
                var key = approve ? RequireVaultKey() : [];
                // The API expects an RSA envelope in both cases. A denial contains no vault key.
                try { sealedKey = "4." + Convert.ToBase64String(recipient.Encrypt(key, RSAEncryptionPadding.OaepSHA1)); }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
            cancellation.ThrowIfCancellationRequested();
            await _client.SendAsync(_account, token, HttpMethod.Put, path, new JsonObject
            {
                ["deviceIdentifier"] = deviceId,
                ["requestApproved"] = approve,
                ["key"] = sealedKey,
            }, cancellation, expectJson: false).ConfigureAwait(false);
            return true;
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }
}

public sealed partial class BitwardenClient
{
    internal Task<JsonElement> FetchDeviceDataAsync(AccountProfile account, string token, string path,
        CancellationToken cancellation) => ReadAuthorizedApiAsync(account, token, path,
        Math.Min(1024 * 1024, _http.MaxResponseContentBufferSize), cancellation);
}
