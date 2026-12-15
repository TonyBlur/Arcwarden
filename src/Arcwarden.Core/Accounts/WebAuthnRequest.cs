using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed class WebAuthnRequest
{
    private const int MaximumCredentialIdSize = 1023;
    internal const int MaximumCredentials = 128;
    private const int DefaultTimeoutMilliseconds = 60_000;
    private const int MaximumTimeoutMilliseconds = 600_000;

    private WebAuthnRequest(Uri origin, byte[] challenge, byte[][] credentialIds, uint timeout, uint verification,
        string? appId, bool passkey, bool localUnlock = false)
    {
        RelyingPartyId = origin.IdnHost;
        var normalizedOrigin = new UriBuilder(Uri.UriSchemeHttps, RelyingPartyId, origin.IsDefaultPort ? -1 : origin.Port).Uri;
        var clientData = new JsonObject
        {
            ["type"] = "webauthn.get",
            ["challenge"] = Base64Url.EncodeToString(challenge),
            ["origin"] = normalizedOrigin.GetLeftPart(UriPartial.Authority),
            ["crossOrigin"] = false,
        };
        ClientData = Encoding.UTF8.GetBytes(clientData.ToJsonString());
        CredentialIds = credentialIds;
        TimeoutMilliseconds = timeout;
        UserVerification = verification;
        AppId = appId;
        Passkey = passkey;
        LocalUnlock = localUnlock;
    }

    internal string RelyingPartyId { get; }
    internal byte[] ClientData { get; }
    internal byte[][] CredentialIds { get; }
    internal uint TimeoutMilliseconds { get; }
    internal uint UserVerification { get; }
    internal string? AppId { get; }
    internal bool Passkey { get; }
    internal bool LocalUnlock { get; }

    internal static Uri? WebVaultUri(AccountProfile account) =>
        Uri.TryCreate(account.Endpoints?.WebVault ?? account.ServerUrl, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps && uri.HostNameType == UriHostNameType.Dns
        && uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0 ? uri : null;

    internal static WebAuthnRequest? CreatePasskeyUnlock(AccountProfile account, byte[][] credentials)
    {
        if (credentials.Length is 0 or > MaximumCredentials || WebVaultUri(account) is not { } origin)
            return null;
        return new(origin, RandomNumberGenerator.GetBytes(32), credentials, DefaultTimeoutMilliseconds,
            1, null, passkey: true, localUnlock: true);
    }

    internal static byte[]? DecodeCredentialId(string? value) => Decode(value, MaximumCredentialIdSize);

    internal static WebAuthnRequest? Parse(AccountProfile account, JsonElement parameters, bool passkey = false)
    {
        if (parameters.ValueKind == JsonValueKind.String && parameters.GetString() is { Length: < 262_144 } encoded)
        {
            try { return ParseOptions(account, JsonElement.Parse(encoded), passkey); }
            catch (JsonException) { return null; }
        }
        return ParseOptions(account, parameters, passkey);
    }

    private static WebAuthnRequest? ParseOptions(AccountProfile account, JsonElement parameters, bool passkey)
    {
        if (parameters.Object("publicKey") is { ValueKind: JsonValueKind.Object } wrapper) parameters = wrapper;
        if (WebVaultUri(account) is not { } uri) return null;

        // Bitwarden and Vaultwarden both derive the RP ID from the web vault, rather than the identity or API endpoint.
        var rpId = uri.IdnHost;
        var advertised = parameters.Field("rpId");
        if (advertised.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null)
            && (advertised.ValueKind != JsonValueKind.String || !rpId.Equals(advertised.GetString(), StringComparison.OrdinalIgnoreCase)))
            return null;

        if (Decode(parameters.Text("challenge"), 1024) is not { Length: >= 16 } challenge) return null;
        var allowed = parameters.Field("allowCredentials");
        if (allowed.ValueKind != JsonValueKind.Array && (!passkey || allowed.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null)))
            return null;
        var credentials = new List<byte[]>();
        foreach (var entry in parameters.Array("allowCredentials"))
        {
            if (entry.Text("type") != "public-key" || DecodeCredentialId(entry.Text("id")) is not { } id)
                return null;
            if (credentials.Count == MaximumCredentials) return null;
            credentials.Add(id);
        }
        if (!passkey && credentials.Count == 0) return null;

        var appId = parameters.Object("extensions").Field("appid");
        var expectedAppId = uri.AbsoluteUri.TrimEnd('/') + "/app-id.json";
        if (passkey && appId.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null)) return null;
        if (appId.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
            && (appId.ValueKind != JsonValueKind.String || appId.GetString() != expectedAppId))
            return null;

        var timeout = parameters.Number("timeout");
        var verificationSetting = parameters.Field("userVerification");
        if (verificationSetting.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String))
            return null;
        var verification = parameters.Text("userVerification") switch
        {
            "required" => 1u,
            "discouraged" => 3u,
            null or "preferred" => 2u,
            _ => 0u,
        };
        if (verification == 0) return null;
        return new(uri, challenge, credentials.ToArray(),
            (uint)(timeout > 0 ? Math.Min(timeout, MaximumTimeoutMilliseconds) : DefaultTimeoutMilliseconds),
            passkey ? 1u : verification, appId.ValueKind == JsonValueKind.String ? expectedAppId : null, passkey);
    }

    internal VerificationCode CreateResponse(byte[] id, byte[] authenticatorData, byte[] signature, byte[]? userHandle, bool usedAppId) =>
        new(SerializeAssertion(id, authenticatorData, signature, userHandle, usedAppId), (int)TwoFactorMethod.WebAuthn);

    internal string SerializeAssertion(byte[] id, byte[] authenticatorData, byte[] signature, byte[]? userHandle, bool usedAppId)
    {
        if (id.Length is 0 or > MaximumCredentialIdSize
            || CredentialIds.Length != 0 && !CredentialIds.Any(allowed => allowed.AsSpan().SequenceEqual(id))
            || Passkey && (LocalUnlock ? userHandle is { Length: > 64 } : userHandle is not { Length: > 0 and <= 64 })
            || authenticatorData.Length < 37
            || signature.Length == 0 || usedAppId && AppId is null)
            throw InvalidAssertion();
        var relyingParty = usedAppId ? AppId! : RelyingPartyId;
        if (!SHA256.HashData(Encoding.UTF8.GetBytes(relyingParty)).AsSpan().SequenceEqual(authenticatorData.AsSpan(0, 32))
            || (authenticatorData[32] & 0x01) == 0 || UserVerification == 1 && (authenticatorData[32] & 0x04) == 0)
            throw InvalidAssertion();

        var credentialId = Base64Url.EncodeToString(id);
        var extensions = new JsonObject();
        if (AppId is not null) extensions["appid"] = usedAppId;
        var token = new JsonObject
        {
            ["id"] = credentialId,
            ["rawId"] = credentialId,
            ["type"] = "public-key",
            ["response"] = new JsonObject
            {
                ["authenticatorData"] = Base64Url.EncodeToString(authenticatorData),
                ["clientDataJSON"] = Base64Url.EncodeToString(ClientData),
                ["signature"] = Base64Url.EncodeToString(signature),
                ["userHandle"] = userHandle is null ? null : Base64Url.EncodeToString(userHandle),
            },
            ["extensions"] = extensions,
            ["clientExtensionResults"] = extensions.DeepClone(),
        };
        return token.ToJsonString();
    }

    private static BitwardenException InvalidAssertion() => new(BitwardenProblem.InvalidServerResponse);

    private static byte[]? Decode(string? value, int maximumBytes)
    {
        if (value is null || value.Length == 0 || value.Length > Base64Url.GetEncodedLength(maximumBytes)) return null;
        try
        {
            var decoded = Base64Url.DecodeFromChars(value);
            return decoded.Length > 0 && decoded.Length <= maximumBytes ? decoded : null;
        }
        catch (FormatException) { return null; }
    }
}
