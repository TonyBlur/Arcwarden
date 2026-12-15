using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed record WebAuthnCreationRequest(Uri Origin, string AccountName, string DisplayName, byte[] UserId,
    byte[] ClientData, byte[][] ExcludedCredentials, int[] Algorithms, uint TimeoutMilliseconds, uint Attachment)
{
    internal static WebAuthnCreationRequest Parse(AccountProfile account, Guid userId, JsonElement options)
    {
        var rp = options.Object("rp");
        var user = options.Object("user");
        var selection = options.Object("authenticatorSelection");
        var attachment = selection.Text("authenticatorAttachment") switch
        {
            null => 0u, "platform" => 1u, "cross-platform" => 2u, _ => uint.MaxValue,
        };
        if (userId == Guid.Empty || WebAuthnRequest.WebVaultUri(account) is not { } uri
            || !uri.IdnHost.Equals(rp.Text("id"), StringComparison.OrdinalIgnoreCase)
            || user.Text("name") is not { Length: > 0 and <= 254 } accountName
            || !accountName.Equals(account.Email, StringComparison.OrdinalIgnoreCase)
            || WebAuthnRequest.DecodeCredentialId(user.Text("id")) is not { Length: 16 } id
            || new Guid(id) != userId
            || WebAuthnRequest.DecodeCredentialId(options.Text("challenge")) is not { Length: >= 16 } challenge
            || selection.Text("userVerification") != "required"
            || selection.Text("residentKey") != "required" && selection.Field("requireResidentKey").ValueKind != JsonValueKind.True
            || options.Text("attestation") != "none" || attachment == uint.MaxValue)
            throw InvalidResponse();

        var excluded = new List<byte[]>();
        foreach (var entry in options.Array("excludeCredentials"))
        {
            if (entry.Text("type") != "public-key" || WebAuthnRequest.DecodeCredentialId(entry.Text("id")) is not { } excludedId
                || excluded.Count == WebAuthnRequest.MaximumCredentials) throw InvalidResponse();
            excluded.Add(excludedId);
        }

        var algorithms = new List<int>();
        foreach (var entry in options.Array("pubKeyCredParams"))
        {
            if (entry.Text("type") != "public-key" || entry.Field("alg") is not { ValueKind: JsonValueKind.Number } value || !value.TryGetInt32(out var algorithm)
                || algorithm == 0 || algorithms.Count == 32) throw InvalidResponse();
            algorithms.Add(algorithm);
        }
        if (algorithms.Count == 0) throw InvalidResponse();

        var displayName = user.Text("displayName");
        if (string.IsNullOrWhiteSpace(displayName) || displayName.Length > 254 || displayName.Any(char.IsControl))
            displayName = accountName;
        var origin = new UriBuilder(Uri.UriSchemeHttps, uri.IdnHost, uri.IsDefaultPort ? -1 : uri.Port).Uri;
        var clientData = new JsonObject
        {
            ["type"] = "webauthn.create",
            ["challenge"] = Base64Url.EncodeToString(challenge),
            ["origin"] = origin.GetLeftPart(UriPartial.Authority),
            ["crossOrigin"] = false,
        };
        var timeout = options.Number("timeout");
        return new(origin, accountName, displayName, id, Encoding.UTF8.GetBytes(clientData.ToJsonString()), excluded.ToArray(),
            algorithms.Distinct().ToArray(), (uint)(timeout > 0 ? Math.Min(timeout, 120_000) : 60_000), attachment);
    }

    internal PasskeyAttestation CreateAttestation(byte[] id, byte[] authData, byte[] attestation, bool supportsPrf, uint transports)
    {
        // Verify the relying party, user presence and verification, and the credential ID returned by Windows.
        if (id.Length is 0 or > 1023 || authData.Length < 55 + id.Length || attestation.Length is 0 or > 65_536
            || !SHA256.HashData(Encoding.UTF8.GetBytes(Origin.IdnHost)).AsSpan().SequenceEqual(authData.AsSpan(0, 32))
            || (authData[32] & 0x45) != 0x45 || BinaryPrimitives.ReadUInt16BigEndian(authData.AsSpan(53, 2)) != id.Length
            || !authData.AsSpan(55, id.Length).SequenceEqual(id) || ExcludedCredentials.Any(excluded => excluded.AsSpan().SequenceEqual(id)))
            throw InvalidResponse();

        var availableTransports = new JsonArray();
        if ((transports & 1) != 0) availableTransports.Add((JsonNode?)JsonValue.Create("usb"));
        if ((transports & 2) != 0) availableTransports.Add((JsonNode?)JsonValue.Create("nfc"));
        if ((transports & 4) != 0) availableTransports.Add((JsonNode?)JsonValue.Create("ble"));
        if ((transports & 16) != 0) availableTransports.Add((JsonNode?)JsonValue.Create("internal"));
        if ((transports & 32) != 0) availableTransports.Add((JsonNode?)JsonValue.Create("hybrid"));
        var encoded = Base64Url.EncodeToString(id);
        var response = new JsonObject
        {
            ["id"] = encoded,
            ["rawId"] = encoded,
            ["type"] = "public-key",
            ["response"] = new JsonObject
            {
                ["attestationObject"] = Base64Url.EncodeToString(attestation),
                ["clientDataJSON"] = Base64Url.EncodeToString(ClientData),
                ["transports"] = availableTransports,
            },
            ["extensions"] = new JsonObject(),
            ["clientExtensionResults"] = new JsonObject(),
        };
        return new(this, id, response, supportsPrf);
    }

    private static BitwardenException InvalidResponse() => new(BitwardenProblem.InvalidServerResponse);
}

internal sealed record PasskeyAttestation(WebAuthnCreationRequest Request, byte[] CredentialId, JsonObject Response, bool SupportsPrf);
