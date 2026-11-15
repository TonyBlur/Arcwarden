using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

internal sealed record V2AccountKeys(string WrappedSigningKey, string WrappedPrivateKey,
    string SignedPublicKey, string SignedSecurityState, ulong? ReportedVersion)
{
    public static V2AccountKeys Parse(JsonElement body)
    {
        var keys = body.Object("accountKeys");
        var encryption = keys.Object("publicKeyEncryptionKeyPair");
        var signing = keys.Object("signatureKeyPair");
        var security = keys.Object("securityState");
        var reported = security.Field("securityVersion");
        ulong? version = reported.ValueKind switch
        {
            JsonValueKind.Undefined or JsonValueKind.Null => null,
            JsonValueKind.Number when reported.TryGetUInt64(out var value) => value,
            _ => throw new BitwardenException(BitwardenProblem.InvalidServerResponse),
        };
        return new(Required(signing, "wrappedSigningKey"), Required(encryption, "wrappedPrivateKey"),
            Required(encryption, "signedPublicKey"), Required(security, "securityState"), version);
    }

    public ulong Verify(ReadOnlySpan<byte> userKey, ulong minimumVersion)
    {
        var version = BitwardenV2AccountState.Verify(userKey, WrappedSigningKey, WrappedPrivateKey,
            SignedPublicKey, SignedSecurityState, minimumVersion);
        if (ReportedVersion is { } reported && reported != version)
            throw new CryptographicException("Bitwarden account security versions do not agree.");
        return version;
    }

    public JsonObject ToJson() => new()
    {
        ["accountKeys"] = new JsonObject
        {
            ["signatureKeyPair"] = new JsonObject { ["wrappedSigningKey"] = WrappedSigningKey },
            ["publicKeyEncryptionKeyPair"] = new JsonObject
            {
                ["wrappedPrivateKey"] = WrappedPrivateKey,
                ["signedPublicKey"] = SignedPublicKey,
            },
            ["securityState"] = new JsonObject
            {
                ["securityState"] = SignedSecurityState,
                ["securityVersion"] = ReportedVersion is { } version ? JsonValue.Create(version) : null,
            },
        },
    };

    private static string Required(JsonElement value, string name) =>
        value.Text(name) is { Length: > 0 and <= 16384 } field
            ? field : throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
}
