using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed record SitePasskeyRegistrationResult(Guid ItemId, byte[] CredentialId, byte[] AttestationObject);
internal sealed record SitePasskeyAssertionResult(byte[] CredentialId, byte[] UserHandle, byte[] AuthenticatorData, byte[] Signature);

internal sealed class SitePasskey : IDisposable
{
    private const byte UserPresentAndVerified = 0x05;
    private const byte BackedUpCredential = 0x18;
    private const byte AttestedCredential = 0x40;
    private const int AuthenticatorDataLength = 37;
    private const int P256CoordinateLength = 32;
    private const int MaximumCredentialIdLength = 1023;
    private const int MaximumUserHandleLength = 64;
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly Guid _id = Guid.NewGuid();

    internal byte[] CredentialId => _id.ToByteArray(bigEndian: true);

    internal JsonObject ToVaultCredential(string rpId, string rpName, byte[] userHandle, string userName, string displayName)
    {
        var privateKey = _key.ExportPkcs8PrivateKey();
        try
        {
            return new()
            {
                ["credentialId"] = _id.ToString("D"),
                ["keyType"] = "public-key",
                ["keyAlgorithm"] = "ECDSA",
                ["keyCurve"] = "P-256",
                ["keyValue"] = Base64Url.EncodeToString(privateKey),
                ["rpId"] = rpId,
                ["rpName"] = rpName,
                ["userHandle"] = Base64Url.EncodeToString(userHandle),
                ["userName"] = userName,
                ["userDisplayName"] = displayName,
                ["counter"] = 0,
                ["discoverable"] = true,
                ["creationDate"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            };
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
    }

    internal byte[] CreateAttestation(string rpId)
    {
        var credentialId = CredentialId;
        var publicKey = _key.ExportParameters(includePrivateParameters: false).Q;
        if (publicKey.X is not { Length: P256CoordinateLength } x || publicKey.Y is not { Length: P256CoordinateLength } y)
            throw new CryptographicException("Invalid passkey public key.");

        var cose = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(5);
        cose.WriteInt32(1); cose.WriteInt32(2);
        cose.WriteInt32(3); cose.WriteInt32(-7);
        cose.WriteInt32(-1); cose.WriteInt32(1);
        cose.WriteInt32(-2); cose.WriteByteString(x);
        cose.WriteInt32(-3); cose.WriteByteString(y);
        cose.WriteEndMap();

        // None attestation identifies no hardware authenticator.
        var publicKeyOffset = AuthenticatorDataLength + 16 + sizeof(ushort) + credentialId.Length;
        var authenticatorData = new byte[publicKeyOffset + cose.BytesWritten];
        WriteAuthenticatorData(rpId, UserPresentAndVerified | BackedUpCredential | AttestedCredential, authenticatorData);
        BinaryPrimitives.WriteUInt16BigEndian(authenticatorData.AsSpan(AuthenticatorDataLength + 16), (ushort)credentialId.Length);
        credentialId.CopyTo(authenticatorData, AuthenticatorDataLength + 16 + sizeof(ushort));
        cose.Encode(authenticatorData.AsSpan(publicKeyOffset));

        var attestation = new CborWriter(CborConformanceMode.Ctap2Canonical);
        attestation.WriteStartMap(3);
        attestation.WriteTextString("fmt"); attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt"); attestation.WriteStartMap(0); attestation.WriteEndMap();
        attestation.WriteTextString("authData"); attestation.WriteByteString(authenticatorData);
        attestation.WriteEndMap();
        return attestation.Encode();
    }

    internal static SitePasskeyAssertionResult Sign(string rpId, byte[] credentialId, byte[] userHandle,
        string encodedPrivateKey, ReadOnlySpan<byte> clientDataHash, uint counter = 0)
    {
        if (clientDataHash.Length != 32) throw new ArgumentException("Expected a SHA-256 challenge hash.", nameof(clientDataHash));
        var privateKey = Decode(encodedPrivateKey, 512) ?? throw new CryptographicException("Invalid passkey.");
        try
        {
            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(privateKey, out var length);
            var curve = key.ExportParameters(false).Curve;
            if (length != privateKey.Length || !curve.IsNamed || curve.Oid?.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                throw new CryptographicException("Invalid passkey key type.");
            var authenticatorData = new byte[AuthenticatorDataLength];
            WriteAuthenticatorData(rpId, UserPresentAndVerified | BackedUpCredential, authenticatorData);
            BinaryPrimitives.WriteUInt32BigEndian(authenticatorData.AsSpan(33), counter);
            Span<byte> signed = stackalloc byte[AuthenticatorDataLength + 32];
            authenticatorData.CopyTo(signed);
            clientDataHash.CopyTo(signed[AuthenticatorDataLength..]);
            return new(credentialId, userHandle, authenticatorData,
                key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
    }

    private static void WriteAuthenticatorData(string rpId, byte flags, Span<byte> result)
    {
        SHA256.HashData(Encoding.UTF8.GetBytes(rpId), result[..32]);
        result[32] = flags;
        result.Slice(33, sizeof(uint)).Clear();
    }

    internal static string? NormalizeRelyingPartyId(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 253 || value.EndsWith('.') || value.Any(char.IsWhiteSpace)) return null;
        try
        {
            var ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(value);
            return ascii.Length <= 253 && Uri.CheckHostName(ascii) == UriHostNameType.Dns ? ascii.ToLowerInvariant() : null;
        }
        catch (ArgumentException) { return null; }
    }

    internal static byte[]? DecodeCredentialId(string? value)
    {
        if (Guid.TryParseExact(value, "D", out var id)) return id.ToByteArray(bigEndian: true);
        return value?.StartsWith("b64.", StringComparison.Ordinal) == true ? Decode(value[4..], MaximumCredentialIdLength) : null;
    }

    internal static byte[]? DecodeUserHandle(string? value) => Decode(value, MaximumUserHandleLength);

    private static byte[]? Decode(string? value, int maximumBytes)
    {
        if (string.IsNullOrEmpty(value) || value.Length > Base64Url.GetEncodedLength(maximumBytes) + 2) return null;
        try
        {
            var clear = Base64Url.DecodeFromChars(value);
            if (clear.Length is > 0 && clear.Length <= maximumBytes) return clear;
            CryptographicOperations.ZeroMemory(clear);
        }
        catch (FormatException) { }
        return null;
    }

    public void Dispose() => _key.Dispose();
}
