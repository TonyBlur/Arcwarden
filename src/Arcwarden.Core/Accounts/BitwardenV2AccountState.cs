using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Arcwarden.Core;

internal static class BitwardenV2AccountState
{
    private const int EdDsa = -8;
    private const int MlDsa44 = -48;
    private const int SigningNamespaceHeader = -80000;
    private const int PublicKeyNamespace = 1;
    private const int SecurityStateNamespace = 2;
    private const int CborContentType = 60;
    private const int MaxEnvelopeLength = 16 * 1024;
    private const ulong LatestSecurityVersion = 2;

    public static JsonObject CreateRegistrationKeys(ReadOnlySpan<byte> userKey)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var signingId = RandomNumberGenerator.GetBytes(16);
        try
        {
            var parameters = MLDsaParameters.ml_dsa_44;
            var signingKey = MLDsaPrivateKeyParameters.FromSeed(parameters, seed);
            var verifyingKey = signingKey.GetPublicKey().GetEncoded();
            var wrappedSigningKey = WrapSigningKey(userKey, signingId, verifyingKey, seed);

            using var rsa = RSA.Create(2048);
            var privateKey = rsa.ExportPkcs8PrivateKey();
            string wrappedPrivateKey;
            try { wrappedPrivateKey = BitwardenCoseCrypto.WrapAccountKey(privateKey, userKey, signing: false); }
            finally { CryptographicOperations.ZeroMemory(privateKey); }

            var publicKey = rsa.ExportSubjectPublicKeyInfo();
            var signer = new MLDsaSigner(parameters, deterministic: false);
            signer.Init(true, signingKey);
            var encryptionKey = new CborWriter();
            encryptionKey.WriteStartMap(3);
            encryptionKey.WriteTextString("algorithm");
            encryptionKey.WriteInt32(0);
            encryptionKey.WriteTextString("contentFormat");
            encryptionKey.WriteInt32(0);
            encryptionKey.WriteTextString("publicKey");
            encryptionKey.WriteByteString(publicKey);
            encryptionKey.WriteEndMap();
            var security = new CborWriter();
            security.WriteStartMap(1);
            security.WriteTextString("version");
            security.WriteUInt64(LatestSecurityVersion);
            security.WriteEndMap();

            var publicKeyBase64 = Convert.ToBase64String(publicKey);
            return new JsonObject
            {
                ["userKeyEncryptedAccountPrivateKey"] = wrappedPrivateKey,
                ["accountPublicKey"] = publicKeyBase64,
                ["publicKeyEncryptionKeyPair"] = new JsonObject
                {
                    ["wrappedPrivateKey"] = wrappedPrivateKey,
                    ["publicKey"] = publicKeyBase64,
                    ["signedPublicKey"] = Sign(signer, signingId, PublicKeyNamespace, encryptionKey.Encode()),
                },
                ["signatureKeyPair"] = new JsonObject
                {
                    ["signatureAlgorithm"] = "mldsa44",
                    ["wrappedSigningKey"] = wrappedSigningKey,
                    ["verifyingKey"] = Convert.ToBase64String(EncodeMlDsaKey(signingId, verifyingKey)),
                },
                ["securityState"] = new JsonObject
                {
                    ["securityState"] = Sign(signer, signingId, SecurityStateNamespace, security.Encode()),
                    ["securityVersion"] = LatestSecurityVersion,
                },
            };
        }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    private static string WrapSigningKey(ReadOnlySpan<byte> userKey, byte[] id, byte[] verifyingKey, byte[] seed)
    {
        var encoded = EncodeMlDsaKey(id, verifyingKey, seed);
        try { return BitwardenCoseCrypto.WrapAccountKey(encoded, userKey, signing: true); }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }

    private static byte[] EncodeMlDsaKey(byte[] id, byte[] verifyingKey, byte[]? seed = null)
    {
        var writer = new CborWriter();
        try
        {
            writer.WriteStartMap(seed is null ? 5 : 6);
            writer.WriteInt32(1);
            writer.WriteInt32(7); // COSE asymmetric key pair
            writer.WriteInt32(2);
            writer.WriteByteString(id);
            writer.WriteInt32(3);
            writer.WriteInt32(MlDsa44);
            writer.WriteInt32(4);
            writer.WriteStartArray(1);
            writer.WriteInt32(seed is null ? 2 : 1); // Verify or sign
            writer.WriteEndArray();
            writer.WriteInt32(-1);
            writer.WriteByteString(verifyingKey);
            if (seed is not null)
            {
                writer.WriteInt32(-2);
                writer.WriteByteString(seed);
            }
            writer.WriteEndMap();
            return writer.Encode();
        }
        finally { writer.Reset(); }
    }

    private static string Sign(ISigner signer, byte[] keyId, int signingNamespace, byte[] payload)
    {
        var headers = new CborWriter();
        headers.WriteStartMap(4);
        headers.WriteInt32(1);
        headers.WriteInt32(MlDsa44);
        headers.WriteInt32(3);
        headers.WriteInt32(CborContentType);
        headers.WriteInt32(4);
        headers.WriteByteString(keyId);
        headers.WriteInt32(SigningNamespaceHeader);
        headers.WriteInt32(signingNamespace);
        headers.WriteEndMap();
        var protectedHeader = headers.Encode();
        signer.BlockUpdate(SignatureMessage(protectedHeader, payload));

        var envelope = new CborWriter();
        envelope.WriteStartArray(4);
        envelope.WriteByteString(protectedHeader);
        envelope.WriteStartMap(0);
        envelope.WriteEndMap();
        envelope.WriteByteString(payload);
        envelope.WriteByteString(signer.GenerateSignature());
        envelope.WriteEndArray();
        return Convert.ToBase64String(envelope.Encode());
    }

    public static ulong Verify(ReadOnlySpan<byte> userKey, string wrappedSigningKey, string wrappedPrivateKey,
        string signedPublicKey, string signedSecurityState, ulong minimumVersion)
    {
        try
        {
            // Derive trust from the authenticated private seed, independently of server metadata.
            var signingKey = BitwardenCoseCrypto.UnwrapAccountKey(wrappedSigningKey, userKey, signing: true);
            VerificationKey verifier;
            try { verifier = ReadSigningKey(signingKey); }
            finally { CryptographicOperations.ZeroMemory(signingKey); }

            var publicKey = VerifySignature(signedPublicKey, verifier, PublicKeyNamespace);
            using var encryptionKey = ReadEncryptionKey(publicKey);
            var privateKey = BitwardenCoseCrypto.UnwrapAccountKey(wrappedPrivateKey, userKey, signing: false);
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey(privateKey, out var consumed);
                if (consumed != privateKey.Length
                    || !rsa.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(encryptionKey.ExportSubjectPublicKeyInfo()))
                    throw Invalid();
            }
            finally { CryptographicOperations.ZeroMemory(privateKey); }

            var version = ReadSecurityVersion(VerifySignature(signedSecurityState, verifier, SecurityStateNamespace));
            if (version < Math.Max(1UL, minimumVersion) || version > LatestSecurityVersion) throw Invalid();
            return version;
        }
        catch (Exception error) when (error is CborContentException or FormatException or InvalidOperationException
            or ArgumentException or OverflowException)
        { throw Invalid(error); }
    }

    private sealed record VerificationKey(int Algorithm, byte[] Id, ISigner Verifier);

    private static VerificationKey ReadSigningKey(byte[] encoded)
    {
        var reader = Reader(encoded);
        if (reader.ReadStartMap() != 6) throw Invalid();
        byte[]? id = null;
        byte[]? seed = null;
        byte[]? publicKey = null;
        var type = 0;
        var algorithm = 0;
        var curve = 0;
        var seedLabel = 0;
        try
        {
            for (var field = 0; field < 6; field++)
            {
                var label = reader.ReadInt32();
                switch (label)
                {
                    case 1: type = reader.ReadInt32(); break;
                    case 2: id = reader.ReadByteString(); break;
                    case 3: algorithm = reader.ReadInt32(); break;
                    case 4:
                        if (reader.ReadStartArray() != 1 || reader.ReadInt32() != 1) throw Invalid();
                        reader.ReadEndArray();
                        break;
                    case -1:
                        if (reader.PeekState() == CborReaderState.ByteString) publicKey = reader.ReadByteString();
                        else curve = reader.ReadInt32();
                        break;
                    case -2 or -4:
                        if (seed is not null) throw Invalid();
                        seedLabel = label;
                        seed = reader.ReadByteString();
                        break;
                    default: throw Invalid();
                }
            }
            reader.ReadEndMap();
            if (reader.BytesRemaining != 0 || id?.Length != 16 || seed?.Length != 32) throw Invalid();

            if (type == 1 && algorithm == EdDsa && curve == 6 && publicKey is null && seedLabel == -4)
            {
                var ed25519 = new Ed25519Signer();
                ed25519.Init(false, new Ed25519PrivateKeyParameters(seed).GeneratePublicKey());
                return new(algorithm, id, ed25519);
            }
            if (type == 7 && algorithm == MlDsa44 && publicKey?.Length == 1312 && seedLabel == -2)
            {
                var parameters = MLDsaParameters.ml_dsa_44;
                var derived = MLDsaPrivateKeyParameters.FromSeed(parameters, seed).GetPublicKey();
                if (!CryptographicOperations.FixedTimeEquals(derived.GetEncoded(), publicKey)) throw Invalid();
                var mlDsa = new MLDsaSigner(parameters, deterministic: false);
                mlDsa.Init(false, derived);
                return new(algorithm, id, mlDsa);
            }
            throw Invalid();
        }
        finally { if (seed is not null) CryptographicOperations.ZeroMemory(seed); }
    }

    private static byte[] VerifySignature(string value, VerificationKey key, int signingNamespace)
    {
        if (value.Length > MaxEnvelopeLength) throw Invalid();
        var reader = Reader(Convert.FromBase64String(value));
        if (reader.ReadStartArray() != 4) throw Invalid();
        var protectedHeader = reader.ReadByteString();
        if (reader.ReadStartMap() != 0) throw Invalid();
        reader.ReadEndMap();
        var payload = reader.ReadByteString();
        var signature = reader.ReadByteString();
        reader.ReadEndArray();
        if (reader.BytesRemaining != 0 || signature.Length != key.Verifier.GetMaxSignatureSize()) throw Invalid();

        var headers = Reader(protectedHeader);
        if (headers.ReadStartMap() != 4) throw Invalid();
        for (var field = 0; field < 4; field++)
        {
            var valid = headers.ReadInt32() switch
            {
                1 => headers.ReadInt32() == key.Algorithm,
                3 => headers.ReadInt32() == CborContentType,
                4 => CryptographicOperations.FixedTimeEquals(headers.ReadByteString(), key.Id),
                SigningNamespaceHeader => headers.ReadInt32() == signingNamespace,
                _ => false,
            };
            if (!valid) throw Invalid();
        }
        headers.ReadEndMap();
        if (headers.BytesRemaining != 0) throw Invalid();

        key.Verifier.BlockUpdate(SignatureMessage(protectedHeader, payload));
        if (!key.Verifier.VerifySignature(signature)) throw Invalid();
        return payload;
    }

    private static byte[] SignatureMessage(byte[] protectedHeader, byte[] payload)
    {
        var message = new CborWriter();
        message.WriteStartArray(4);
        message.WriteTextString("Signature1");
        message.WriteByteString(protectedHeader);
        message.WriteByteString([]);
        message.WriteByteString(payload);
        message.WriteEndArray();
        return message.Encode();
    }

    private static RSA ReadEncryptionKey(byte[] payload)
    {
        var reader = Reader(payload);
        if (reader.ReadStartMap() != 3) throw Invalid();
        byte[]? encoded = null;
        for (var field = 0; field < 3; field++)
        {
            switch (reader.ReadTextString())
            {
                case "algorithm" or "contentFormat":
                    if (reader.ReadInt32() != 0) throw Invalid();
                    break;
                case "publicKey": encoded = reader.ReadByteString(); break;
                default: throw Invalid();
            }
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0 || encoded is null) throw Invalid();
        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(encoded, out var consumed);
            if (consumed != encoded.Length || rsa.KeySize < 2048) throw Invalid();
            return rsa;
        }
        catch { rsa.Dispose(); throw; }
    }

    private static ulong ReadSecurityVersion(byte[] payload)
    {
        var reader = Reader(payload);
        var fields = reader.ReadStartMap();
        if (fields is not (1 or 2)) throw Invalid();
        ulong version = 0;
        for (var field = 0; field < fields; field++)
        {
            switch (reader.ReadTextString())
            {
                case "version": version = reader.ReadUInt64(); break;
                case "identityId": if (reader.ReadByteString().Length != 16) throw Invalid(); break;
                default: throw Invalid();
            }
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0) throw Invalid();
        return version;
    }

    private static CborReader Reader(byte[] data) => new(data, CborConformanceMode.Strict);

    private static CryptographicException Invalid(Exception? inner = null) =>
        new("The Bitwarden V2 account cryptographic state is invalid or unsupported.", inner);
}
