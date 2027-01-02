using System.Formats.Cbor;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Arcwarden.Core;

internal static class BitwardenCoseCrypto
{
    private const int XaesAlgorithm = -70010;
    private const int AesGcmAlgorithm = 3;
    private const int XChaChaAlgorithm = -70000;
    private const string PaddedCbor = "application/x.bitwarden.cbor-padded";
    private const int KeySize = 32;
    private const int KeyIdSize = 16;
    private const int NonceSize = 24;
    private const int TagSize = 16;
    private const string PaddedText = "application/x.bitwarden.utf8-padded";
    private const string LegacyKey = "application/x.bitwarden.legacy-key";
    private const int OctetStream = 42;
    private const int CoseKey = 101;
    private const int Pkcs8 = 284;

    private enum Operation { Encrypt = 3, Decrypt = 4, WrapKey = 5, UnwrapKey = 6 }
    private enum Content { Text, Binary, Legacy, Cose, PrivateKey }

    private sealed record KeyMaterial(byte[] Secret, byte[] Id, int Operations, int Algorithm) : IDisposable
    {
        public void Require(Operation operation)
        {
            if ((Operations & (1 << (int)operation)) == 0) throw Invalid();
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(Secret);
    }

    public static byte[] CreateAccountKey()
    {
        Span<byte> secret = stackalloc byte[KeySize];
        RandomNumberGenerator.Fill(secret);
        var writer = new CborWriter();
        try
        {
            writer.WriteStartMap(5);
            writer.WriteInt32(1);
            writer.WriteInt32(4);
            writer.WriteInt32(2);
            writer.WriteByteString(RandomNumberGenerator.GetBytes(KeyIdSize));
            writer.WriteInt32(3);
            writer.WriteInt32(XaesAlgorithm);
            writer.WriteInt32(4);
            writer.WriteStartArray(4);
            writer.WriteInt32((int)Operation.Encrypt);
            writer.WriteInt32((int)Operation.Decrypt);
            writer.WriteInt32((int)Operation.WrapKey);
            writer.WriteInt32((int)Operation.UnwrapKey);
            writer.WriteEndArray();
            writer.WriteInt32(-1);
            writer.WriteByteString(secret);
            writer.WriteEndMap();
            var encoded = writer.Encode();
            try { return Pad(encoded, Math.Max(65, encoded.Length + 1)); }
            finally { CryptographicOperations.ZeroMemory(encoded); }
        }
        finally
        {
            writer.Reset();
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public static string WrapAccountKey(ReadOnlySpan<byte> inner, ReadOnlySpan<byte> encoded, bool signing)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.WrapKey);
        return Seal(inner, key, signing ? Content.Cose : Content.PrivateKey);
    }

    public static void ValidateKey(ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
    }

    public static bool MatchesKeyId(ReadOnlySpan<byte> encoded, string value)
    {
        using var key = ReadPaddedKey(encoded);
        if (value.Length != KeyIdSize * 2) return false;
        try { return CryptographicOperations.FixedTimeEquals(key.Id, Convert.FromHexString(value)); }
        catch (FormatException) { return false; }
    }

    public static byte[] DecryptText(string value, ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.Decrypt);
        var clear = Open(value, key, out var format);
        try
        {
            if (format != Content.Text || clear.Length % 32 != 0) throw Invalid();
            var unpadded = Unpad(clear);
            if (clear.Length - unpadded.Length > 32) throw Invalid();
            return unpadded.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    public static string EncryptText(ReadOnlySpan<byte> text, ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.Encrypt);
        var clear = Pad(text, checked((text.Length / 32 + 1) * 32));
        try { return Seal(clear, key, Content.Text); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    public static byte[] DecryptOctetStream(string value, ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.Decrypt);
        var clear = Open(value, key, out var format);
        if (format == Content.Binary) return clear;
        CryptographicOperations.ZeroMemory(clear);
        throw Invalid();
    }

    public static string EncryptOctetStream(ReadOnlySpan<byte> data, ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.Encrypt);
        return Seal(data, key, Content.Binary);
    }

    public static byte[] UnwrapKey(string value, ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.UnwrapKey);
        var clear = Open(value, key, out var format);
        try
        {
            if (format == Content.Legacy)
            {
                if (clear.Length is not (32 or 64)) ValidateKey(clear);
                return clear.ToArray();
            }
            if (format != Content.Cose) throw Invalid();
            using var inner = ReadKey(clear);
            return Pad(clear, Math.Max(65, clear.Length + 1));
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    public static string WrapKey(ReadOnlySpan<byte> inner, ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.WrapKey);
        if (inner.Length is 32 or 64) return Seal(inner, key, Content.Legacy);
        using var validated = ReadPaddedKey(inner);
        return Seal(Unpad(inner), key, Content.Cose);
    }

    public static byte[] UnwrapAccountKey(string value, ReadOnlySpan<byte> encoded, bool signing)
    {
        if (value.Length > 16 * 1024) throw Invalid();
        using var key = ReadPaddedKey(encoded);
        key.Require(Operation.UnwrapKey);
        var clear = Open(value, key, out var format);
        if (format == (signing ? Content.Cose : Content.PrivateKey)) return clear;
        CryptographicOperations.ZeroMemory(clear);
        throw Invalid();
    }

    private static KeyMaterial ReadPaddedKey(ReadOnlySpan<byte> encoded, bool contentKey = false)
    {
        if (encoded.Length is <= 64 or > 256) throw Invalid();
        var bytes = Unpad(encoded).ToArray();
        try { return ReadKey(bytes, contentKey); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static KeyMaterial ReadKey(byte[] bytes, bool contentKey = false)
    {
        if (bytes.Length > 255) throw Invalid();
        byte[]? secret = null;
        try
        {
            var reader = new CborReader(bytes, CborConformanceMode.Strict);
            if (reader.ReadStartMap() is not (4 or 5)) throw Invalid();
            byte[]? id = null;
            var kind = 0;
            var algorithm = 0;
            var operations = 0;
            while (reader.PeekState() != CborReaderState.EndMap)
            {
                switch (reader.ReadInt32())
                {
                    case 1: kind = reader.ReadInt32(); break;
                    case 2: id = reader.ReadByteString(); break;
                    case 3: algorithm = reader.ReadInt32(); break;
                    case 4: operations = ReadOperations(reader); break;
                    case -1 when secret is null: secret = reader.ReadByteString(); break;
                    default: throw Invalid();
                }
            }
            reader.ReadEndMap();
            var supported = algorithm == XaesAlgorithm || contentKey && algorithm is AesGcmAlgorithm or XChaChaAlgorithm;
            if (reader.BytesRemaining != 0 || kind != 4 || !supported
                || id is not { Length: KeyIdSize } || secret is not { Length: KeySize }) throw Invalid();
            var key = new KeyMaterial(secret, id, operations, algorithm);
            secret = null;
            return key;
        }
        catch (Exception error) when (error is CborContentException or FormatException or InvalidOperationException or OverflowException)
        { throw Invalid(error); }
        finally { if (secret is not null) CryptographicOperations.ZeroMemory(secret); }
    }

    private static int ReadOperations(CborReader reader)
    {
        if (reader.ReadStartArray() is not (>= 0 and <= 4)) throw Invalid();
        var operations = 0;
        while (reader.PeekState() != CborReaderState.EndArray)
        {
            var operation = reader.ReadInt32();
            if (operation is < 3 or > 6 || (operations & (1 << operation)) != 0) throw Invalid();
            operations |= 1 << operation;
        }
        reader.ReadEndArray();
        return operations;
    }

    private static byte[] Open(string value, KeyMaterial key, out Content format)
    {
        if (!value.StartsWith("7.", StringComparison.Ordinal)) throw Invalid();
        try
        {
            var envelope = new CborReader(Convert.FromBase64String(value[2..]), CborConformanceMode.Strict);
            if (envelope.ReadStartArray() != 3) throw Invalid();
            var header = envelope.ReadByteString();
            format = ReadHeader(header, key.Id);
            return DecryptPayload(envelope, key, header);
        }
        catch (Exception error) when (error is CborContentException or FormatException or InvalidOperationException or OverflowException)
        { throw Invalid(error); }
    }

    public static string KeyId(ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
        return Convert.ToHexStringLower(key.Id);
    }

    public static (string Envelope, string WrappedKey) SealVaultItem(ReadOnlySpan<byte> clear, ReadOnlySpan<byte> itemKey)
    {
        if (clear.Length > 2 * 1024 * 1024) throw Invalid();
        var secret = RandomNumberGenerator.GetBytes(KeySize);
        var id = RandomNumberGenerator.GetBytes(KeyIdSize);
        byte[]? encoded = null, paddedKey = null, padded = null;
        try
        {
            var coseKey = new CborWriter();
            coseKey.WriteStartMap(5);
            coseKey.WriteInt32(1); coseKey.WriteInt32(4);
            coseKey.WriteInt32(2); coseKey.WriteByteString(id);
            coseKey.WriteInt32(3); coseKey.WriteInt32(AesGcmAlgorithm);
            coseKey.WriteInt32(4);
            coseKey.WriteStartArray(2);
            coseKey.WriteInt32((int)Operation.Decrypt);
            coseKey.WriteInt32((int)Operation.Encrypt);
            coseKey.WriteEndArray();
            coseKey.WriteInt32(-1); coseKey.WriteByteString(secret);
            coseKey.WriteEndMap();
            encoded = coseKey.Encode();
            coseKey.Reset();

            string wrappedKey;
            if (itemKey.Length == 64)
            {
                paddedKey = Pad(encoded, Math.Max(65, encoded.Length + 1));
                wrappedKey = BitwardenCrypto.EncryptMessage(paddedKey, itemKey);
            }
            else
            {
                using var wrappingKey = ReadPaddedKey(itemKey);
                wrappingKey.Require(Operation.WrapKey);
                wrappedKey = Seal(encoded, wrappingKey, Content.Cose);
            }

            var protectedHeader = new CborWriter();
            protectedHeader.WriteStartMap(5);
            protectedHeader.WriteInt32(1); protectedHeader.WriteInt32(AesGcmAlgorithm);
            protectedHeader.WriteInt32(3); protectedHeader.WriteTextString(PaddedCbor);
            protectedHeader.WriteInt32(4); protectedHeader.WriteByteString(id);
            protectedHeader.WriteInt32(-80002); protectedHeader.WriteInt32(2);
            protectedHeader.WriteInt32(-80001); protectedHeader.WriteInt32(1);
            protectedHeader.WriteEndMap();
            var header = protectedHeader.Encode();

            padded = Pad(clear, checked((clear.Length / 64 + 1) * 64));
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = new byte[padded.Length + TagSize];
            using var aes = new AesGcm(secret, TagSize);
            aes.Encrypt(nonce, padded, ciphertext.AsSpan(0, padded.Length), ciphertext.AsSpan(padded.Length), AssociatedData(header));
            return (Convert.ToBase64String(EncodeEnvelope(header, nonce, ciphertext)), wrappedKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (encoded is not null) CryptographicOperations.ZeroMemory(encoded);
            if (paddedKey is not null) CryptographicOperations.ZeroMemory(paddedKey);
            if (padded is not null) CryptographicOperations.ZeroMemory(padded);
        }
    }


    public static byte[] UnsealVaultItem(string envelope, string wrappedKey, ReadOnlySpan<byte> itemKey)
    {
        if (envelope.Length > 4 * 1024 * 1024 || wrappedKey.Length > 1024) throw Invalid();
        var key = UnwrapContentKey(wrappedKey, itemKey);
        try
        {
            key.Require(Operation.Decrypt);
            var message = new CborReader(Convert.FromBase64String(envelope), CborConformanceMode.Strict);
            if (message.ReadStartArray() != 3) throw Invalid();
            var header = message.ReadByteString();
            ValidateVaultItemHeader(header, key);
            var clear = DecryptPayload(message, key, header);
            try { return Unpad(clear).ToArray(); }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        catch (Exception error) when (error is CborContentException or FormatException or InvalidOperationException or OverflowException)
        { throw Invalid(error); }
        finally { key.Dispose(); }
    }

    private static KeyMaterial UnwrapContentKey(string wrapped, ReadOnlySpan<byte> itemKey)
    {
        if (wrapped.StartsWith("2.", StringComparison.Ordinal))
        {
            var padded = BitwardenCrypto.Decrypt(wrapped, itemKey);
            try { return ReadPaddedKey(padded, contentKey: true); }
            finally { CryptographicOperations.ZeroMemory(padded); }
        }
        using var wrappingKey = ReadPaddedKey(itemKey);
        wrappingKey.Require(Operation.UnwrapKey);
        var clear = Open(wrapped, wrappingKey, out var format);
        try
        {
            return format switch
            {
                Content.Cose => ReadKey(clear, contentKey: true),
                Content.Legacy => ReadPaddedKey(clear, contentKey: true),
                _ => throw Invalid(),
            };
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private static void ValidateVaultItemHeader(byte[] header, KeyMaterial key)
    {
        var reader = new CborReader(header, CborConformanceMode.Strict);
        if (reader.ReadStartMap() is not (>= 3 and <= 5)) throw Invalid();
        var algorithm = false;
        var content = false;
        var id = false;
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            switch (reader.ReadInt32())
            {
                case 1: algorithm = reader.ReadInt32() == key.Algorithm; break;
                case 3: content = reader.ReadTextString() == PaddedCbor; break;
                case 4: id = CryptographicOperations.FixedTimeEquals(reader.ReadByteString(), key.Id); break;
                // Some early envelopes omit these labels. Present values must match the intended use.
                case -80002 when reader.ReadInt32() == 2: break;
                case -80001 when reader.ReadInt32() == 1: break;
                default: throw Invalid();
            }
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0 || !algorithm || !content || !id) throw Invalid();
    }

    private static byte[] DecryptPayload(CborReader envelope, KeyMaterial key, byte[] header)
    {
        if (envelope.ReadStartMap() != 1 || envelope.ReadInt32() != 5) throw Invalid();
        var nonce = envelope.ReadByteString();
        envelope.ReadEndMap();
        var ciphertext = envelope.ReadByteString();
        envelope.ReadEndArray();
        var nonceSize = key.Algorithm == AesGcmAlgorithm ? 12 : NonceSize;
        if (envelope.BytesRemaining != 0 || nonce.Length != nonceSize || ciphertext.Length < TagSize) throw Invalid();

        var clear = new byte[ciphertext.Length - TagSize];
        var associatedData = AssociatedData(header);
        Span<byte> subkey = stackalloc byte[KeySize];
        try
        {
            switch (key.Algorithm)
            {
                case XaesAlgorithm:
                    DeriveSubkey(key.Secret, nonce, subkey);
                    using (var xaes = new AesGcm(subkey, TagSize))
                        xaes.Decrypt(nonce.AsSpan(12), ciphertext.AsSpan(0, clear.Length), ciphertext.AsSpan(clear.Length), clear, associatedData);
                    break;
                case AesGcmAlgorithm:
                    using (var aes = new AesGcm(key.Secret, TagSize))
                        aes.Decrypt(nonce, ciphertext.AsSpan(0, clear.Length), ciphertext.AsSpan(clear.Length), clear, associatedData);
                    break;
                case XChaChaAlgorithm:
                    var xchacha = new XChaCha20Poly1305();
                    xchacha.Init(false, new AeadParameters(new KeyParameter(key.Secret), TagSize * 8, nonce, associatedData));
                    var written = xchacha.ProcessBytes(ciphertext, 0, ciphertext.Length, clear, 0);
                    if (written + xchacha.DoFinal(clear, written) != clear.Length) throw Invalid();
                    break;
                default: throw Invalid();
            }
            return clear;
        }
        catch (InvalidCipherTextException error)
        {
            CryptographicOperations.ZeroMemory(clear);
            throw Invalid(error);
        }
        catch { CryptographicOperations.ZeroMemory(clear); throw; }
        finally { CryptographicOperations.ZeroMemory(subkey); }
    }


    private static Content ReadHeader(byte[] header, byte[] expectedId)
    {
        var reader = new CborReader(header, CborConformanceMode.Strict);
        if (reader.ReadStartMap() != 3) throw Invalid();
        var algorithm = 0;
        Content? format = null;
        byte[]? id = null;
        for (var field = 0; field < 3; field++)
        {
            switch (reader.ReadInt32())
            {
                case 1: algorithm = reader.ReadInt32(); break;
                case 3: format = ReadFormat(reader); break;
                case 4: id = reader.ReadByteString(); break;
                default: throw Invalid();
            }
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0 || algorithm != XaesAlgorithm || format is null
            || id is null || !CryptographicOperations.FixedTimeEquals(id, expectedId)) throw Invalid();
        return format.Value;
    }

    private static Content ReadFormat(CborReader reader)
    {
        if (reader.PeekState() == CborReaderState.UnsignedInteger)
            return reader.ReadInt32() switch
            {
                OctetStream => Content.Binary,
                CoseKey => Content.Cose,
                Pkcs8 => Content.PrivateKey,
                _ => throw Invalid(),
            };
        return reader.ReadTextString() switch
        {
            PaddedText => Content.Text,
            LegacyKey => Content.Legacy,
            _ => throw Invalid(),
        };
    }

    private static string Seal(ReadOnlySpan<byte> clear, KeyMaterial key, Content content)
    {
        var protectedHeader = new CborWriter();
        protectedHeader.WriteStartMap(3);
        protectedHeader.WriteInt32(1);
        protectedHeader.WriteInt32(XaesAlgorithm);
        protectedHeader.WriteInt32(3);
        switch (content)
        {
            case Content.Text: protectedHeader.WriteTextString(PaddedText); break;
            case Content.Binary: protectedHeader.WriteInt32(OctetStream); break;
            case Content.Legacy: protectedHeader.WriteTextString(LegacyKey); break;
            case Content.Cose: protectedHeader.WriteInt32(CoseKey); break;
            case Content.PrivateKey: protectedHeader.WriteInt32(Pkcs8); break;
            default: throw Invalid();
        }
        protectedHeader.WriteInt32(4);
        protectedHeader.WriteByteString(key.Id);
        protectedHeader.WriteEndMap();
        var header = protectedHeader.Encode();
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[checked(clear.Length + TagSize)];
        Span<byte> subkey = stackalloc byte[KeySize];
        try
        {
            DeriveSubkey(key.Secret, nonce, subkey);
            using var aead = new AesGcm(subkey, TagSize);
            aead.Encrypt(nonce.AsSpan(12), clear, ciphertext.AsSpan(0, clear.Length), ciphertext.AsSpan(clear.Length), AssociatedData(header));
        }
        finally { CryptographicOperations.ZeroMemory(subkey); }

        return "7." + Convert.ToBase64String(EncodeEnvelope(header, nonce, ciphertext));
    }

    private static byte[] EncodeEnvelope(byte[] header, byte[] nonce, byte[] ciphertext)
    {
        var envelope = new CborWriter();
        envelope.WriteStartArray(3);
        envelope.WriteByteString(header);
        envelope.WriteStartMap(1);
        envelope.WriteInt32(5);
        envelope.WriteByteString(nonce);
        envelope.WriteEndMap();
        envelope.WriteByteString(ciphertext);
        envelope.WriteEndArray();
        return envelope.Encode();
    }

    private static byte[] AssociatedData(byte[] header)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(3);
        writer.WriteTextString("Encrypt0");
        writer.WriteByteString(header);
        writer.WriteByteString([]);
        writer.WriteEndArray();
        return writer.Encode();
    }

    // C2SP XAES-256-GCM uses two single-block CMAC outputs as the GCM key.
    internal static void DeriveSubkey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, Span<byte> result)
    {
        using var aes = Aes.Create();
        aes.SetKey(key);
        Span<byte> l = stackalloc byte[16];
        Span<byte> input = stackalloc byte[32];
        l.Clear();
        input.Clear();
        try
        {
            aes.EncryptEcb(input[..16], l, PaddingMode.None);
            var reduction = -(l[0] >> 7) & 0x87;
            for (var i = 0; i < 15; i++) l[i] = (byte)((l[i] << 1) | (l[i + 1] >> 7));
            l[^1] = (byte)((l[^1] << 1) ^ reduction);
            input[1] = 1;
            input[2] = (byte)'X';
            nonce[..12].CopyTo(input[4..16]);
            input[..16].CopyTo(input[16..]);
            input[17] = 2;
            for (var i = 0; i < input.Length; i++) input[i] ^= l[i % 16];
            aes.EncryptEcb(input, result, PaddingMode.None);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(l);
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static byte[] Pad(ReadOnlySpan<byte> value, int length)
    {
        var result = new byte[length];
        value.CopyTo(result);
        result.AsSpan(value.Length).Fill(checked((byte)(length - value.Length)));
        return result;
    }

    private static ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty || bytes[^1] == 0 || bytes[^1] > bytes.Length) throw Invalid();
        var pad = bytes[^1];
        if (bytes[^pad..].ContainsAnyExcept(pad)) throw Invalid();
        return bytes[..^pad];
    }

    private static CryptographicException Invalid(Exception? inner = null) => new("Invalid Bitwarden COSE data or key.", inner);
}
