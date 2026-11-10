using System.Formats.Cbor;
using System.Security.Cryptography;

namespace Bytewarden.Core;

internal static class BitwardenCoseCrypto
{
    private const int XaesAlgorithm = -70010;
    private const int KeySize = 32;
    private const int KeyIdSize = 16;
    private const int NonceSize = 24;
    private const int TagSize = 16;
    private const string PaddedText = "application/x.bitwarden.utf8-padded";
    private const string LegacyKey = "application/x.bitwarden.legacy-key";
    private const int CoseKey = 101;
    private const int Pkcs8 = 284;

    private enum Operation { Encrypt = 3, Decrypt = 4, WrapKey = 5, UnwrapKey = 6 }
    private enum Content { Text, Legacy, Cose, PrivateKey }

    private sealed record KeyMaterial(byte[] Secret, byte[] Id, int Operations) : IDisposable
    {
        public void Require(Operation operation)
        {
            if ((Operations & (1 << (int)operation)) == 0) throw Invalid();
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(Secret);
    }

    public static void ValidateKey(ReadOnlySpan<byte> encoded)
    {
        using var key = ReadPaddedKey(encoded);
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

    private static KeyMaterial ReadPaddedKey(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length is <= 64 or > 256) throw Invalid();
        var bytes = Unpad(encoded).ToArray();
        try { return ReadKey(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static KeyMaterial ReadKey(byte[] bytes)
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
            if (reader.BytesRemaining != 0 || kind != 4 || algorithm != XaesAlgorithm
                || id is not { Length: KeyIdSize } || secret is not { Length: KeySize }) throw Invalid();
            var key = new KeyMaterial(secret, id, operations);
            secret = null;
            return key;
        }
        catch (Exception error) when (error is CborContentException or InvalidOperationException or OverflowException)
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
            if (envelope.ReadStartMap() != 1 || envelope.ReadInt32() != 5) throw Invalid();
            var nonce = envelope.ReadByteString();
            envelope.ReadEndMap();
            var ciphertext = envelope.ReadByteString();
            envelope.ReadEndArray();
            if (envelope.BytesRemaining != 0 || nonce.Length != NonceSize || ciphertext.Length < TagSize) throw Invalid();
            var clear = new byte[ciphertext.Length - TagSize];
            Span<byte> subkey = stackalloc byte[KeySize];
            try
            {
                DeriveSubkey(key.Secret, nonce, subkey);
                using var aead = new AesGcm(subkey, TagSize);
                aead.Decrypt(nonce.AsSpan(12), ciphertext.AsSpan(0, clear.Length), ciphertext.AsSpan(clear.Length),
                    clear, AssociatedData(header));
                return clear;
            }
            catch { CryptographicOperations.ZeroMemory(clear); throw; }
            finally { CryptographicOperations.ZeroMemory(subkey); }
        }
        catch (Exception error) when (error is CborContentException or InvalidOperationException or OverflowException)
        { throw Invalid(error); }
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
        if (content == Content.Cose) protectedHeader.WriteInt32(CoseKey);
        else protectedHeader.WriteTextString(content == Content.Text ? PaddedText : LegacyKey);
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

        var envelope = new CborWriter();
        envelope.WriteStartArray(3);
        envelope.WriteByteString(header);
        envelope.WriteStartMap(1);
        envelope.WriteInt32(5);
        envelope.WriteByteString(nonce);
        envelope.WriteEndMap();
        envelope.WriteByteString(ciphertext);
        envelope.WriteEndArray();
        return "7." + Convert.ToBase64String(envelope.Encode());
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
