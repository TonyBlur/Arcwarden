using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace Bytewarden.Core;

public sealed class KeePassCredentialsException : Exception;

internal static class KeePassKdbx
{
    internal const int MaxKeyFileBytes = 1024 * 1024;
    private const int MaxHeaderBytes = 64 * 1024;
    private static readonly byte[] AesCipher = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");
    private static readonly byte[] ChaChaCipher = Convert.FromHexString("D6038A2B8B6F4CB5A524339A31DBB59A");
    private static readonly byte[] TwofishCipher = Convert.FromHexString("AD68F29F576F4BB9A36AD47AF965346C");
    private static readonly byte[] AesKdf = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA");
    private static readonly byte[] Argon2d = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");
    private static readonly byte[] Argon2id = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");

    internal static XDocument Read(byte[] data, string? password, byte[]? keyFile, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (data.Length > VaultSession.MaxTransferBytes) throw new VaultInputException();
        var reader = new KdbxReader(data);
        if (reader.UInt32() != 0x9AA2D903 || reader.UInt32() != 0xB54BFB67) throw new VaultInputException();
        var version = reader.UInt32();
        var modern = version is 0x00040000 or 0x00040001;
        if (!modern && version is not (0x00030000 or 0x00030001)) throw new VaultInputException();
        var fields = ReadHeader(ref reader, modern);
        var header = data.AsSpan(0, reader.Position);
        var headerHash = SHA256.HashData(header);
        if (modern && !CryptographicOperations.FixedTimeEquals(headerHash, reader.Take(32))) throw new VaultInputException();
        var compression = BinaryPrimitives.ReadUInt32LittleEndian(Field(fields, 3, 4).Span);
        if (compression > 1) throw new VaultInputException();
        var cipher = Field(fields, 2, 16).Span;
        var iv = Field(fields, 7, cipher.SequenceEqual(ChaChaCipher) ? 12 : 16).Span;
        var seed = Field(fields, 4, 32).Span;
        if (!cipher.SequenceEqual(AesCipher) && !cipher.SequenceEqual(ChaChaCipher) && !cipher.SequenceEqual(TwofishCipher))
            throw new VaultInputException();
        var composite = CompositeKey(password, keyFile);
        Span<byte> material = stackalloc byte[65];
        Span<byte> key = stackalloc byte[32];
        byte[]? transformed = null;
        byte[]? plaintext = null;
        try
        {
            transformed = modern ? TransformModern(composite, Field(fields, 11), cancellation)
                : TransformAes(composite, Field(fields, 5, 32).Span, ReadUInt64(Field(fields, 6, 8)), cancellation);
            seed.CopyTo(material);
            transformed.CopyTo(material[32..]);
            SHA256.HashData(material[..64], key);
            if (modern)
            {
                material[64] = 1;
                var hmacKey = SHA512.HashData(material);
                try
                {
                    if (!VerifyHmac(hmacKey, ulong.MaxValue, [], header, reader.Take(32))) throw new KeePassCredentialsException();
                    using var ciphertext = new MemoryStream();
                    ReadBlocks(ref reader, ciphertext, hmacKey, cancellation);
                    plaintext = Decrypt(ciphertext.GetBuffer().AsSpan(0, (int)ciphertext.Length), cipher, key, iv);
                }
                finally { CryptographicOperations.ZeroMemory(hmacKey); }
                using var input = new MemoryStream(plaintext, writable: false);
                return ReadPayload(input, compression, null, default, cancellation);
            }
            try { plaintext = Decrypt(reader.Remaining.Span, cipher, key, iv); }
            catch (Exception error) when (error is CryptographicException or InvalidCipherTextException)
            { throw new KeePassCredentialsException(); }
            var legacy = new KdbxReader(plaintext);
            if (!CryptographicOperations.FixedTimeEquals(legacy.Take(32), Field(fields, 9, 32).Span))
                throw new KeePassCredentialsException();
            using var payload = new MemoryStream();
            try
            {
                ReadBlocks(ref legacy, payload, null, cancellation);
                payload.Position = 0;
                return ReadPayload(payload, compression, fields, headerHash, cancellation);
            }
            finally { CryptographicOperations.ZeroMemory(payload.GetBuffer()); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(composite);
            CryptographicOperations.ZeroMemory(material);
            CryptographicOperations.ZeroMemory(key);
            if (transformed is not null) CryptographicOperations.ZeroMemory(transformed);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static Dictionary<byte, ReadOnlyMemory<byte>> ReadHeader(ref KdbxReader reader, bool modern)
    {
        var fields = new Dictionary<byte, ReadOnlyMemory<byte>>();
        while (reader.Position < MaxHeaderBytes)
        {
            var id = reader.Byte();
            var size = modern ? reader.Int32() : reader.UInt16();
            if (size < 0 || size > MaxHeaderBytes - reader.Position) throw new VaultInputException();
            var field = reader.Slice(size);
            // Writers have used different marker bytes. The authenticated header covers them in KDBX 4.
            if (id == 0 && field.Length == 4) return fields;
            if (id == 0 || !fields.TryAdd(id, field)) throw new VaultInputException();
        }
        throw new VaultInputException();
    }

    private static ReadOnlyMemory<byte> Field(Dictionary<byte, ReadOnlyMemory<byte>> fields, byte id, int? size = null)
    {
        if (!fields.TryGetValue(id, out var value) || (size is { } expected && expected != value.Length))
            throw new VaultInputException();
        return value;
    }

    private static byte[] CompositeKey(string? password, byte[]? keyFile)
    {
        Span<byte> components = stackalloc byte[64];
        byte[]? utf8 = null;
        byte[]? fileKey = null;
        try
        {
            var size = 0;
            if (password is not null)
            {
                utf8 = Encoding.UTF8.GetBytes(password);
                SHA256.HashData(utf8, components);
                size = 32;
            }
            if (keyFile is not null)
            {
                fileKey = ReadKeyFile(keyFile);
                fileKey.CopyTo(components[size..]);
                size += 32;
            }
            return SHA256.HashData(components[..size]);
        }
        finally
        {
            if (utf8 is not null) CryptographicOperations.ZeroMemory(utf8);
            if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey);
            CryptographicOperations.ZeroMemory(components);
        }
    }

    private static byte[] ReadKeyFile(byte[] keyFile)
    {
        if (keyFile.Length is <= 0 or > MaxKeyFileBytes) throw new VaultInputException();
        if (keyFile.Length == 32) return keyFile.ToArray();
        if (keyFile.Length == 64 && keyFile.All(value => char.IsAsciiHexDigit((char)value)))
            return Convert.FromHexString(Encoding.ASCII.GetString(keyFile));
        XElement? root = null;
        try
        {
            using var stream = new MemoryStream(keyFile, writable: false);
            using var reader = XmlReader.Create(stream, XmlSettings(MaxKeyFileBytes));
            root = XDocument.Load(reader).Root;
        }
        catch (XmlException) { }
        if (root?.Name != "KeyFile") return SHA256.HashData(keyFile);
        var version = root.Element("Meta")?.Element("Version")?.Value.Trim();
        var data = root.Element("Key")?.Element("Data") ?? throw new VaultInputException();
        byte[] key = version?.Split('.')[0] switch
        {
            "1" => Convert.FromBase64String(data.Value),
            "2" => Convert.FromHexString(string.Concat(data.Value.Where(c => !char.IsWhiteSpace(c)))),
            _ => throw new VaultInputException(),
        };
        if (key.Length == 32 && (version!.StartsWith('1') || ValidKeyFileHash(key, (string?)data.Attribute("Hash")))) return key;
        CryptographicOperations.ZeroMemory(key);
        throw new VaultInputException();
    }

    private static bool ValidKeyFileHash(byte[] key, string? hash)
    {
        if (hash?.Length != 8 || !hash.All(char.IsAsciiHexDigit)) return false;
        Span<byte> digest = stackalloc byte[32];
        try
        {
            SHA256.HashData(key, digest);
            return CryptographicOperations.FixedTimeEquals(digest[..4], Convert.FromHexString(hash));
        }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    private static byte[] TransformModern(byte[] composite, ReadOnlyMemory<byte> encoded, CancellationToken cancellation)
    {
        var reader = new KdbxReader(encoded);
        if (reader.UInt16() >> 8 != 1) throw new VaultInputException();
        var values = new Dictionary<string, (byte Type, ReadOnlyMemory<byte> Value)>(StringComparer.Ordinal);
        for (var type = reader.Byte(); type != 0; type = reader.Byte())
        {
            var name = Encoding.UTF8.GetString(reader.Take(reader.Int32()));
            if (!values.TryAdd(name, (type, reader.Slice(reader.Int32())))) throw new VaultInputException();
        }
        if (!reader.Remaining.IsEmpty) throw new VaultInputException();
        var algorithm = Get("$UUID", 0x42).Span;
        var salt = Get("S", 0x42);
        if (algorithm.SequenceEqual(AesKdf)) return TransformAes(composite, salt.Span, ReadUInt64(Get("R", 5)), cancellation);
        var variant = algorithm.SequenceEqual(Argon2d) ? Argon2Parameters.Argon2d
            : algorithm.SequenceEqual(Argon2id) ? Argon2Parameters.Argon2id : throw new VaultInputException();
        var memory = ReadUInt64(Get("M", 5));
        var iterations = ReadUInt64(Get("I", 5));
        var lanes = UInt("P");
        var version = UInt("V");
        // Bound work requested by unauthenticated file headers before allocating or deriving a key.
        if (salt.Length < 8 || memory is < 8192 or > (512UL * 1024 * 1024) || memory % 1024 != 0
            || iterations is < 1 or > 32 || memory * iterations > 2UL * 1024 * 1024 * 1024
            || lanes is < 1 or > 32 || memory / 1024 < (ulong)lanes * 8 || version is not (0x10 or 0x13)
            || values.ContainsKey("K") || values.ContainsKey("A"))
            throw new VaultInputException();
        cancellation.ThrowIfCancellationRequested();
        var generator = new Argon2BytesGenerator();
        generator.Init(new Argon2Parameters.Builder(variant).WithSalt(salt.ToArray()).WithVersion((int)version)
            .WithMemoryAsKB((int)(memory / 1024)).WithIterations((int)iterations).WithParallelism((int)lanes).Build());
        var result = new byte[32];
        try
        {
            generator.GenerateBytes(composite, result);
            cancellation.ThrowIfCancellationRequested();
            return result;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(result);
            throw;
        }

        ReadOnlyMemory<byte> Get(string name, byte type) => values.TryGetValue(name, out var value) && value.Type == type
            ? value.Value : throw new VaultInputException();

        uint UInt(string name) => Get(name, 4) is { Length: 4 } value
            ? BinaryPrimitives.ReadUInt32LittleEndian(value.Span) : throw new VaultInputException();
    }

    private static ulong ReadUInt64(ReadOnlyMemory<byte> value) => value.Length == 8
        ? BinaryPrimitives.ReadUInt64LittleEndian(value.Span) : throw new VaultInputException();

    private static byte[] TransformAes(byte[] composite, ReadOnlySpan<byte> seed, ulong rounds, CancellationToken cancellation)
    {
        if (seed.Length != 32 || rounds > 50_000_000) throw new VaultInputException();
        using var aes = Aes.Create();
        aes.SetKey(seed);
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var transform = aes.CreateEncryptor();
        var input = composite.ToArray();
        var output = new byte[32];
        try
        {
            for (ulong round = 0; round < rounds; round++)
            {
                if ((round & 0x3FFF) == 0) cancellation.ThrowIfCancellationRequested();
                transform.TransformBlock(input, 0, input.Length, output, 0);
                (input, output) = (output, input);
            }
            return SHA256.HashData(input);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(output);
        }
    }

    private static byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> cipher, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (cipher.SequenceEqual(AesCipher))
        {
            using var aes = Aes.Create();
            aes.SetKey(key);
            return aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
        }
        if (cipher.SequenceEqual(ChaChaCipher))
        {
            var stream = new ChaCha7539Engine();
            stream.Init(false, new ParametersWithIV(new KeyParameter(key), iv));
            var result = new byte[ciphertext.Length];
            stream.ProcessBytes(ciphertext, result);
            return result;
        }
        var twofish = new PaddedBufferedBlockCipher(new CbcBlockCipher(new TwofishEngine()));
        twofish.Init(false, new ParametersWithIV(new KeyParameter(key), iv));
        return twofish.DoFinal(ciphertext.ToArray());
    }

    private static void ReadBlocks(ref KdbxReader input, Stream output, byte[]? hmacKey, CancellationToken cancellation)
    {
        for (ulong index = 0; ; index++)
        {
            cancellation.ThrowIfCancellationRequested();
            if (hmacKey is null && input.UInt32() != index) throw new VaultInputException();
            var hash = input.Take(32);
            var length = input.Take(4);
            var block = input.Take(BinaryPrimitives.ReadInt32LittleEndian(length));
            if (hmacKey is not null)
            {
                if (!VerifyHmac(hmacKey, index, length, block, hash)) throw new VaultInputException();
            }
            else if (block.IsEmpty ? hash.ContainsAnyExcept((byte)0) : !CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(block)))
                throw new VaultInputException();
            if (block.IsEmpty)
            {
                if (!input.Remaining.IsEmpty) throw new VaultInputException();
                return;
            }
            output.Write(block);
        }
    }

    private static bool VerifyHmac(ReadOnlySpan<byte> key, ulong index, ReadOnlySpan<byte> length, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expected)
    {
        Span<byte> input = stackalloc byte[72];
        Span<byte> blockKey = stackalloc byte[64];
        BinaryPrimitives.WriteUInt64LittleEndian(input, index);
        key.CopyTo(input[8..]);
        SHA512.HashData(input, blockKey);
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, blockKey);
            if (!length.IsEmpty)
            {
                hmac.AppendData(input[..8]);
                hmac.AppendData(length);
            }
            hmac.AppendData(data);
            Span<byte> digest = stackalloc byte[32];
            hmac.GetHashAndReset(digest);
            return CryptographicOperations.FixedTimeEquals(digest, expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(blockKey);
        }
    }

    private static XDocument ReadPayload(Stream input, uint compression, Dictionary<byte, ReadOnlyMemory<byte>>? legacy,
        ReadOnlySpan<byte> headerHash, CancellationToken cancellation)
    {
        using var gzip = compression == 1 ? new GZipStream(input, CompressionMode.Decompress, leaveOpen: true) : null;
        using var clear = new MemoryStream();
        var buffer = new byte[65536];
        try
        {
            var payload = (Stream?)gzip ?? input;
            for (var count = payload.Read(buffer); count > 0; count = payload.Read(buffer))
            {
                cancellation.ThrowIfCancellationRequested();
                if (clear.Length + count > VaultSession.MaxTransferBytes) throw new VaultInputException();
                clear.Write(buffer, 0, count);
            }
            uint streamId;
            ReadOnlySpan<byte> streamSeed;
            if (legacy is null)
            {
                var inner = new KdbxReader(clear.GetBuffer().AsMemory(0, (int)clear.Length));
                uint? algorithm = null;
                ReadOnlyMemory<byte>? seed = null;
                while (true)
                {
                    var type = inner.Byte();
                    var field = inner.Slice(inner.Int32());
                    if (type == 0 && (field.IsEmpty || field.Span.SequenceEqual(new byte[] { 0, 0xD0, 0xAD, 0x0A }))) break;
                    if (type == 1 && field.Length == 4 && algorithm is null)
                        algorithm = BinaryPrimitives.ReadUInt32LittleEndian(field.Span);
                    else if (type == 2 && seed is null) seed = field;
                    else if (type != 3 || field.IsEmpty) throw new VaultInputException();
                }
                streamId = algorithm ?? throw new VaultInputException();
                streamSeed = seed is { } value ? value.Span : [];
                clear.Position = inner.Position;
            }
            else
            {
                streamId = BinaryPrimitives.ReadUInt32LittleEndian(Field(legacy, 10, 4).Span);
                streamSeed = Field(legacy, 8, 32).Span;
                clear.Position = 0;
            }
            using var xml = XmlReader.Create(clear, XmlSettings(VaultSession.MaxTransferBytes));
            var document = XDocument.Load(xml);
            if (legacy is not null && document.Root?.Element("Meta")?.Element("HeaderHash")?.Value is { Length: > 0 } stored
                && !CryptographicOperations.FixedTimeEquals(headerHash, Convert.FromBase64String(stored)))
                throw new VaultInputException();
            UnlockValues(document, streamId, streamSeed, cancellation);
            return document;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            CryptographicOperations.ZeroMemory(clear.GetBuffer());
        }
    }

    private static void UnlockValues(XDocument document, uint algorithm, ReadOnlySpan<byte> seed, CancellationToken cancellation)
    {
        var values = document.Descendants().Where(element => (string?)element.Attribute("Protected") == "True");
        if (algorithm == 0 && !values.Any()) return;
        if (algorithm is not (2 or 3) || seed.IsEmpty) throw new VaultInputException();
        byte[] material = algorithm == 2 ? SHA256.HashData(seed) : SHA512.HashData(seed);
        try
        {
            IStreamCipher stream = algorithm == 2 ? new Salsa20Engine() : new ChaCha7539Engine();
            ReadOnlySpan<byte> iv = algorithm == 2 ? [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A] : material.AsSpan(32, 12);
            stream.Init(false, new ParametersWithIV(new KeyParameter(material.AsSpan(0, 32)), iv));
            foreach (var element in values)
            {
                cancellation.ThrowIfCancellationRequested();
                if (element.HasElements) throw new VaultInputException();
                var bytes = Convert.FromBase64String(element.Value);
                try
                {
                    stream.ProcessBytes(bytes.AsSpan(), bytes.AsSpan());
                    // Legacy inlined attachments can also consume bytes from the protected stream.
                    if (element.Name == "Value" && element.Parent?.Name == "String")
                        element.Value = new UTF8Encoding(false, true).GetString(bytes);
                    element.Attribute("Protected")!.Remove();
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
        }
        finally { CryptographicOperations.ZeroMemory(material); }
    }

    private static XmlReaderSettings XmlSettings(int limit) =>
        new() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = limit };

    private ref struct KdbxReader(ReadOnlyMemory<byte> input)
    {
        public int Position { get; private set; }
        public ReadOnlyMemory<byte> Remaining => input[Position..];
        public ReadOnlyMemory<byte> Slice(int size)
        {
            if (size < 0 || size > input.Length - Position) throw new VaultInputException();
            var result = input.Slice(Position, size);
            Position += size;
            return result;
        }
        public ReadOnlySpan<byte> Take(int size) => Slice(size).Span;
        public byte Byte() => Take(1)[0];
        public ushort UInt16() => BinaryPrimitives.ReadUInt16LittleEndian(Take(2));
        public uint UInt32() => BinaryPrimitives.ReadUInt32LittleEndian(Take(4));
        public int Int32() => BinaryPrimitives.ReadInt32LittleEndian(Take(4));
    }
}