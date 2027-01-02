using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Renci.SshNet;
using Renci.SshNet.Common;
using Renci.SshNet.Security;

namespace Arcwarden.Core;

internal enum SshKeyImportProblem { Invalid, PassphraseRequired, WrongPassphraseOrDamaged, Unsupported }

internal sealed class SshKeyImportException(SshKeyImportProblem problem) : Exception("Could not import the SSH key.")
{
    internal SshKeyImportProblem Problem { get; } = problem;
}

internal sealed class VaultSshKey(string privateKey, string publicKey, string fingerprint)
{
    private const string OpenSshLabel = "OPENSSH PRIVATE KEY";
    private const string Ed25519Name = "ssh-ed25519";
    private const string RsaName = "ssh-rsa";
    private static ReadOnlySpan<byte> Magic => "openssh-key-v1\0"u8;
    internal const int MaxPemLength = 32768;
    internal string PrivateKey { get; } = privateKey;
    internal string PublicKey { get; } = publicKey;
    internal string Fingerprint { get; } = fingerprint;

    internal static byte[]? PublicKeyBlob(string? text)
    {
        if (text is null || text.Length > 4096) return null;
        var parts = text.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || parts[0] is not (Ed25519Name or RsaName)) return null;
        try
        {
            var data = Convert.FromBase64String(parts[1]);
            return ParsePublicKey(data) == parts[0] ? data : null;
        }
        catch (FormatException) { return null; }
    }

    internal static string? ParsePublicKey(ReadOnlySpan<byte> data)
    {
        try
        {
            var algorithm = ReadString(ref data);
            if (algorithm.SequenceEqual("ssh-ed25519"u8))
                return ReadString(ref data).Length == Ed25519.PublicKeySize && data.IsEmpty ? Ed25519Name : null;
            if (!algorithm.SequenceEqual("ssh-rsa"u8)) return null;
            var exponent = ReadString(ref data);
            var modulus = ReadString(ref data);
            return data.IsEmpty && ExponentValid(exponent) && PositiveMpint(modulus) && modulus.Length is >= 128 and <= 1025
                ? RsaName : null;
        }
        catch (SshKeyImportException) { return null; }
    }

    private static bool PositiveMpint(ReadOnlySpan<byte> number) => !number.IsEmpty && (number[0] & 0x80) == 0
        && (number[0] != 0 || (number.Length > 1 && (number[1] & 0x80) != 0));

    private static bool ExponentValid(ReadOnlySpan<byte> value) =>
        PositiveMpint(value) && value.Length <= 8 && (value[^1] & 1) == 1 && value is not [1];

    internal static byte[]? Sign(string privateKey, SshAgentSignRequest request)
    {
        if (privateKey.Length is 0 or > MaxPemLength) return null;
        var pem = privateKey.AsSpan().Trim();
        if (!PemEncoding.TryFind(pem, out var fields) || !pem[fields.Label].SequenceEqual(OpenSshLabel)
            || fields.Location.Start.GetOffset(pem.Length) != 0 || fields.Location.End.GetOffset(pem.Length) != pem.Length)
            return null;

        var decoded = new byte[fields.DecodedDataLength];
        byte[]? normalized = null;
        try
        {
            if (!Convert.TryFromBase64Chars(pem[fields.Base64Data], decoded, out var count) || count != decoded.Length
                || !InspectOpenSsh(decoded, out var encrypted).SequenceEqual(request.PublicKey) || encrypted)
                return null;

            var wrapped = PemEncoding.Write(OpenSshLabel, decoded);
            try { normalized = Encoding.UTF8.GetBytes(wrapped); }
            finally { Array.Clear(wrapped); }
            using var stream = new MemoryStream(normalized, writable: false);
            using var keyFile = new PrivateKeyFile(stream);
            if (keyFile.Key is not ED25519Key && keyFile.Key is not RsaKey { KeyLength: >= 1024 and <= 8192, D.Sign: > 0 })
                return null;
            var algorithm = request.Algorithm is Ed25519Name or "rsa-sha2-256" or "rsa-sha2-512"
                ? keyFile.HostKeyAlgorithms.FirstOrDefault(candidate => candidate.Name == request.Algorithm)
                : null;
            if (algorithm is null || !algorithm.Data.AsSpan().SequenceEqual(request.PublicKey)) return null;
            var signature = algorithm.Sign(request.Data);
            return algorithm.VerifySignature(request.Data, signature) ? signature : null;
        }
        catch (Exception error) when (error is SshKeyImportException or SshException or ArgumentException or CryptographicException
            or FormatException or InvalidOperationException or IndexOutOfRangeException or ArithmeticException
            or IOException or GeneralSecurityException or CryptoException or NotSupportedException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decoded);
            if (normalized is not null) CryptographicOperations.ZeroMemory(normalized);
        }
    }
    internal static VaultSshKey Generate()
    {
        var seed = RandomNumberGenerator.GetBytes(Ed25519.SecretKeySize);
        try { return EncodeEd25519(seed); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    internal static VaultSshKey Import(string text, string? passphrase = null)
    {
        if (text.Length is 0 or > MaxPemLength) throw new SshKeyImportException(SshKeyImportProblem.Invalid);
        var pem = text.AsSpan().Trim();
        if (!PemEncoding.TryFind(pem, out var fields) || fields.Location.Start.GetOffset(pem.Length) != 0
            || fields.Location.End.GetOffset(pem.Length) != pem.Length || fields.DecodedDataLength == 0)
            throw new SshKeyImportException(SshKeyImportProblem.Invalid);
        var label = pem[fields.Label].ToString();
        if (label is not (OpenSshLabel or "PRIVATE KEY" or "ENCRYPTED PRIVATE KEY"))
            throw new SshKeyImportException(SshKeyImportProblem.Unsupported);

        var blob = new byte[fields.DecodedDataLength];
        byte[]? input = null;
        var encrypted = label == "ENCRYPTED PRIVATE KEY";
        try
        {
            if (!Convert.TryFromBase64Chars(pem[fields.Base64Data], blob, out var count) || count != blob.Length)
                throw new SshKeyImportException(SshKeyImportProblem.Invalid);
            ReadOnlySpan<byte> expectedPublic = default;
            if (label == OpenSshLabel)
                expectedPublic = InspectOpenSsh(blob, out encrypted);
            else if (encrypted)
                ValidatePkcs8Cost(blob);
            if (encrypted && string.IsNullOrEmpty(passphrase))
                throw new SshKeyImportException(SshKeyImportProblem.PassphraseRequired);

            if (label != OpenSshLabel) return ImportPkcs8(blob, encrypted ? passphrase : null);

            // Normalize line wrapping before handing the file to the parser.
            var normalized = PemEncoding.Write(label, blob);
            try { input = Encoding.UTF8.GetBytes(normalized); }
            finally { Array.Clear(normalized); }
            using var stream = new MemoryStream(input, writable: false);
            using var keyFile = new PrivateKeyFile(stream, encrypted ? passphrase : null);
            var material = keyFile.Key switch
            {
                ED25519Key key => FromImportedEd25519(key),
                RsaKey key when key.KeyLength is >= 1024 and <= 8192 && key.D.Sign > 0 =>
                    EncodeRsa(key.Modulus, key.Exponent, key.D, key.InverseQ, key.P, key.Q, number => number.ToByteArray(isBigEndian: true)),
                _ => throw new SshKeyImportException(SshKeyImportProblem.Unsupported),
            };
            if (!expectedPublic.IsEmpty &&
                !expectedPublic.SequenceEqual(Convert.FromBase64String(material.PublicKey[(material.PublicKey.IndexOf(' ') + 1)..])))
                throw new SshKeyImportException(SshKeyImportProblem.Invalid);
            return material;
        }
        catch (SshPassPhraseNullOrEmptyException)
        {
            throw new SshKeyImportException(SshKeyImportProblem.PassphraseRequired);
        }
        catch (Exception error) when (error is SshException or ArgumentException or CryptographicException
            or FormatException or AsnContentException or InvalidOperationException or IndexOutOfRangeException or ArithmeticException
            or IOException or GeneralSecurityException or CryptoException)
        {
            throw new SshKeyImportException(encrypted ? SshKeyImportProblem.WrongPassphraseOrDamaged : SshKeyImportProblem.Invalid);
        }
        catch (NotSupportedException) { throw new SshKeyImportException(SshKeyImportProblem.Unsupported); }
        finally
        {
            if (input is not null) CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    private static VaultSshKey ImportPkcs8(byte[] blob, string? passphrase)
    {
        var password = passphrase?.ToCharArray();
        try
        {
            var info = password is null ? PrivateKeyInfo.GetInstance(blob)
                : PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, EncryptedPrivateKeyInfo.GetInstance(blob));
            // RFC 8410 wraps the Ed25519 seed in an inner OCTET STRING. Some
            // credential exporters store the 32-byte seed directly instead.
            if (info.PrivateKeyAlgorithm.Algorithm.Id == "1.3.101.112" && info.PrivateKey.GetOctetsLength() == Ed25519.SecretKeySize)
                return EncodeAndClearSeed(info.PrivateKey.GetOctets());
            return PrivateKeyFactory.CreateKey(info) switch
            {
                Ed25519PrivateKeyParameters key => EncodeAndClearSeed(key.GetEncoded()),
                RsaPrivateCrtKeyParameters key when key.Modulus.BitLength is >= 1024 and <= 8192 =>
                    EncodeRsa(key.Modulus, key.PublicExponent, key.Exponent, key.QInv, key.P, key.Q, number => number.ToByteArray()),
                _ => throw new SshKeyImportException(SshKeyImportProblem.Unsupported),
            };
        }
        finally { if (password is not null) Array.Clear(password); }
    }

    private static VaultSshKey FromImportedEd25519(ED25519Key key) => EncodeAndClearSeed(key.PrivateKey);

    private static VaultSshKey EncodeAndClearSeed(byte[] seed)
    {
        try { return EncodeEd25519(seed); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    private static VaultSshKey EncodeEd25519(byte[] seed)
    {
        if (seed.Length != Ed25519.SecretKeySize) throw new SshKeyImportException(SshKeyImportProblem.Invalid);
        var publicPart = new byte[Ed25519.PublicKeySize];
        Ed25519.GeneratePublicKey(seed, 0, publicPart, 0);
        var privatePart = new byte[seed.Length + publicPart.Length];
        seed.CopyTo(privatePart, 0);
        publicPart.CopyTo(privatePart, seed.Length);
        try
        {
            return Encode(Ed25519Name, writer => WriteString(writer, publicPart), writer =>
            {
                WriteString(writer, publicPart);
                WriteString(writer, privatePart);
            });
        }
        finally { CryptographicOperations.ZeroMemory(privatePart); }
    }

    private static VaultSshKey EncodeRsa<T>(T modulus, T exponent, T d, T inverseQ, T p, T q, Func<T, byte[]> toBytes) =>
        Encode(RsaName, writer =>
        {
            WriteInteger(writer, toBytes(exponent));
            WriteInteger(writer, toBytes(modulus));
        }, writer =>
        {
            WriteInteger(writer, toBytes(modulus));
            WriteInteger(writer, toBytes(exponent));
            WriteInteger(writer, toBytes(d));
            WriteInteger(writer, toBytes(inverseQ));
            WriteInteger(writer, toBytes(p));
            WriteInteger(writer, toBytes(q));
        });

    private static VaultSshKey Encode(string name, Action<MemoryStream> writePublic, Action<MemoryStream> writePrivate)
    {
        var algorithm = Encoding.ASCII.GetBytes(name);
        using var publicBlob = new MemoryStream();
        WriteString(publicBlob, algorithm);
        writePublic(publicBlob);
        var publicBytes = publicBlob.GetBuffer().AsSpan(0, (int)publicBlob.Length);

        // A bounded RSA key and Ed25519 both fit without reallocating private buffers.
        using var privateBlob = new MemoryStream(8192);
        using var envelope = new MemoryStream(12288);
        try
        {
            Span<byte> check = stackalloc byte[4];
            RandomNumberGenerator.Fill(check);
            privateBlob.Write(check);
            privateBlob.Write(check);
            WriteString(privateBlob, algorithm);
            writePrivate(privateBlob);
            WriteString(privateBlob, []); // OpenSSH comment
            for (var pad = 1; privateBlob.Length % 8 != 0; pad++) privateBlob.WriteByte((byte)pad);

            envelope.Write(Magic);
            WriteString(envelope, "none"u8);
            WriteString(envelope, "none"u8);
            WriteString(envelope, []);
            WriteUInt32(envelope, 1);
            WriteString(envelope, publicBytes);
            WriteString(envelope, privateBlob.GetBuffer().AsSpan(0, (int)privateBlob.Length));
            return new(PemEncoding.WriteString(OpenSshLabel, envelope.GetBuffer().AsSpan(0, (int)envelope.Length)) + "\n",
                $"{name} {Convert.ToBase64String(publicBytes)}",
                "SHA256:" + Convert.ToBase64String(SHA256.HashData(publicBytes)).TrimEnd('='));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateBlob.GetBuffer());
            CryptographicOperations.ZeroMemory(envelope.GetBuffer());
        }
    }

    private static ReadOnlySpan<byte> InspectOpenSsh(ReadOnlySpan<byte> data, out bool encrypted)
    {
        if (!data.StartsWith(Magic)) throw new SshKeyImportException(SshKeyImportProblem.Invalid);
        data = data[Magic.Length..];
        var cipher = ReadString(ref data);
        var kdf = ReadString(ref data);
        var options = ReadString(ref data);
        encrypted = !cipher.SequenceEqual("none"u8);
        if (encrypted)
        {
            if (!kdf.SequenceEqual("bcrypt"u8)) throw new SshKeyImportException(SshKeyImportProblem.Unsupported);
            var salt = ReadString(ref options);
            var iterations = ReadUInt32(ref options);
            if (salt.Length is < 1 or > 1024 || iterations is < 1 or > 1024 || !options.IsEmpty)
                throw new SshKeyImportException(SshKeyImportProblem.Unsupported);
        }
        else if (!kdf.SequenceEqual("none"u8) || !options.IsEmpty)
            throw new SshKeyImportException(SshKeyImportProblem.Invalid);

        if (ReadUInt32(ref data) != 1) throw new SshKeyImportException(SshKeyImportProblem.Unsupported);
        var publicKey = ReadString(ref data);
        var publicFields = publicKey;
        var algorithm = ReadString(ref publicFields);
        if (!algorithm.SequenceEqual("ssh-ed25519"u8) && !algorithm.SequenceEqual("ssh-rsa"u8))
            throw new SshKeyImportException(SshKeyImportProblem.Unsupported);
        return publicKey;
    }

    private static void ValidatePkcs8Cost(byte[] data)
    {
        var reader = new AsnReader(data, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        var algorithm = sequence.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != "1.2.840.113549.1.5.13") // PBES2
            throw new SshKeyImportException(SshKeyImportProblem.Unsupported);
        var parameters = algorithm.ReadSequence();
        var derivation = parameters.ReadSequence();
        var derivationId = derivation.ReadObjectIdentifier();
        var cost = derivation.ReadSequence();
        _ = cost.ReadOctetString(); // Salt
        var work = cost.ReadInteger();
        if (derivationId == "1.2.840.113549.1.5.12" && work >= 1 && work <= 5_000_000) return; // PBKDF2
        if (derivationId == "1.3.6.1.4.1.11591.4.11") // scrypt
        {
            var blockSize = cost.ReadInteger();
            var parallelism = cost.ReadInteger();
            if (work >= 2 && work <= 262_144 && blockSize >= 1 && parallelism >= 1
                && work * blockSize <= 1_048_576 && work * blockSize * parallelism <= 2_097_152) return;
        }
        throw new SshKeyImportException(SshKeyImportProblem.Unsupported);
    }

    internal static uint ReadUInt32(ref ReadOnlySpan<byte> data)
    {
        if (data.Length < 4) throw new SshKeyImportException(SshKeyImportProblem.Invalid);
        var value = BinaryPrimitives.ReadUInt32BigEndian(data);
        data = data[4..];
        return value;
    }

    internal static ReadOnlySpan<byte> ReadString(scoped ref ReadOnlySpan<byte> data)
    {
        var length = ReadUInt32(ref data);
        if (length > (uint)data.Length) throw new SshKeyImportException(SshKeyImportProblem.Invalid);
        var value = data[..(int)length];
        data = data[(int)length..];
        return value;
    }

    internal static void WriteUInt32(Stream writer, uint value)
    {
        Span<byte> number = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(number, value);
        writer.Write(number);
    }

    internal static void WriteString(Stream writer, ReadOnlySpan<byte> value)
    {
        WriteUInt32(writer, (uint)value.Length);
        writer.Write(value);
    }

    private static void WriteInteger(Stream writer, byte[] encoded)
    {
        try
        {
            if (encoded.Length == 0 || (encoded[0] & 0x80) != 0 || encoded is [0])
                throw new SshKeyImportException(SshKeyImportProblem.Invalid);
            WriteString(writer, encoded);
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }
}