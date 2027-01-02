using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Arcwarden.Core;

internal sealed record KdfParameters(int Type, int Iterations, int Memory, int Parallelism, string Salt);

internal static class BitwardenCrypto
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    public static async Task<byte[]> DeriveMasterKeyAsync(byte[] password, KdfParameters kdf)
    {
        var salt = Encoding.UTF8.GetBytes(kdf.Salt);
        if (kdf.Type == 0 && kdf.Iterations is >= 5000 and <= 2_000_000)
            return await Task.Run(() => Rfc2898DeriveBytes.Pbkdf2(password, salt, kdf.Iterations, HashAlgorithmName.SHA256, 32))
                .ConfigureAwait(false);

        if (kdf.Type == 1 && kdf.Iterations is >= 2 and <= 20 && kdf.Memory is >= 16 and <= 1024
            && kdf.Parallelism is >= 1 and <= 16)
        {
            var saltHash = SHA256.HashData(salt);
            return await Task.Run(() =>
            {
                var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                    .WithVersion(Argon2Parameters.Version13)
                    .WithSalt(saltHash)
                    .WithIterations(kdf.Iterations)
                    .WithMemoryAsKB(kdf.Memory * 1024)
                    .WithParallelism(kdf.Parallelism)
                    .Build();
                var generator = new Argon2BytesGenerator();
                generator.Init(parameters);
                var result = new byte[32];
                generator.GenerateBytes(password, result);
                return result;
            }).ConfigureAwait(false);
        }

        throw new BitwardenException(BitwardenProblem.UnsupportedKdf);
    }

    public static byte[] UnwrapUserKey(string encryptedKey, byte[] masterKey, bool allowV2 = false)
    {
        if (!encryptedKey.StartsWith("2.", StringComparison.Ordinal) && !encryptedKey.StartsWith("0.", StringComparison.Ordinal))
            throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
        var stretched = new byte[64];
        try
        {
            StretchMasterKey(masterKey, stretched);
            var key = Decrypt(encryptedKey, encryptedKey[0] == '0' ? masterKey : stretched);
            if (key.Length is 32 or 64) return key;
            try
            {
                if (!allowV2 || encryptedKey[0] != '2') throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
                BitwardenCoseCrypto.ValidateKey(key);
                return key;
            }
            catch { CryptographicOperations.ZeroMemory(key); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(stretched); }
    }

    internal static string WrapUserKey(ReadOnlySpan<byte> userKey, ReadOnlySpan<byte> masterKey)
    {
        Span<byte> stretched = stackalloc byte[64];
        try
        {
            StretchMasterKey(masterKey, stretched);
            return EncryptMessage(userKey, stretched);
        }
        finally { CryptographicOperations.ZeroMemory(stretched); }
    }

    internal static void StretchMasterKey(ReadOnlySpan<byte> masterKey, Span<byte> stretched)
    {
        HKDF.Expand(HashAlgorithmName.SHA256, masterKey, stretched[..32], "enc"u8);
        HKDF.Expand(HashAlgorithmName.SHA256, masterKey, stretched[32..], "mac"u8);
    }

    public static byte[] Decrypt(string value, ReadOnlySpan<byte> key)
    {
        if (value.Length < 3 || value[1] != '.') throw new CryptographicException();
        var parts = value[2..].Split('|');
        if (value[0] == '2' && key.Length == 64 && parts.Length == 3)
        {
            var iv = Convert.FromBase64String(parts[0]);
            var ciphertext = Convert.FromBase64String(parts[1]);
            var expected = Convert.FromBase64String(parts[2]);
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key[32..]);
            hmac.AppendData(iv);
            hmac.AppendData(ciphertext);
            Span<byte> actual = stackalloc byte[32];
            if (!hmac.TryGetHashAndReset(actual, out _) || !CryptographicOperations.FixedTimeEquals(expected, actual))
                throw new CryptographicException();
            return DecryptAes(key[..32], iv, ciphertext);
        }
        if (value[0] == '0' && key.Length == 32 && parts.Length == 2)
            return DecryptAes(key, Convert.FromBase64String(parts[0]), Convert.FromBase64String(parts[1]));
        throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
    }

    public static string? DecryptText(string? value, ReadOnlySpan<byte> key)
    {
        if (string.IsNullOrEmpty(value)) return null;
        var clear = DecryptTextBytes(value, key);
        try { return value[0] == '7' ? StrictUtf8.GetString(clear) : Encoding.UTF8.GetString(clear); }
        catch (DecoderFallbackException error) { throw new CryptographicException("Invalid Bitwarden UTF-8.", error); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    public static byte[] DecryptTextBytes(string value, ReadOnlySpan<byte> key) =>
        value.StartsWith("7.", StringComparison.Ordinal) ? BitwardenCoseCrypto.DecryptText(value, key) : Decrypt(value, key);

    public static string EncryptText(ReadOnlySpan<byte> clear, ReadOnlySpan<byte> key) =>
        key.Length > 64 ? BitwardenCoseCrypto.EncryptText(clear, key) : EncryptMessage(clear, key);

    public static byte[] UnwrapSymmetricKey(string value, ReadOnlySpan<byte> key)
    {
        if (value.StartsWith("7.", StringComparison.Ordinal)) return BitwardenCoseCrypto.UnwrapKey(value, key);
        var clear = Decrypt(value, key);
        if (clear.Length is 32 or 64) return clear;
        try
        {
            if (value[0] != '2') throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
            BitwardenCoseCrypto.ValidateKey(clear);
            return clear;
        }
        catch { CryptographicOperations.ZeroMemory(clear); throw; }
    }

    public static string WrapSymmetricKey(ReadOnlySpan<byte> inner, ReadOnlySpan<byte> key)
    {
        if (key.Length > 64) return BitwardenCoseCrypto.WrapKey(inner, key);
        if (inner.Length is not (32 or 64))
        {
            if (key.Length != 64) throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
            BitwardenCoseCrypto.ValidateKey(inner);
        }
        return EncryptMessage(inner, key);
    }

    public static string EncryptMessage(ReadOnlySpan<byte> clear, ReadOnlySpan<byte> key)
    {
        var (iv, ciphertext, mac) = EncryptMessageParts(clear, key);
        // Existing 32-byte user keys require the historical envelope. New item
        // and attachment keys are always 64 bytes and use authenticated type 2.
        return mac is null
            ? $"0.{Convert.ToBase64String(iv)}|{Convert.ToBase64String(ciphertext)}"
            : $"2.{Convert.ToBase64String(iv)}|{Convert.ToBase64String(ciphertext)}|{Convert.ToBase64String(mac)}";
    }

    internal static (byte[] Iv, byte[] Ciphertext, byte[]? Mac) EncryptMessageParts(ReadOnlySpan<byte> clear, ReadOnlySpan<byte> key)
    {
        if (key.Length is not (32 or 64)) throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
        var iv = RandomNumberGenerator.GetBytes(16);
        using var aes = Aes.Create();
        aes.SetKey(key[..32]);
        var ciphertext = aes.EncryptCbc(clear, iv, PaddingMode.PKCS7);
        if (key.Length == 32) return (iv, ciphertext, null);
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key[32..]);
        hmac.AppendData(iv);
        hmac.AppendData(ciphertext);
        return (iv, ciphertext, hmac.GetHashAndReset());
    }

    private static byte[] DecryptAes(ReadOnlySpan<byte> key, byte[] iv, byte[] ciphertext)
    {
        if (iv.Length != 16) throw new CryptographicException("Invalid AES-CBC IV length.");
        using var aes = Aes.Create();
        aes.SetKey(key);
        return aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
    }
}
