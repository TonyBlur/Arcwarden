using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Arcwarden.Core;

internal static class BitwardenFingerprint
{
    internal static string Create(ReadOnlySpan<byte> publicKey, string material, IReadOnlyList<string> words)
    {
        if (words.Count != 7776) throw new InvalidDataException("Invalid fingerprint word list.");
        var digest = SHA256.HashData(publicKey);
        var hash = HKDF.Expand(HashAlgorithmName.SHA256, digest, 32, Encoding.UTF8.GetBytes(material));
        var number = new BigInteger(hash, isUnsigned: true, isBigEndian: true);
        var phrase = new string[5];
        for (var index = 0; index < phrase.Length; index++)
        {
            number = BigInteger.DivRem(number, words.Count, out var remainder);
            phrase[index] = words[(int)remainder];
        }
        return string.Join('-', phrase);
    }
}

public sealed partial class VaultSession
{
    internal string? ReadAccountFingerprint(IReadOnlyList<string> words)
    {
        lock (_state)
        {
            if (_disposed || _snapshot.UserId == Guid.Empty || _key?.Open() is not { } userKey) return null;
            try
            {
                using var rsa = OpenAccountPrivateKey(userKey);
                return rsa is null ? null
                    : BitwardenFingerprint.Create(rsa.ExportSubjectPublicKeyInfo(), _snapshot.UserId.ToString("D"), words);
            }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }
    }

    // Called under _state. The caller owns the returned RSA instance.
    private RSA? OpenAccountPrivateKey(byte[] userKey)
    {
        var profile = _snapshot.Body.Object("profile");
        var wrapped = _v2Keys?.WrappedPrivateKey ?? profile.Object("accountKeys").Object("publicKeyEncryptionKeyPair").Text("wrappedPrivateKey")
            ?? profile.Text("privateKey");
        if (string.IsNullOrEmpty(wrapped)) return null;
        var privateKey = _v2Keys is null ? BitwardenCrypto.Decrypt(wrapped, userKey)
            : BitwardenCoseCrypto.UnwrapAccountKey(wrapped, userKey, signing: false);
        RSA? rsa = null;
        try
        {
            rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(privateKey, out var consumed);
            if (consumed != privateKey.Length) throw new CryptographicException("Invalid account private key.");
            return rsa;
        }
        catch
        {
            rsa?.Dispose();
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
    }
}
