using System.Security.Cryptography;
using System.Text;

namespace Arcwarden.Core;

public static class RestartHelloKeyEnvelope
{
    private static ReadOnlySpan<byte> Magic => "AWHR"u8;
    private const byte FormatVersion = 1;
    public const int ChallengeLength = 32;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int MinKeyLength = 16;
    private const int MaxKeyLength = 256;
    private const int HeaderLength = 4 + 1 + ChallengeLength + NonceLength + TagLength;
    private const int MaxEnvelopeLength = HeaderLength + MaxKeyLength;

    public static byte[] CreateChallenge() => RandomNumberGenerator.GetBytes(ChallengeLength);

    public static byte[] Seal(AccountProfile account, ReadOnlySpan<byte> vaultKey,
        ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> hardwareSignature)
    {
        if (account is null || !account.IsValid())
            throw new ArgumentException("A valid account profile is required.", nameof(account));
        if (vaultKey.Length is < MinKeyLength or > MaxKeyLength)
            throw new ArgumentOutOfRangeException(nameof(vaultKey));
        if (challenge.Length != ChallengeLength)
            throw new ArgumentOutOfRangeException(nameof(challenge));
        if (hardwareSignature.Length < 32)
            throw new ArgumentOutOfRangeException(nameof(hardwareSignature));

        var aad = AssociatedData(account);
        var wrappingKey = new byte[32];
        var nonce = new byte[NonceLength];
        var tag = new byte[TagLength];
        var ciphertext = new byte[vaultKey.Length];
        try
        {
            DeriveWrappingKey(hardwareSignature, challenge, aad, wrappingKey);
            RandomNumberGenerator.Fill(nonce);
            using var aes = new AesGcm(wrappingKey, TagLength);
            aes.Encrypt(nonce, vaultKey, ciphertext, tag, aad);

            var envelope = new byte[HeaderLength + ciphertext.Length];
            var offset = 0;
            Magic.CopyTo(envelope.AsSpan(offset)); offset += Magic.Length;
            envelope[offset++] = FormatVersion;
            challenge.CopyTo(envelope.AsSpan(offset)); offset += ChallengeLength;
            nonce.CopyTo(envelope.AsSpan(offset)); offset += NonceLength;
            tag.CopyTo(envelope.AsSpan(offset)); offset += TagLength;
            ciphertext.CopyTo(envelope.AsSpan(offset));
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    public static bool TryExtractChallenge(ReadOnlySpan<byte> envelope, out byte[] challenge)
    {
        challenge = [];
        if (envelope.Length < HeaderLength + MinKeyLength || envelope.Length > MaxEnvelopeLength) return false;
        if (!envelope[..4].SequenceEqual(Magic) || envelope[4] != FormatVersion) return false;
        challenge = envelope.Slice(5, ChallengeLength).ToArray();
        return true;
    }

    public static byte[]? Open(AccountProfile account, ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> hardwareSignature)
    {
        if (account is null || !account.IsValid()) return null;
        if (hardwareSignature.Length < 32) return null;
        if (envelope.Length < HeaderLength + MinKeyLength || envelope.Length > MaxEnvelopeLength) return null;
        if (!envelope[..4].SequenceEqual(Magic) || envelope[4] != FormatVersion) return null;

        var challenge = envelope.Slice(5, ChallengeLength);
        var nonce = envelope.Slice(5 + ChallengeLength, NonceLength);
        var tag = envelope.Slice(5 + ChallengeLength + NonceLength, TagLength);
        var ciphertext = envelope[HeaderLength..];
        var aad = AssociatedData(account);
        var wrappingKey = new byte[32];
        var plaintext = new byte[ciphertext.Length];
        try
        {
            DeriveWrappingKey(hardwareSignature, challenge, aad, wrappingKey);
            using var aes = new AesGcm(wrappingKey, TagLength);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    private static void DeriveWrappingKey(ReadOnlySpan<byte> hardwareSignature, ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> aad, Span<byte> destination) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, hardwareSignature, destination, challenge, aad);

    public static byte[] ProtectForCurrentUser(AccountProfile account, byte[] envelope) =>
        WindowsCacheProtection.Protect(envelope, DpapiEntropy(account));

    public static byte[] UnprotectForCurrentUser(AccountProfile account, byte[] protectedBlob) =>
        WindowsCacheProtection.Unprotect(protectedBlob, DpapiEntropy(account));

    private static byte[] DpapiEntropy(AccountProfile account) =>
        SHA256.HashData(Encoding.UTF8.GetBytes($"Arcwarden.RestartHello.v1|{VaultCacheStore.Binding(account)}"));

    private static byte[] AssociatedData(AccountProfile account) =>
        Encoding.UTF8.GetBytes($"arcwarden-hello-restart-v1\n{VaultCacheStore.Binding(account)}");
}
