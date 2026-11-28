using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed record RememberedTwoFactorToken(string Ciphertext, DateTimeOffset ExpiresAt);

internal static class RememberedDevice
{
    internal const int Provider = 5;
    private const int MaximumTokenLength = 8192;
    private const int MaximumProtectedLength = 65536;
    private const long LifetimeSeconds = 30 * 24 * 60 * 60;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static RememberedTwoFactorToken? Protect(string? token, AccountProfile account, Guid device, ReadOnlySpan<byte> masterKey,
        DateTimeOffset now)
    {
        if (device == Guid.Empty || !IsToken(token)) return null;
        var binding = Binding(account, device);
        var key = DeriveKey(masterKey, binding);
        byte[]? clear = null, envelope = null;
        try
        {
            clear = new byte[sizeof(long) + StrictUtf8.GetByteCount(token!)];
            BinaryPrimitives.WriteInt64LittleEndian(clear, now.ToUnixTimeSeconds());
            StrictUtf8.GetBytes(token!, clear.AsSpan(sizeof(long)));
            envelope = Encoding.ASCII.GetBytes(BitwardenCrypto.EncryptMessage(clear, key));
            return new(Convert.ToBase64String(WindowsCacheProtection.Protect(envelope, binding)),
                now.AddSeconds(LifetimeSeconds));
        }
        catch (Exception e) when (e is CryptographicException or EncoderFallbackException) { return null; }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
            if (envelope is not null) CryptographicOperations.ZeroMemory(envelope);
        }
    }

    internal static string? Open(RememberedTwoFactorToken? entry, AccountProfile account, Guid device, ReadOnlySpan<byte> masterKey,
        DateTimeOffset now)
    {
        if (device == Guid.Empty || entry is not { Ciphertext.Length: > 0 and <= MaximumProtectedLength }
            || now >= entry.ExpiresAt) return null;
        var binding = Binding(account, device);
        var key = DeriveKey(masterKey, binding);
        byte[]? envelope = null, clear = null;
        try
        {
            envelope = WindowsCacheProtection.Unprotect(Convert.FromBase64String(entry.Ciphertext), binding);
            clear = BitwardenCrypto.Decrypt(Encoding.ASCII.GetString(envelope), key);
            if (clear.Length <= sizeof(long)) return null;
            var issued = BinaryPrimitives.ReadInt64LittleEndian(clear);
            var seconds = now.ToUnixTimeSeconds();
            if (issued > seconds || issued <= seconds - LifetimeSeconds) return null;
            var token = StrictUtf8.GetString(clear.AsSpan(sizeof(long)));
            return IsToken(token) ? token : null;
        }
        catch (Exception e) when (e is CryptographicException or FormatException or DecoderFallbackException or BitwardenException)
        { return null; }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (envelope is not null) CryptographicOperations.ZeroMemory(envelope);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
    }

    private static bool IsToken(string? token) => token is { Length: > 0 and <= MaximumTokenLength }
        && !token.Any(char.IsWhiteSpace) && !token.Any(char.IsControl);

    internal static string StorageKey(AccountProfile account, Guid device) => Convert.ToHexString(Binding(account, device));

    private static byte[] Binding(AccountProfile account, Guid device)
    {
        var identity = new JsonArray(device.ToString("D"), account.Email.Trim().ToLowerInvariant(),
            (int)account.Server, account.ServerUrl, account.Endpoints?.WebVault, account.Endpoints?.Api,
            account.Endpoints?.Identity, account.Endpoints?.Icons);
        return SHA256.HashData(Encoding.UTF8.GetBytes(identity.ToJsonString()));
    }

    private static byte[] DeriveKey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> binding)
    {
        var key = new byte[64];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key, binding, "Arcwarden remembered two-step login v1"u8);
        return key;
    }
}
