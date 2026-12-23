using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace Arcwarden.Core;

public readonly record struct TotpCode(string Value, uint SecondsRemaining, uint Period);

internal static class Totp
{
    private const string Base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string Steam = "23456789BCDFGHJKMNPQRTVWXY";

    public static TotpCode? Generate(string input, DateTimeOffset now) => Generate(input, now, strictImport: false);

    public static string? BuildOtpAuthUri(string input, string? issuer, string? accountName)
    {
        var trimmed = input.Trim();
        if (trimmed.Length is 0 or > 4096) return null;
        if (Generate(trimmed, DateTimeOffset.UnixEpoch, strictImport: true) is null) return null;
        if (trimmed.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("steam://", StringComparison.OrdinalIgnoreCase))
            return trimmed;

        var cleanSecret = new string(trimmed.Where(ch => !char.IsWhiteSpace(ch) && ch != '-').Select(char.ToUpperInvariant).ToArray());
        if (cleanSecret.Length == 0) return null;

        var cleanIssuer = issuer?.Trim() ?? "";
        var cleanAccount = accountName?.Trim() ?? "";
        var label = (cleanIssuer.Length, cleanAccount.Length) switch
        {
            (> 0, > 0) => $"{Uri.EscapeDataString(cleanIssuer)}:{Uri.EscapeDataString(cleanAccount)}",
            (> 0, 0) => Uri.EscapeDataString(cleanIssuer),
            (0, > 0) => Uri.EscapeDataString(cleanAccount),
            _ => "Account",
        };
        var suffix = cleanIssuer.Length > 0 ? $"&issuer={Uri.EscapeDataString(cleanIssuer)}" : "";
        return $"otpauth://totp/{label}?secret={Uri.EscapeDataString(cleanSecret)}{suffix}";
    }

    internal static bool CanImportSecret(string input) => Generate(input, DateTimeOffset.UnixEpoch, strictImport: true) is not null;

    private static TotpCode? Generate(string input, DateTimeOffset now, bool strictImport)
    {
        var secret = input.Trim();
        var seconds = now.ToUnixTimeSeconds();
        if (secret.Length is 0 or > 4096 || seconds < 0) return null;
        var steam = secret.StartsWith("steam://", StringComparison.OrdinalIgnoreCase);
        uint period = 30;
        var digits = 6;
        var algorithm = "";
        if (steam) secret = secret[8..];
        else if (secret.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(secret, UriKind.Absolute, out var uri) || uri.Host != "totp") return null;
            secret = "";
            foreach (var part in uri.Query.TrimStart('?').Split('&'))
            {
                var pair = part.Split('=', 2);
                var name = Uri.UnescapeDataString(pair[0]).ToLowerInvariant();
                var value = pair.Length == 2 ? Uri.UnescapeDataString(pair[1].Replace('+', ' ')) : "";
                switch (name)
                {
                    case "secret": secret = value; break;
                    case "algorithm": algorithm = value.ToUpperInvariant(); break;
                    case "period":
                        var step = ParseUnsigned(value);
                        if (strictImport && step is null or 0) return null;
                        period = step is { } time ? Math.Max(1, time) : 30;
                        break;
                    case "digits":
                        var length = ParseUnsigned(value);
                        if (strictImport && length is null or 0 or > 10) return null;
                        digits = length is { } count ? (int)Math.Min(10, count) : 6;
                        break;
                }
            }
        }

        if (strictImport && (algorithm is not ("" or "SHA1" or "SHA256" or "SHA512") || !HasBase32Format(secret)))
            return null;

        Span<byte> key = stackalloc byte[secret.Length * 5 / 8];
        Span<byte> digest = stackalloc byte[64];
        try
        {
            var bytes = DecodeBase32(secret, key);
            if (bytes == 0) return null;
            Span<byte> counter = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(counter, seconds / period);
            var size = algorithm switch
            {
                "SHA256" => HMACSHA256.HashData(key[..bytes], counter, digest),
                "SHA512" => HMACSHA512.HashData(key[..bytes], counter, digest),
                _ => HMACSHA1.HashData(key[..bytes], counter, digest),
            };
            var offset = digest[size - 1] & 0x0f;
            var value = BinaryPrimitives.ReadUInt32BigEndian(digest[offset..]) & 0x7fffffff;
            var code = steam ? SteamCode(value) : (value % (ulong)Math.Pow(10, digits)).ToString($"D{digits}", CultureInfo.InvariantCulture);
            return new(code, period - (uint)(seconds % period), period);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private static uint? ParseUnsigned(string text)
    {
        var digits = text.AsSpan();
        if (digits.StartsWith("+", StringComparison.Ordinal)) digits = digits[1..];
        return uint.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : null;
    }

    internal static string EncodeBase32(byte[] data) =>
        string.Create((data.Length * 8 + 4) / 5, data, static (output, bytes) =>
        {
            var buffer = 0;
            var bits = 0;
            var index = 0;
            foreach (var value in bytes)
            {
                buffer = (buffer << 8) | value;
                bits += 8;
                while (bits >= 5)
                {
                    bits -= 5;
                    output[index++] = Base32[(buffer >> bits) & 31];
                }
            }
            if (bits != 0) output[index] = Base32[(buffer << (5 - bits)) & 31];
        });

    private static bool HasBase32Format(string secret)
    {
        var padding = false;
        foreach (var character in secret)
        {
            if (char.IsWhiteSpace(character) || character == '-') continue;
            if (character == '=') padding = true;
            else if (padding || !Base32.Contains(char.ToUpperInvariant(character))) return false;
        }
        return true;
    }

    private static int DecodeBase32(string secret, Span<byte> result)
    {
        var bits = 0;
        var buffer = 0;
        var written = 0;
        foreach (var character in secret)
        {
            var value = Base32.IndexOf(char.ToUpperInvariant(character));
            if (value < 0) continue;
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits < 8) continue;
            bits -= 8;
            result[written++] = (byte)(buffer >> bits);
            buffer &= (1 << bits) - 1;
        }
        return written;
    }

    private static string SteamCode(uint value) => string.Create(5, value, (characters, remainder) =>
    {
        foreach (ref var character in characters)
        {
            character = Steam[(int)(remainder % Steam.Length)];
            remainder /= (uint)Steam.Length;
        }
    });
}
