using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace Arcwarden.Core;

public readonly record struct TotpCode(string Value, uint SecondsRemaining, uint Period);

internal static class Totp
{
    private const string Base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string Steam = "23456789BCDFGHJKMNPQRTVWXY";

    public static TotpCode? Generate(string input, DateTimeOffset now)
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
                        period = ParseUnsigned(value) is { } step ? Math.Max(1, step) : 30;
                        break;
                    case "digits":
                        digits = ParseUnsigned(value) is { } length ? (int)Math.Min(10, length) : 6;
                        break;
                }
            }
        }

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
