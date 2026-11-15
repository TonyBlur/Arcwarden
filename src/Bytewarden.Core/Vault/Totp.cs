using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace Bytewarden.Core;

public readonly record struct TotpCode(string Value, int SecondsRemaining, int Period);

internal static class Totp
{
    private const string Base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string Steam = "23456789BCDFGHJKMNPQRTVWXY";

    public static TotpCode? Generate(string input, DateTimeOffset now)
    {
        var secret = input.Trim();
        if (secret.Length is 0 or > 4096 || now.ToUnixTimeSeconds() < 0) return null;
        var steam = secret.StartsWith("steam://", StringComparison.OrdinalIgnoreCase);
        var period = 30;
        var digits = steam ? 5 : 6;
        var algorithm = "SHA1";
        if (steam) secret = secret[8..];
        else if (secret.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(secret, UriKind.Absolute, out var uri) || uri.Host != "totp") return null;
            secret = "";
            foreach (var part in uri.Query.TrimStart('?').Split('&'))
            {
                var pair = part.Split('=', 2);
                if (pair.Length != 2) continue;
                var value = Uri.UnescapeDataString(pair[1]);
                switch (pair[0].ToLowerInvariant())
                {
                    case "secret": secret = value; break;
                    case "algorithm": algorithm = value.ToUpperInvariant(); break;
                    case "period":
                        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out period) || period <= 0)
                            return null;
                        break;
                    case "digits":
                        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out digits) || digits is < 5 or > 10)
                            return null;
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
            var seconds = now.ToUnixTimeSeconds();
            Span<byte> counter = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(counter, seconds / period);
            var size = algorithm switch
            {
                "SHA1" => HMACSHA1.HashData(key[..bytes], counter, digest),
                "SHA256" => HMACSHA256.HashData(key[..bytes], counter, digest),
                "SHA512" => HMACSHA512.HashData(key[..bytes], counter, digest),
                _ => 0,
            };
            if (size == 0) return null;
            var offset = digest[size - 1] & 0x0f;
            var value = BinaryPrimitives.ReadUInt32BigEndian(digest[offset..]) & 0x7fffffff;
            var code = steam ? SteamCode(value) : (value % (ulong)Math.Pow(10, digits)).ToString($"D{digits}", CultureInfo.InvariantCulture);
            return new(code, period - (int)(seconds % period), period);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(digest);
        }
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
