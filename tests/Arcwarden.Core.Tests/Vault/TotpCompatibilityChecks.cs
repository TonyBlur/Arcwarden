using Arcwarden.Core;

internal static class TotpCompatibilityChecks
{
    public static void Run()
    {
        var sampleTime = DateTimeOffset.FromUnixTimeSeconds(1_672_531_200);
        const string secret = "WQIQ25BRKZYCJVYP";
        const string uri = "otpauth://totp/Example?secret=" + secret;

        // Published Bitwarden SDK examples and parser behavior.
        Check(secret, sampleTime, "194506", 30, 30);
        Check("PIUD1IS!EQYA=", sampleTime, "829846", 30, 30);
        Check("StEam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", sampleTime, "7W6CJ", 30, 30);
        Check("OTPauth://TOTP/Example?%73ecret=%57QIQ25BRKZYCJVYP&%41LGORITHM=SHA256",
            sampleTime, "842615", 30, 30);
        Check(uri + "&%70eriod=%36%30", sampleTime.AddSeconds(8), "730364", 60, 52);
        Check(uri + "&period=60&period=&digits=8&digits=invalid&algorithm=unknown", sampleTime, "194506", 30, 30);
        Check(uri + "&digits=4", sampleTime, "4506", 30, 30);
        Check(uri + "&period=0&digits=0", sampleTime, "0", 1, 1);
        Check(uri + "&period=4294967295", DateTimeOffset.UnixEpoch, FirstWindow(secret), uint.MaxValue, uint.MaxValue);
        Check(uri + "&period=%2B60", sampleTime, "730364", 60, 60);
        if (Totp.Generate("otpauth://hotp/Example?secret=" + secret + "&counter=1", sampleTime) is not null
            || Totp.Generate("otpauth://totp/Example?issuer=Example", sampleTime) is not null
            || Totp.Generate(uri + "&secret=", sampleTime) is not null)
            throw new InvalidOperationException("HOTP and missing TOTP secrets must not yield a verification code.");

        // RFC 6238 appendix B uses a different secret length for each HMAC.
        const string rfcKey = "1234567890123456789012345678901234567890123456789012345678901234";
        var vectors = new (long Seconds, string Sha1, string Sha256, string Sha512)[]
        {
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        };
        foreach (var (seconds, sha1, sha256, sha512) in vectors)
        {
            var now = DateTimeOffset.FromUnixTimeSeconds(seconds);
            var remaining = 30 - (uint)(seconds % 30);
            VerifyRfc("SHA1", 20, sha1);
            VerifyRfc("SHA256", 32, sha256);
            VerifyRfc("SHA512", 64, sha512);

            void VerifyRfc(string algorithm, int keyLength, string expected)
            {
                var base32 = Totp.EncodeBase32(System.Text.Encoding.ASCII.GetBytes(rfcKey[..keyLength]));
                Check($"otpauth://totp/Example?secret={base32}&algorithm={algorithm}&digits=8", now, expected, 30, remaining);
            }
        }
        Console.WriteLine("PASS: Bitwarden TOTP formats, URI defaults and encodings, and all 18 RFC 6238 vectors.");
    }

    private static string FirstWindow(string secret) => Totp.Generate(secret, DateTimeOffset.UnixEpoch)!.Value.Value;

    private static void Check(string key, DateTimeOffset time, string expected, uint period, uint remaining)
    {
        if (Totp.Generate(key, time) != new TotpCode(expected, remaining, period))
            throw new InvalidOperationException($"TOTP mismatch at {time:O} for a {period}-second period. Expected {expected}.");
    }
}
