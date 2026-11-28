using System.Security.Cryptography;
using System.Text.Json;
using Arcwarden.Core;

internal static class AccountFingerprintChecks
{
    internal static string[] Words { get; } = ReadWords();

    internal static void Run()
    {
        // The public SPKI and expected phrase are from Bitwarden SDK's fingerprint vector.
        const string user = "a09726a0-9590-49d1-a5f5-afe300b6a515";
        var vector = Convert.FromBase64String(
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuyYs8W7NWf0Zv35Ueco93730dtRKi4Jhc6Snar+86drE+ruS" +
            "faCWMcbgsAoAj2Pm6KAzaJrTIVCqBERQ23OncpzjfcGAeyf+v3w/gSw/EjihMJ4AG5ICY4hLFYcGdgwa+7is+TVO0i6P" +
            "EWjKQa3l2+mQo2XY7pg2ngHDMssV4gxSqq+qoBX3+FBhewCYdOV+3cebwsAzz7HwoFTxKViwNW8crbHonhZPhZgfIAzE" +
            "kzo5MvzQg5azhLKW6vuPfaOQFC5HqPykVnh8OPzO0uzUi3+97CguAu4N2CgwVYXltZuw2fGamdVw3kjbxQPbOE1tL0j7" +
            "gyTwYKkfUl2m8gMh1QIDAQAB");
        Check(BitwardenFingerprint.Create(vector, user, Words) == "turban-deftly-anime-chatroom-unselfish",
            "Fingerprint differs from the official SDK vector");

        using var rsa = RSA.Create(2048);
        using var http = new HttpClient();
        var client = new BitwardenClient(http);
        var account = new AccountProfile(Guid.NewGuid(), "fingerprint-fixture@example.invalid", AccountServer.UnitedStates, "");
        var userId = Guid.Parse(user);
        var key = RandomNumberGenerator.GetBytes(64);
        var privateKey = rsa.ExportPkcs8PrivateKey();
        try
        {
            var wrapped = BitwardenCrypto.EncryptMessage(privateKey, key);
            var expected = BitwardenFingerprint.Create(rsa.ExportSubjectPublicKeyInfo(), user, Words);
            foreach (var profile in new object[]
            {
                new { privateKey = wrapped },
                new { accountKeys = new { publicKeyEncryptionKeyPair = new { wrappedPrivateKey = wrapped } } },
            })
            {
                using var session = new VaultSession(client, account, "fixture", null,
                    new(userId, JsonSerializer.SerializeToElement(new { profile })), key.ToArray(), "fixture");
                Check(session.ReadAccountFingerprint(Words) == expected, "Read fingerprint using the server ID and local account key");
                session.Lock();
                Check(session.ReadAccountFingerprint(Words) is null, "Locked account exposed its fingerprint");
                Check(session.Unlock(key) && session.ReadAccountFingerprint(Words) == expected, "Fingerprint changed on unlock");
            }
            using var missing = new VaultSession(client, account, "fixture", null,
                new(userId, JsonSerializer.SerializeToElement(new { })), key.ToArray(), "fixture");
            Check(missing.ReadAccountFingerprint(Words) is null, "Missing account keys have no fingerprint");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(key);
        }
        Console.WriteLine("PASS: official account fingerprint vector, legacy account key formats, missing key, and lock/unlock.");
    }

    private static string[] ReadWords()
    {
        using var stream = typeof(AccountFingerprintChecks).Assembly.GetManifestResourceStream("EffWords.txt")!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => !line.StartsWith('#')).ToArray();
    }

    private static void Check(bool valid, string reason)
    {
        if (!valid) throw new InvalidOperationException(reason);
    }
}
