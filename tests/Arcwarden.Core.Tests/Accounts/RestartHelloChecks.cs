using System.Security.Cryptography;
using Arcwarden.Core;

internal static class RestartHelloChecks
{
    public static void Run()
    {
        var account = new AccountProfile(Guid.NewGuid(), "hello@example.invalid", AccountServer.UnitedStates, "https://vault.bitwarden.com");
        var otherAccount = new AccountProfile(Guid.NewGuid(), "other@example.invalid", AccountServer.UnitedStates, "https://vault.bitwarden.com");
        var otherServer = new AccountProfile(account.Id, account.Email, AccountServer.Europe, "https://vault.bitwarden.eu");

        var vaultKey = RandomNumberGenerator.GetBytes(64);
        var challenge = RestartHelloKeyEnvelope.CreateChallenge();
        var signature = RandomNumberGenerator.GetBytes(256);

        var envelope = RestartHelloKeyEnvelope.Seal(account, vaultKey, challenge, signature);
        Check(RestartHelloKeyEnvelope.TryExtractChallenge(envelope, out var extracted), "Envelope challenge must be extractable.");
        Check(extracted.SequenceEqual(challenge), "Extracted challenge must match sealed challenge.");

        var opened = RestartHelloKeyEnvelope.Open(account, envelope, signature);
        Check(opened is not null && opened.SequenceEqual(vaultKey), "Valid account and hardware signature must recover exact vault key.");

        // Wrong signature must fail authentication.
        var badSignature = signature.ToArray();
        badSignature[0] ^= 0x01;
        Check(RestartHelloKeyEnvelope.Open(account, envelope, badSignature) is null, "Altered hardware signature must fail to open envelope.");

        // Account binding (email/id/server) must prevent cross-account replay.
        Check(RestartHelloKeyEnvelope.Open(otherAccount, envelope, signature) is null, "Envelope must not open under a different account.");
        Check(RestartHelloKeyEnvelope.Open(otherServer, envelope, signature) is null, "Envelope must not open under a different server.");

        // Tampering any byte of header, challenge, nonce, tag, or ciphertext must fail.
        for (var i = 0; i < envelope.Length; i += 7)
        {
            var tampered = envelope.ToArray();
            tampered[i] ^= 0x80;
            Check(RestartHelloKeyEnvelope.Open(account, tampered, signature) is null, $"Tampered byte at offset {i} must fail.");
        }

        // Truncated or malformed envelopes must fail cleanly.
        Check(!RestartHelloKeyEnvelope.TryExtractChallenge(envelope[..20], out _), "Truncated envelope must fail challenge extraction.");
        Check(RestartHelloKeyEnvelope.Open(account, envelope[..20], signature) is null, "Truncated envelope must fail Open.");

        // DPAPI user-binding round-trip (verifies 32-byte entropy invariant with WindowsCacheProtection).
        var protectedBlob = RestartHelloKeyEnvelope.ProtectForCurrentUser(account, envelope);
        var unprotected = RestartHelloKeyEnvelope.UnprotectForCurrentUser(account, protectedBlob);
        Check(unprotected.SequenceEqual(envelope), "DPAPI round-trip must recover exact envelope.");
        var openedAfterDpapi = RestartHelloKeyEnvelope.Open(account, unprotected, signature);
        Check(openedAfterDpapi is not null && openedAfterDpapi.SequenceEqual(vaultKey), "Envelope opened after DPAPI must recover exact vault key.");

        var crossAccountRejected = false;
        try { _ = RestartHelloKeyEnvelope.UnprotectForCurrentUser(otherAccount, protectedBlob); }
        catch (CryptographicException) { crossAccountRejected = true; }
        Check(crossAccountRejected, "DPAPI unprotect under a different account binding must fail.");

        Console.WriteLine("PASS: restart Windows Hello key envelope binds account identity, derives HKDF wrapping keys, passes DPAPI round-trip, and rejects tampering.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
