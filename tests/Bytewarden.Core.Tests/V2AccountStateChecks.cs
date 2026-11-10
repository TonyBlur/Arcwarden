using System.Security.Cryptography;
using System.Text.Json;
using Bytewarden.Core;

internal static class V2AccountStateChecks
{
    public static void Run()
    {
        // Node/OpenSSL generated these synthetic records using the pinned Bitwarden formats.
        // The official Bitwarden SDK 0.2.0-main.1214 successfully initialized both records offline.
        using var stream = typeof(V2AccountStateChecks).Assembly.GetManifestResourceStream(
            "Bytewarden.Core.Tests.Fixtures.v2-account-state.json")!;
        using var document = JsonDocument.Parse(stream);
        var key = Convert.FromBase64String(document.RootElement.GetProperty("userKey").GetString()!);
        var accounts = document.RootElement.GetProperty("accounts");
        var ed25519 = ReadState(accounts[0]);
        var mlDsa44 = ReadState(accounts[1]);
        foreach (var state in new[] { ed25519, mlDsa44 })
        {
            Assert(Verify(state, key) == 2, "Verified V2 security version");
            Reject(state with { SecurityState = FlipSignature(state.SecurityState) }, key, "modified security signature");
            Reject(state with { SignedPublicKey = FlipSignature(state.SignedPublicKey) }, key, "modified public-key signature");
            Reject(state with { SecurityState = state.SignedPublicKey }, key, "signature from another namespace");
            Reject(state with { SigningKey = FlipEnvelope(state.SigningKey) }, key, "modified wrapped signing key");
            Reject(state with { PrivateKey = FlipEnvelope(state.PrivateKey) }, key, "modified wrapped private key");
            Reject(state with { SigningKey = state.PrivateKey }, key, "private key in place of signing key");
            Reject(state with { SignedPublicKey = "not base64" }, key, "malformed COSE object");
            Reject(state with { SecurityState = new string('A', 16385) }, key, "oversized COSE object");
        }

        var wrongUserKey = key.ToArray();
        wrongUserKey[^2] ^= 1;
        Reject(mlDsa44, wrongUserKey, "incorrect user key material with the same key ID");
        Reject(mlDsa44 with { PrivateKey = ed25519.PrivateKey }, key, "wrapped RSA key does not match the signed RSA key");
        Reject(mlDsa44 with { SigningKey = ed25519.SigningKey }, key, "signing key from another account state");
        Reject(mlDsa44 with { SigningKey = Text(accounts[1], "wrongPublicSigningKey") }, key, "advertised verification key differs from its seed");
        var prior = mlDsa44 with { SecurityState = Text(accounts[1], "priorVersion") };
        Assert(Verify(prior, key, 1) == 1, "Previously signed state remains readable before a newer version is known");
        Reject(prior, key, "signed rollback below the caller's version floor", 2);
        Reject(mlDsa44 with { SecurityState = Text(accounts[1], "futureVersion") }, key, "unknown security rules");
        Console.WriteLine("PASS: V2 account state with Ed25519 and ML-DSA-44, signing and RSA key binding, tamper rejection, and version floors.");
    }

    private sealed record State(string SigningKey, string PrivateKey, string SignedPublicKey, string SecurityState);

    private static State ReadState(JsonElement account)
    {
        var state = account.GetProperty("state");
        return new(Text(state, "signing_key"), Text(state, "private_key"),
            Text(state, "signed_public_key"), Text(state, "security_state"));
    }

    private static string Text(JsonElement parent, string name) => parent.GetProperty(name).GetString()!;

    private static ulong Verify(State state, byte[] key, ulong minimum = 2) =>
        BitwardenV2AccountState.Verify(key, state.SigningKey, state.PrivateKey,
            state.SignedPublicKey, state.SecurityState, minimum);

    private static void Reject(State state, byte[] key, string reason, ulong minimum = 2)
    {
        try { Verify(state, key, minimum); }
        catch (CryptographicException) { return; }
        throw new InvalidOperationException($"Accepted {reason}.");
    }

    private static void Assert(bool valid, string reason)
    {
        if (!valid) throw new InvalidOperationException(reason);
    }

    private static string FlipSignature(string value)
    {
        var bytes = Convert.FromBase64String(value);
        bytes[^1] ^= 1;
        return Convert.ToBase64String(bytes);
    }

    private static string FlipEnvelope(string value) => "7." + FlipSignature(value[2..]);
}
