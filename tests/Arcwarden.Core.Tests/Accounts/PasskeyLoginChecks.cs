using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;

internal static class PasskeyLoginChecks
{
    private const string Origin = "https://vault.fixture.invalid";
    private const string Email = "passkey@example.invalid";
    internal const string Password = "synthetic passkey password";
    private const string Token = "signed-fixture-challenge";
    private static readonly byte[] Challenge = SHA256.HashData("synthetic challenge"u8);
    private static readonly byte[] Credential = SHA256.HashData("synthetic credential ID"u8);

    public static async Task RunAsync()
    {
        using var server = new Fixture();
        using var http = new HttpClient(server, disposeHandler: false);
        var client = new BitwardenClient(http);
        var environment = new AccountProfile(Guid.NewGuid(), "", AccountServer.SelfHosted, "https://service.fixture.invalid")
        {
            Endpoints = new(WebVault: Origin, Api: "https://api.fixture.invalid", Identity: "https://identity.fixture.invalid"),
        };
        var device = Guid.NewGuid();
        server.Device = device;
        await Expect(BitwardenProblem.InvalidServerResponse, () => client.BeginPasskeyLoginAsync(
            environment with { Endpoints = new(Identity: "http://other.invalid") }, CancellationToken.None));
        var options = await client.BeginPasskeyLoginAsync(environment, CancellationToken.None);
        Check(options.Request.CredentialIds.Length == 0 && options.Request.UserVerification == 1
              && options.Request.RelyingPartyId == new Uri(Origin).Host, "Discoverable passkeys require the configured origin and user verification.");
        var data = AuthenticatorData();
        void Reject(byte[] auth, byte[]? handle)
        {
            try { _ = options.Request.SerializeAssertion(Credential, auth, [1], handle, false); }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.InvalidServerResponse) { return; }
            throw new InvalidOperationException("Unexpected accepted passkey assertion.");
        }
        Reject(data, null);
        var withoutVerification = data.ToArray();
        withoutVerification[32] = 1;
        Reject(withoutVerification, server.UserId.ToByteArray());
        var otherRp = data.ToArray();
        otherRp[0] ^= 1;
        Reject(otherRp, server.UserId.ToByteArray());

        var secret = server.Prf.ToArray();
        using (var assertion = server.Assert(options.Request, secret))
        {
            using var unlock = await client.AuthenticatePasskeyAsync(options, device, assertion, CancellationToken.None);
            Check(unlock.Account.Email == Email && unlock.VerifiedUserId == server.UserId && !unlock.RequiresPassword,
                "A discoverable assertion can select its own account and prepare local PRF decryption.");
            using (var vault = await client.UnlockAuthenticatedVaultAsync(unlock.Account, unlock, null, CancellationToken.None))
                Check(vault.IsUnlocked && vault.UserId == server.UserId && server.Syncs == 1, "PRF unlock decrypts and synchronizes a vault.");
            server.SyncUser = Guid.NewGuid();
            await Expect(BitwardenProblem.PasskeyAccountMismatch,
                () => client.UnlockAuthenticatedVaultAsync(unlock.Account, unlock, null, CancellationToken.None));
            server.SyncUser = server.UserId;
            await Expect(BitwardenProblem.PasskeyAccountMismatch, () => client.AuthenticatePasskeyAsync(
                options with { Environment = environment with { Email = "different@example.invalid" } },
                device, assertion, CancellationToken.None));
        }
        Check(secret.All(b => b == 0), "The assertion clears local PRF output.");
        using (var expired = new AuthenticatedVaultUnlock(environment with { Email = Email }, default, DateTimeOffset.UtcNow.AddSeconds(-1),
            server.UserId))
            await Expect(BitwardenProblem.PasskeyExpired,
                () => client.UnlockAuthenticatedVaultAsync(expired.Account, expired, Password, CancellationToken.None));
        using (var badPrf = server.Assert(options.Request, new byte[32]))
        {
            try
            {
                using var unexpected = await client.AuthenticatePasskeyAsync(options, device, badPrf, CancellationToken.None);
                throw new InvalidOperationException("The wrong PRF output unsealed the test key.");
            }
            catch (CryptographicException) { }
        }
        using (var assertion = server.Assert(options.Request, null))
        using (var unlock = await client.AuthenticatePasskeyAsync(options, device, assertion, CancellationToken.None))
        {
            Check(unlock.RequiresPassword, "A passkey without PRF still authenticates before local master-password unlock.");
            using var vault = await client.UnlockAuthenticatedVaultAsync(unlock.Account, unlock, Password, CancellationToken.None);
            Check(vault.IsUnlocked && server.Syncs == 3, "The password unlock completes the authenticated passkey session.");
            await CheckLocalUnlockAsync(vault, server);
        }
        server.Unavailable = true;
        await Expect(BitwardenProblem.PasskeyUnavailable, () => client.BeginPasskeyLoginAsync(environment, CancellationToken.None));
        Console.WriteLine("PASS: passkey login and offline unlock, user verification, account binding, missing and wrong PRFs, cancelled and stale attempts, and synchronized revocation.");
    }

    private static async Task CheckLocalUnlockAsync(VaultSession vault, Fixture server)
    {
        var token = CancellationToken.None;
        var requests = server.Requests;
        Check(!vault.HasPasskeyUnlock && vault.BeginPasskeyUnlock() is null, "An unlocked session does not issue a challenge.");
        vault.Lock();
        Check(vault.HasPasskeyUnlock, "The signed-in session can use its synchronized passkey envelope.");

        var first = vault.BeginPasskeyUnlock()!;
        var next = vault.BeginPasskeyUnlock()!;
        Check(first.Request is { LocalUnlock: true, Passkey: true, UserVerification: 1, AppId: null }
            && first.Request.CredentialIds.Length == 1
            && first.Request.CredentialIds[0].SequenceEqual(Credential)
            && first.Request.RelyingPartyId == new Uri(Origin).Host
            && !first.Request.ClientData.SequenceEqual(next.Request.ClientData),
            "Local unlock uses a fresh challenge, verification, configured RP and the synced credential allowlist.");

        using (var answer = server.Assert(first.Request, server.Prf.ToArray()))
        {
            Check(JsonElement.Parse(answer.Json).Object("response").Field("userHandle").ValueKind == JsonValueKind.Null,
                "The allowed credential does not need a discoverable user handle.");
            Check(!vault.UnlockWithPasskey(next, answer, token), "An assertion cannot be moved to a different request.");
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            try
            {
                _ = vault.UnlockWithPasskey(first, answer, cancelled.Token);
                throw new InvalidOperationException("A cancelled local unlock committed.");
            }
            catch (OperationCanceledException) { }
            Check(!vault.UnlockWithPasskey(first, answer, token), "A consumed local assertion cannot be retried after cancellation.");
        }

        var attempt = vault.BeginPasskeyUnlock()!;
        using (var wrongId = new WebAuthnAssertion("", server.Prf.ToArray(), attempt.Request, RandomNumberGenerator.GetBytes(32)))
            Check(!vault.UnlockWithPasskey(attempt, wrongId, token), "A credential outside the synced allowlist fails.");

        attempt = vault.BeginPasskeyUnlock()!;
        using (var noPrf = server.Assert(attempt.Request, null))
            Check(!vault.UnlockWithPasskey(attempt, noPrf, token), "An assertion without PRF cannot unlock.");

        attempt = vault.BeginPasskeyUnlock()!;
        using (var wrongPrf = server.Assert(attempt.Request, new byte[32]))
            Check(!vault.UnlockWithPasskey(attempt, wrongPrf, token), "A wrong PRF does not decrypt the vault.");

        attempt = vault.BeginPasskeyUnlock()!;
        using (var stale = server.Assert(attempt.Request, server.Prf.ToArray()))
        {
            vault.Lock();
            Check(!vault.UnlockWithPasskey(attempt, stale, token) && !vault.IsUnlocked,
                "Locking again invalidates a pending passkey response.");
        }

        attempt = vault.BeginPasskeyUnlock()!;
        using (var answer = server.Assert(attempt.Request, server.Prf.ToArray()))
        {
            Check(vault.UnlockWithPasskey(attempt, answer, token) && vault.IsUnlocked, "The right passkey unlocks the local session.");
            Check(!vault.UnlockWithPasskey(attempt, answer, token), "A successful response is consumed.");
        }
        Check(server.Requests == requests, "Local unlock does not call the remote server.");

        server.PasskeyRevoked = true;
        await vault.SyncAsync(token);
        vault.Lock();
        Check(!vault.HasPasskeyUnlock && vault.BeginPasskeyUnlock() is null, "Revocation takes effect after an authenticated sync.");
        Check(await vault.UnlockWithMasterPasswordAsync(Password, token), "The existing master password can still unlock.");
    }

    private static byte[] AuthenticatorData()
    {
        var data = new byte[37];
        SHA256.HashData(Encoding.UTF8.GetBytes(new Uri(Origin).Host)).CopyTo(data, 0);
        data[32] = 0x05;
        return data;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static async Task Expect(BitwardenProblem expected, Func<Task> action)
    {
        try { await action(); }
        catch (BitwardenException error) when (error.Problem == expected) { return; }
        throw new InvalidOperationException("Expected passkey error: " + expected);
    }

    internal sealed class Fixture : HttpMessageHandler
    {
        private readonly string _passwordEnvelope;
        private readonly string _prfPrivate;
        private readonly string _prfUser;
        private readonly ECDsa _authenticator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public Guid Device { get; set; }
        public Guid UserId { get; } = Guid.NewGuid();
        public Guid SyncUser { get; set; }
        public bool Unavailable { get; set; }
        public bool PasskeyRevoked { get; set; }
        public int Requests { get; private set; }
        public int Syncs { get; private set; }
        public byte[] Prf { get; } = SHA256.HashData("fixture-only PRF secret"u8);

        internal Fixture()
        {
            SyncUser = UserId;
            var user = RandomNumberGenerator.GetBytes(64);
            var master = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Password), Encoding.UTF8.GetBytes(Email), 6000,
                HashAlgorithmName.SHA256, 32);
            _passwordEnvelope = BitwardenCrypto.WrapUserKey(user, master);
            Span<byte> wrap = stackalloc byte[64];
            HKDF.Expand(HashAlgorithmName.SHA256, Prf, wrap[..32], "enc"u8);
            HKDF.Expand(HashAlgorithmName.SHA256, Prf, wrap[32..], "mac"u8);
            using var rsa = RSA.Create(2048);
            var privateKey = rsa.ExportPkcs8PrivateKey();
            _prfPrivate = BitwardenCrypto.EncryptMessage(privateKey, wrap);
            _prfUser = "4." + Convert.ToBase64String(rsa.Encrypt(user, RSAEncryptionPadding.OaepSHA1));
            CryptographicOperations.ZeroMemory(privateKey);
            CryptographicOperations.ZeroMemory(wrap);
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(user);
        }

        internal WebAuthnAssertion Assert(WebAuthnRequest request, byte[]? prf)
        {
            var data = AuthenticatorData();
            var signed = data.Concat(SHA256.HashData(request.ClientData)).ToArray();
            var signature = _authenticator.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            var json = request.SerializeAssertion(Credential, data, signature, request.LocalUnlock ? null : UserId.ToByteArray(), false);
            return new(json, prf, request, Credential);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Requests++;
            switch (request.RequestUri!.AbsoluteUri)
            {
                case "https://identity.fixture.invalid/accounts/webauthn/assertion-options":
                    return Unavailable ? new(HttpStatusCode.NotFound) : Reply(JsonSerializer.Serialize(new
                    {
                        token = Token, options = new { challenge = Base64Url.EncodeToString(Challenge),
                            rpId = new Uri(Origin).Host, allowCredentials = Array.Empty<object>(), userVerification = "required" },
                    }));
                case "https://identity.fixture.invalid/connect/token":
                    var encoded = await request.Content!.ReadAsStringAsync(cancellation);
                    var values = encoded.Split('&').Select(x => x.Split('=', 2))
                        .ToDictionary(x => x[0], x => WebUtility.UrlDecode(x[1]));
                    Check(values["grant_type"] == "webauthn" && values["token"] == Token && values["client_id"] == "desktop"
                        && values["deviceIdentifier"] == Device.ToString() && !values.ContainsKey("password"),
                        "The configured identity service received the original challenge token and desktop device.");
                    var assertion = JsonElement.Parse(values["deviceResponse"]);
                    var response = assertion.Object("response");
                    var data = Base64Url.DecodeFromChars(response.Text("authenticatorData")!);
                    var clientData = Base64Url.DecodeFromChars(response.Text("clientDataJSON")!);
                    var signature = Base64Url.DecodeFromChars(response.Text("signature")!);
                    var signed = data.Concat(SHA256.HashData(clientData)).ToArray();
                    Check(assertion.Object("extensions").EnumerateObject().Count() == 0
                        && assertion.Object("clientExtensionResults").EnumerateObject().Count() == 0
                        && !encoded.Contains(Base64Url.EncodeToString(Prf), StringComparison.Ordinal)
                        && _authenticator.VerifyData(signed, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
                        && JsonElement.Parse(clientData).Text("origin") == Origin,
                        "The server verifies the signed assertion and receives no PRF extension result.");
                    return Reply(JsonSerializer.Serialize(new
                    {
                        access_token = "fixture-access", refresh_token = "fixture-refresh", key = _passwordEnvelope,
                        kdf = 0, kdfIterations = 6000, userDecryptionOptions = new
                        {
                            hasMasterPassword = true,
                            webAuthnPrfOption = new { encryptedPrivateKey = _prfPrivate, encryptedUserKey = _prfUser },
                        },
                    }));
                case "https://api.fixture.invalid/accounts/profile":
                    Check(request.Headers.Authorization?.Parameter == "fixture-access", "The account response is authenticated.");
                    return Reply(JsonSerializer.Serialize(new { id = UserId, email = Email }));
                case "https://api.fixture.invalid/sync?excludeDomains=true":
                    Check(request.Headers.Authorization?.Parameter == "fixture-access", "Sync uses the verified passkey session.");
                    Syncs++;
                    return Reply(JsonSerializer.Serialize(new
                    {
                        profile = new { id = SyncUser, email = Email, key = _passwordEnvelope }, ciphers = Array.Empty<object>(),
                        userDecryption = new
                        {
                            webAuthnPrfOptions = PasskeyRevoked ? [] : new[] { new
                            {
                                encryptedPrivateKey = _prfPrivate, encryptedUserKey = _prfUser,
                                credentialId = Base64Url.EncodeToString(Credential), transports = Array.Empty<string>(),
                            } },
                        },
                    }));
                default:
                    throw new InvalidOperationException("Unexpected passkey fixture endpoint.");
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _authenticator.Dispose();
            base.Dispose(disposing);
        }

        private static HttpResponseMessage Reply(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
