using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class AccountRegistrationChecks
{
    private const string Email = "new@example.invalid";
    private const string Secret = "synthetic master password";
    private const string Token = "registration.fixture-token";
    private const string StartPath = "/accounts/register/send-verification-email";
    private const string FinishPath = "/accounts/register/finish";

    internal static async Task RunAsync()
    {
        using var fixture = new Fixture();
        using var http = new HttpClient(fixture);
        var client = new BitwardenClient(http);
        var europe = new AccountProfile(Guid.NewGuid(), "NEW@example.invalid", AccountServer.Europe, "https://vault.bitwarden.eu");
        var cancellation = CancellationToken.None;
        fixture.ResponseStatus = HttpStatusCode.NoContent;
        var result = await client.BeginRegistrationAsync(europe, "  Synthetic Name  ", cancellation);
        Check(fixture.LastUri == new Uri("https://identity.bitwarden.eu" + StartPath)
            && result is { Step: RegistrationStep.CheckEmail, Token: null }
            && result.Account.Email == Email && result.WebVault.Host == "vault.bitwarden.eu",
            "EU cloud email verification selects the corresponding identity server and web vault.");
        Check(fixture.LastBody.Text("email") == Email && fixture.LastBody.Text("name") == "Synthetic Name"
            && fixture.LastBody.Field("receiveMarketingEmails").ValueKind == JsonValueKind.False
            && fixture.LastBody.EnumerateObject().Count() == 3, "The email request contains only normalized signup details.");

        var us = europe with { Server = AccountServer.UnitedStates, ServerUrl = "https://vault.bitwarden.com" };
        Check((await client.BeginRegistrationAsync(us, null, cancellation)).Step == RegistrationStep.CheckEmail &&
            fixture.LastUri == new Uri("https://identity.bitwarden.com" + StartPath), "US account registration stays in the US region.");

        var hosted = europe with
        {
            Server = AccountServer.SelfHosted, ServerUrl = "https://fixture.invalid/bitwarden",
            Endpoints = new(WebVault: "https://vault.fixture.invalid/nested", Api: "https://api.fixture.invalid/custom",
                Identity: "https://identity.fixture.invalid/custom"),
        };
        fixture.ResponseStatus = HttpStatusCode.NotFound;
        var fallback = await client.BeginRegistrationAsync(hosted, null, cancellation);
        Check(fallback.Step == RegistrationStep.WebVault && fallback.WebRegistration.AbsoluteUri ==
            "https://vault.fixture.invalid/nested/#/register", "A legacy server opens its configured web registration route.");
        await ExpectHttpErrorAsync(() => client.BeginRegistrationAsync(europe, null, cancellation), HttpStatusCode.NotFound);

        fixture.ResponseStatus = HttpStatusCode.TooManyRequests;
        var attempts = fixture.Requests;
        await ExpectHttpErrorAsync(() => client.BeginRegistrationAsync(hosted, null, cancellation), HttpStatusCode.TooManyRequests);
        Check(fixture.Requests == attempts + 1, "A rate limit does not cause an automatic resend.");

        fixture.ResponseStatus = HttpStatusCode.OK;
        fixture.ResponseBody = "<html>unexpected</html>";
        try
        {
            await client.BeginRegistrationAsync(hosted, null, cancellation);
            throw new InvalidOperationException("A proxy HTML response was accepted as a registration token.");
        }
        catch (BitwardenException error) when (error.Problem == BitwardenProblem.InvalidServerResponse) { }

        string? firstKey = null;
        foreach (var wireToken in new[] { Token, JsonSerializer.Serialize(Token) })
        {
            fixture.ResponseBody = wireToken;
            var native = await client.BeginRegistrationAsync(hosted, null, cancellation);
            Check(native is { Step: RegistrationStep.SetPassword, Token: Token, UseV2: false }
                && fixture.LastUri!.AbsoluteUri == "https://identity.fixture.invalid/custom" + StartPath
                && fixture.LastConfig == new Uri("https://api.fixture.invalid/custom/config"),
                "Native registration understands both Vaultwarden token encodings and respects the custom identity endpoint.");
            attempts = fixture.Requests;
            try
            {
                await client.FinishRegistrationAsync(native, "too short", cancellation);
                throw new InvalidOperationException("A short password was accepted.");
            }
            catch (ArgumentException) { }
            Check(fixture.Requests == attempts, "Short passwords are rejected before network activity.");

            fixture.ResponseBody = "{}";
            await client.FinishRegistrationAsync(native, Secret, cancellation);
            var body = fixture.LastBody;
            Check(fixture.LastUri!.AbsoluteUri == "https://identity.fixture.invalid/custom" + FinishPath
                && body.Text("email") == Email && body.Text("emailVerificationToken") == Token
                && !body.GetRawText().Contains(Secret, StringComparison.Ordinal)
                && body.Field("kdf").GetInt32() == 0 && body.Field("kdfIterations").GetInt32() == 600_000,
                "The password remains local and the finish request carries the verified account and compatible KDF.");

            var master = Rfc2898DeriveBytes.Pbkdf2(Secret, Encoding.UTF8.GetBytes(Email), 600_000, HashAlgorithmName.SHA256, 32);
            var expected = Rfc2898DeriveBytes.Pbkdf2(master, Encoding.UTF8.GetBytes(Secret), 1, HashAlgorithmName.SHA256, 32);
            var envelope = body.Text("userSymmetricKey")!;
            var userKey = BitwardenCrypto.UnwrapUserKey(envelope, master);
            var keys = body.Object("userAsymmetricKeys");
            var privateKey = BitwardenCrypto.Decrypt(keys.Text("encryptedPrivateKey")!, userKey);
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey(privateKey, out var read);
                Check(body.Text("masterPasswordHash") == Convert.ToBase64String(expected) && userKey.Length == 64
                    && envelope.StartsWith("2.") && read == privateKey.Length && rsa.KeySize == 2048
                    && Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()) == keys.Text("publicKey"),
                    "The authentication hash, authenticated user-key wrap and encrypted RSA key are readable by a compatible client.");
                var encodedKey = Convert.ToBase64String(userKey);
                Check(encodedKey != firstKey, "Separate registrations use independent random user keys.");
                firstKey = encodedKey;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(master);
                CryptographicOperations.ZeroMemory(expected);
                CryptographicOperations.ZeroMemory(userKey);
                CryptographicOperations.ZeroMemory(privateKey);
            }
        }

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        fixture.ResponseBody = Token;
        var pending = await client.BeginRegistrationAsync(hosted, null, cancellation);
        attempts = fixture.Requests;
        try
        {
            await client.FinishRegistrationAsync(pending, Secret, cancelled.Token);
            throw new InvalidOperationException("Cancelled registration wrote to the server.");
        }
        catch (OperationCanceledException) { }
        Check(fixture.Requests == attempts, "Cancelled key generation does not issue a registration write.");

        await VerifyV2Async(client, fixture, hosted, us, cancellation);
        Console.WriteLine("PASS: account registration, both cloud regions, legacy and V2 self-hosted registration, token and capability validation, encrypted keys, first sign-in, rate limits and cancellation.");
    }

    private static async Task VerifyV2Async(BitwardenClient client, Fixture fixture, AccountProfile hosted,
        AccountProfile us, CancellationToken cancellation)
    {
        fixture.ConfigBody = """{"featureStates":{"pm-27278-v2-password-registration":true}}""";
        fixture.ResponseBody = Token;
        var cloud = await client.BeginRegistrationAsync(us, null, cancellation);
        Check(cloud.UseV2, "Cloud uses current Bitwarden registration when email verification returns a token.");
        var pending = await client.BeginRegistrationAsync(hosted, null, cancellation);
        Check(pending.UseV2, "V2 is enabled on a self-hosted server advertising the feature.");

        // Vaultwarden 1.38+ and Bitwarden Server 2026.6+ omit the retired pm-27278 feature flag and report version >= 2026.6.0.
        fixture.ConfigBody = """{"version":"2026.11.0","featureStates":{}}""";
        Check((await client.BeginRegistrationAsync(hosted, null, cancellation)).UseV2,
            "Modern self-hosted servers (version >= 2026.6.0) default to V2 registration even without the retired feature flag.");
        fixture.ConfigBody = """{"version":"2025.12.0","featureStates":{}}""";
        Check(!(await client.BeginRegistrationAsync(hosted, null, cancellation)).UseV2,
            "Pre-2026.6 self-hosted servers without the V2 feature flag stay on legacy registration.");

        fixture.ConfigBody = """{"featureStates":{"pm-27278-v2-password-registration":"true"}}""";
        try
        {
            await client.BeginRegistrationAsync(hosted, null, cancellation);
            throw new InvalidOperationException("Invalid capabilities were allowed to choose an encryption format.");
        }
        catch (BitwardenException error) when (error.Problem == BitwardenProblem.InvalidServerResponse) { }

        fixture.ConfigStatus = HttpStatusCode.ServiceUnavailable;
        await ExpectHttpErrorAsync(() => client.BeginRegistrationAsync(hosted, null, cancellation), HttpStatusCode.ServiceUnavailable);
        fixture.ConfigStatus = HttpStatusCode.NotFound;
        Check(!(await client.BeginRegistrationAsync(hosted, null, cancellation)).UseV2,
            "Older self-hosted servers without a config endpoint can use the legacy registration schema.");
        fixture.ConfigStatus = HttpStatusCode.OK;

        fixture.ResponseStatus = HttpStatusCode.BadRequest;
        var count = fixture.Requests;
        await ExpectHttpErrorAsync(() => client.FinishRegistrationAsync(pending, Secret, cancellation), HttpStatusCode.BadRequest);
        Check(fixture.Requests == count + 1 && fixture.LastBody.Object("accountKeys").ValueKind == JsonValueKind.Object,
            "A rejected V2 finish cannot trigger a legacy retry.");

        fixture.ResponseStatus = HttpStatusCode.OK;
        fixture.ResponseBody = "{}";
        count = fixture.Requests;
        try
        {
            await client.FinishRegistrationAsync(pending, Secret, cancellation, "Hint: " + Secret.ToUpperInvariant());
            throw new InvalidOperationException("The master password was accepted as part of a hint.");
        }
        catch (ArgumentException) { }
        Check(fixture.Requests == count, "Hints containing the master password are rejected locally.");
        await client.FinishRegistrationAsync(pending, Secret, cancellation, "  Synthetic hint  ");
        var body = fixture.LastBody;
        Check(body.Text("masterPasswordHint") == "Synthetic hint", "The optional hint is trimmed and sent.");
        var unlock = body.Object("masterPasswordUnlock");
        var auth = body.Object("masterPasswordAuthentication");
        var kdf = auth.Object("kdf");
        Check(fixture.LastUri!.AbsoluteUri == "https://identity.fixture.invalid/custom" + FinishPath &&
            body.Text("email") == Email && body.Text("emailVerificationToken") == Token &&
            !body.GetRawText().Contains(Secret, StringComparison.Ordinal) && body.Text("masterPasswordHash") is null &&
            body.Text("userSymmetricKey") is null && body.Field("userAsymmetricKeys").ValueKind == JsonValueKind.Undefined &&
            auth.Text("salt") == Email && unlock.Text("salt") == Email && kdf.GetRawText() == unlock.Object("kdf").GetRawText() &&
            kdf.Number("kdfType") == 1 && kdf.Number("iterations") == 6 && kdf.Number("memory") == 32 && kdf.Number("parallelism") == 4,
            "V2 registration sends the current Argon2id unlock and authentication structures with no legacy secrets.");

        var keys = body.Object("accountKeys");
        var encryption = keys.Object("publicKeyEncryptionKeyPair");
        var signing = keys.Object("signatureKeyPair");
        Check(encryption.Text("wrappedPrivateKey")?.StartsWith("7.", StringComparison.Ordinal) == true &&
            keys.Text("userKeyEncryptedAccountPrivateKey") == encryption.Text("wrappedPrivateKey") &&
            keys.Text("accountPublicKey") == encryption.Text("publicKey") &&
            signing.Text("signatureAlgorithm") == "mldsa44" && signing.Text("verifyingKey")?.Length > 1700,
            "The V2 payload carries wrapped and signed RSA material and a public ML-DSA key.");

        fixture.RegisteredAccount = body;
        using var session = await client.SignInAsync(hosted with { Email = Email }, Secret, Guid.NewGuid(), null, cancellation);
        Check(session.AccountSecurityVersion == 2 && session.IsUnlocked && session.ReadItems().Items.Count == 0 &&
            await session.VerifyMasterPasswordAsync(Secret, cancellation), "The new account can sign in and open an empty V2 vault.");

        var userKey = session.ExportUnlockKey()!;
        try
        {
            Check(unlock.Text("containedKeyId") == BitwardenCoseCrypto.KeyId(userKey) &&
                V2AccountKeys.Parse(body).Verify(userKey, 2) == 2, "Both signatures bind to the protected V2 key and state.");
            if (Environment.GetEnvironmentVariable("ARCWARDEN_V2_REGISTRATION_FIXTURE") is { Length: > 0 } output)
                File.WriteAllText(output, body.GetRawText());
        }
        finally { CryptographicOperations.ZeroMemory(userKey); }
    }

    private static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
    }

    private static async Task ExpectHttpErrorAsync(Func<Task> request, HttpStatusCode status)
    {
        try { await request(); }
        catch (HttpRequestException error) when (error.StatusCode == status) { return; }
        throw new InvalidOperationException($"Expected registration endpoint HTTP {status}.");
    }

    private sealed class Fixture : HttpMessageHandler
    {
        internal HttpStatusCode ResponseStatus = HttpStatusCode.OK;
        internal string ResponseBody = "";
        internal JsonElement LastBody;
        internal Uri? LastUri;
        internal Uri? LastConfig;
        internal HttpStatusCode ConfigStatus = HttpStatusCode.OK;
        internal string ConfigBody = """{"featureStates":{"pm-27278-v2-password-registration":false}}""";
        internal JsonElement RegisteredAccount;
        internal int Requests;

        private static HttpResponseMessage Reply(JsonObject body) =>
            new(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString()) };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/config", StringComparison.Ordinal))
            {
                Check(request.Method == HttpMethod.Get && request.Headers.Authorization is null &&
                    request.Headers.CacheControl is { NoStore: true, NoCache: true },
                    "Capability discovery uses a fresh, unauthenticated request.");
                LastConfig = request.RequestUri;
                return new(ConfigStatus) { Content = new StringContent(ConfigBody) };
            }
            if (RegisteredAccount.ValueKind == JsonValueKind.Object)
            {
                var auth = RegisteredAccount.Object("masterPasswordAuthentication");
                var unlock = JsonNode.Parse(RegisteredAccount.Object("masterPasswordUnlock").GetRawText())!.AsObject();
                unlock["masterKeyEncryptedUserKey"] = unlock["masterKeyWrappedUserKey"]!.GetValue<string>();
                var decryption = new JsonObject { ["masterPasswordUnlock"] = unlock };
                switch (path)
                {
                    case "/custom/accounts/prelogin/password":
                        return Reply(new JsonObject
                        {
                            ["kdfSettings"] = JsonNode.Parse(auth.Object("kdf").GetRawText()),
                            ["salt"] = auth.Text("salt"),
                        });
                    case "/custom/connect/token":
                        Check(request.Headers.TryGetValues("Bitwarden-Client-Version", out var tokenVersions)
                            && tokenVersions.Contains(BitwardenClient.ProtocolClientVersion),
                            "Token requests send Bitwarden-Client-Version for Bitwarden 2026.11+ and Vaultwarden 1.38+ compatibility.");
                        var form = await request.Content!.ReadAsStringAsync(cancellationToken);
                        Check(form.Split('&').Select(Uri.UnescapeDataString)
                            .Contains("password=" + auth.Text("masterPasswordAuthenticationHash")),
                            "The freshly registered account signs in using the same authentication hash.");
                        return Reply(new JsonObject
                        {
                            ["access_token"] = "synthetic-registration-access-token",
                            ["userDecryptionOptions"] = decryption,
                        });
                    case "/custom/sync":
                        Check(request.Headers.TryGetValues("Bitwarden-Client-Version", out var syncVersions)
                            && syncVersions.Contains(BitwardenClient.ProtocolClientVersion),
                            "Sync requests send Bitwarden-Client-Version.");
                        decryption["userKeyId"] = unlock["containedKeyId"]!.GetValue<string>();
                        return Reply(new JsonObject
                        {
                            ["profile"] = new JsonObject { ["id"] = Guid.NewGuid(), ["email"] = Email },
                            ["userDecryption"] = decryption,
                            ["ciphers"] = new JsonArray(),
                        });
                    case "/custom/accounts/keys":
                        return Reply(new JsonObject { ["accountKeys"] = JsonNode.Parse(RegisteredAccount.Object("accountKeys").GetRawText()) });
                }
            }
            LastUri = request.RequestUri;
            Check(request.Method == HttpMethod.Post && request.Headers.CacheControl?.NoStore == true
                && request.Headers.Authorization is null && request.Headers.Accept.Any(type => type.MediaType == "application/json"),
                "Registration requests never contain account authorization and ask for a non-cached response.");
            using var document = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
            LastBody = document.RootElement.Clone();
            return new(ResponseStatus) { Content = new StringContent(ResponseBody) };
        }
    }
}
