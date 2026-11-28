using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;

internal static class LoginVerificationChecks
{
    internal static async Task RunAsync()
    {
        var device = Guid.NewGuid();
        var account = new AccountProfile(Guid.NewGuid(), Fixture.Email, AccountServer.SelfHosted, "https://vault.fixture.invalid")
        {
            Endpoints = new(Api: "https://api.fixture.invalid", Identity: "https://identity.fixture.invalid"),
        };
        using var server = new Fixture(device);
        using var http = new HttpClient(server, disposeHandler: false);
        var client = new BitwardenClient(http);
        Task<VaultSession> SignIn(VerificationCode? response = null) =>
            client.SignInAsync(account, Fixture.Password, device, response, CancellationToken.None);

        await client.RequestPasswordHintAsync(account with { Email = "FIXTURE@example.invalid" }, CancellationToken.None);
        Check(server.PasswordHintRequests == 1, "A password hint uses the account API with only the normalized email.");
        server.PasswordHintLimited = true;
        try
        {
            await client.RequestPasswordHintAsync(account, CancellationToken.None);
            throw new InvalidOperationException("A rate-limited password hint must report failure.");
        }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.TooManyRequests) { }
        Check(server.PasswordHintRequests == 2, "The client does not retry a rate-limited email.");

        var challenge = await ExpectAsync(() => SignIn(), BitwardenProblem.TwoFactorRequired);
        Check(challenge.TwoFactorMethods.SequenceEqual(new[] { TwoFactorMethod.YubiKeyOtp, TwoFactorMethod.Authenticator, TwoFactorMethod.Email })
            && challenge.Provider == 3 && challenge.ObscuredEmail == "f****@example.invalid",
            "Only supported methods are offered in the official priority order");
        using (var approved = await SignIn(new(Fixture.HardwareCode, 3)))
            Check(approved.IsUnlocked, "A YubiKey OTP can complete a password sign-in");
        await ExpectAsync(() => SignIn(new("000000", 1)), BitwardenProblem.SignInRejected);

        await client.RequestVerificationEmailAsync(account, Fixture.Password, device, newDevice: false, CancellationToken.None);
        using (var approved = await SignIn(new("987654", 1)))
            Check(approved.IsUnlocked, "An alternate email code unlocks the vault after it is requested");

        server.Challenge = """{"TwoFactorProviders":["1",0,"0"]}""";
        var legacy = await ExpectAsync(() => SignIn(), BitwardenProblem.TwoFactorRequired);
        Check(legacy.TwoFactorMethods.SequenceEqual(new[] { TwoFactorMethod.Authenticator, TwoFactorMethod.Email })
            && legacy.Provider == 0 && legacy.ObscuredEmail is null, "Legacy provider arrays are supported and deduplicated");
        using (var approved = await SignIn(new("123456", 0)))
            Check(approved.IsUnlocked, "Authenticator challenges continue to work");

        await CheckRememberedDeviceAsync(client, server, account, device);

        server.Challenge = "{\"TwoFactorProviders2\":{\"3\":null,\"7\":" + WebAuthnTwoStepChecks.Options() + "}}";
        var webAuthn = await ExpectAsync(() => SignIn(), BitwardenProblem.TwoFactorRequired);
        Check(webAuthn.Provider == 7 && webAuthn.TwoFactorMethods.SequenceEqual(new[] { TwoFactorMethod.WebAuthn, TwoFactorMethod.YubiKeyOtp }),
            "A valid security-key challenge takes precedence over YubiKey OTP");
        using (var approved = await SignIn(WebAuthnTwoStepChecks.SyntheticResponse(webAuthn.WebAuthn!)))
            Check(approved.IsUnlocked, "The provider 7 assertion completes the normal password sign-in");

        server.Challenge = """{"TwoFactorProviders2":{"7":{"challenge":"synthetic"}}}""";
        var unusable = await ExpectAsync(() => SignIn(), BitwardenProblem.UnsupportedSignIn);
        Check(unusable.IsUnsupportedTwoFactorChallenge && unusable.TwoFactorMethods.Count == 0,
            "An unusable security key leaves recovery at the selected web vault.");
        server.Challenge = """{"TwoFactorProviders2":{"6":{"Host":"synthetic.invalid"}}}""";
        var duoOnly = await ExpectAsync(() => SignIn(), BitwardenProblem.UnsupportedSignIn);
        Check(duoOnly.IsUnsupportedTwoFactorChallenge && duoOnly.TwoFactorMethods.Count == 0,
            "An unsupported organization provider preserves the web verification path.");

        await CheckDuoAsync(account, server, SignIn);

        server.Challenge = """{"error":"invalid_grant","error_description":"new_device_verification_required"}""";
        var newDevice = await ExpectAsync(() => SignIn(), BitwardenProblem.NewDeviceRequired);
        Check(newDevice.TwoFactorMethods.Count == 0, "New-device verification has no alternate methods");
        await client.RequestVerificationEmailAsync(account, Fixture.Password, device, newDevice: true, CancellationToken.None);
        using (var approved = await SignIn(new("765432", null) { RememberDevice = true }))
            Check(approved.IsUnlocked && server.EmailRequests == 2, "A new-device OTP is resent and uses its distinct form field");
        Console.WriteLine("PASS: supported two-step methods, legacy provider arrays, alternate email and YubiKey OTP login, device-bound email requests, password hints, and unsupported two-step recovery.");
    }

    private static async Task CheckDuoAsync(AccountProfile account, Fixture server, Func<VerificationCode?, Task<VaultSession>> signIn)
    {
        const string service = "https://api-fixture.duosecurity.com";
        const string state = "fixture+duo/state=";
        const string code = "synthetic-code";
        var callback = account.ServerUrl + "/duo-redirect-connector.html?client=desktop&deeplinkScheme=bitwarden";
        var organizationCallback = account.ServerUrl + "/duo-redirect-connector.html?client=desktop";
        var expiry = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds();
        string Auth(string redirect, long expires, string origin = "https://api-fixture.duosecurity.com")
        {
            var payload = JsonSerializer.SerializeToUtf8Bytes(new { redirect_uri = redirect, state, exp = expires });
            return $"{origin}/oauth/v1/authorize?response_type=code&client_id=fixture&request=header.{Base64Url.EncodeToString(payload)}.signature";
        }
        string Reply(string redirect, string parameter = "duo_code", string value = "fixture+duo/state=") =>
            $"{redirect}&{parameter}={code}&state={Uri.EscapeDataString(value)}";

        server.Challenge = JsonSerializer.Serialize(new { TwoFactorProviders2 = new Dictionary<string, object>
        {
            ["2"] = new { AuthUrl = Auth(callback, expiry) },
            ["6"] = new { AuthUrl = Auth(organizationCallback, expiry, "https://api-fixture.duofederal.com") },
            ["0"] = new { },
        } });
        var problem = await ExpectAsync(() => signIn(null), BitwardenProblem.TwoFactorRequired);
        Check(problem.TwoFactorMethods.SequenceEqual(new[] { TwoFactorMethod.OrganizationDuo, TwoFactorMethod.Duo, TwoFactorMethod.Authenticator })
            && problem.Duo is not null && problem.OrganizationDuo is not null, "Both Duo methods and the existing fallback are offered");
        var user = problem.Duo!;
        var org = problem.OrganizationDuo!;
        Check(user.IsProviderPage(service + "/frame/prompt") && !user.IsProviderPage("https://other.duosecurity.com/frame/prompt")
            && !user.IsProviderPage(service + ":444/frame/prompt"), "Only the challenged Duo origin can drive top-level navigation");
        Check(user.Complete(Reply(callback, value: "another-attempt"), TwoFactorMethod.Duo) is null
            && user.Complete(Reply(organizationCallback), TwoFactorMethod.Duo) is null
            && user.Complete(Reply(callback) + "&code=second", TwoFactorMethod.Duo) is null
            && user.Complete(Reply(callback) + "&st%61te=duplicate", TwoFactorMethod.Duo) is null
            && user.Complete(Reply(callback) + "&error=access_denied", TwoFactorMethod.Duo) is null
            && user.Complete(Reply(callback.Replace("vault.fixture.invalid", "other.invalid")), TwoFactorMethod.Duo) is null,
            "Mismatched state, targets, original query values and ambiguous or rejected responses fail closed");
        foreach (var method in new[] { TwoFactorMethod.Duo, TwoFactorMethod.OrganizationDuo })
        {
            var response = method == TwoFactorMethod.Duo
                ? user.Complete(Reply(callback), method) : org.Complete(Reply(organizationCallback, "code"), method);
            Check(response is not null && response.Provider == (int)method && response.Value == $"{code}|{state}",
                "Both callback code names preserve the exact decoded state");
            using var approved = await signIn(response);
            Check(approved.IsUnlocked, "Duo approval completes the existing sign-in and sync path");
        }

        var expired = DuoTwoStep.Parse(account, Auth(callback, expiry - 3600));
        Check(expired is { Expired: true } && expired.Complete(Reply(callback), TwoFactorMethod.Duo) is null
            && DuoTwoStep.Parse(account, Auth(callback, expiry, service + ".other.invalid")) is null
            && DuoTwoStep.Parse(account, Auth(callback.Replace("/duo-redirect-connector", "/other"), expiry)) is null
            && DuoTwoStep.Parse(account, Auth(callback.Replace("https://", "http://"), expiry)) is null
            && DuoTwoStep.Parse(account, Auth(callback + "&client=second", expiry)) is null,
            "Expired, non-Duo or misconfigured authorization URLs cannot return login credentials");
        var nested = account with { Endpoints = new(WebVault: "https://alternate.invalid:8443/vault") };
        Check(DuoTwoStep.Parse(nested, Auth("https://alternate.invalid:8443/vault/duo-redirect-connector.html?client=desktop", expiry)) is not null
            && DuoTwoStep.Parse(nested, Auth(callback, expiry)) is null,
            "Custom web-vault origin, port and path override the base server URL");
        Console.WriteLine("PASS: Duo and organization Duo callback binding, expiry and origin checks, both code names, alternate verification, and password sign-in.");
    }

    private static async Task CheckRememberedDeviceAsync(BitwardenClient client, Fixture server, AccountProfile account, Guid device)
    {
        var token = CancellationToken.None;
        server.ExpectOptIn = true;
        var enrolled = await client.SignInWithRememberedDeviceAsync(account, Fixture.Password, device,
            new("123456", 0) { RememberDevice = true }, token);
        using (enrolled.Session)
            Check(enrolled.Session.IsUnlocked && enrolled.DeviceToken is not null && !enrolled.RememberDeviceFailed,
                "Correct two-step verification issues a protected device token only when requested.");
        var profileJson = JsonSerializer.Serialize(enrolled.DeviceToken);
        Check(!profileJson.Contains(Fixture.RememberToken, StringComparison.Ordinal)
            && !profileJson.Contains(Fixture.Password, StringComparison.Ordinal), "Stored preferences contain no plaintext credentials.");
        var saved = JsonSerializer.Deserialize<RememberedTwoFactorToken>(profileJson)!;
        server.ExpectOptIn = false;
        var remembered = await client.SignInWithRememberedDeviceAsync(
            account with { Id = Guid.NewGuid() }, Fixture.Password, device, null, token, saved);
        using (remembered.Session)
            Check(remembered.Session.IsUnlocked && remembered.DeviceToken == enrolled.DeviceToken
                && server.RememberedRequests == 1, "The next login uses the protected token without renewing it.");

        server.RejectRemembered = true;
        await ExpectAsync(async () => (await client.SignInWithRememberedDeviceAsync(
            account, Fixture.Password, device, null, token, saved)).Session, BitwardenProblem.TwoFactorRequired);
        Check(server.RememberedRequests == 2, "A revoked token returns a normal challenge without retrying the remembered request.");
        server.RejectRemembered = false;

        var secret = Encoding.UTF8.GetBytes(Fixture.Password);
        var key = Rfc2898DeriveBytes.Pbkdf2(secret, Encoding.UTF8.GetBytes(Fixture.Email), 6000, HashAlgorithmName.SHA256, 32);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var protectedToken = saved;
            Check(RememberedDevice.Open(protectedToken, account, device, key, now) == Fixture.RememberToken
                && RememberedDevice.Open(protectedToken, account, device, key, now.AddDays(31)) is null
                && RememberedDevice.Open(protectedToken with { ExpiresAt = now.AddDays(60) },
                    account, device, key, now.AddDays(31)) is null
                && RememberedDevice.Open(protectedToken, account, device, key, now.AddMinutes(-1)) is null
                && RememberedDevice.Open(protectedToken, account, Guid.NewGuid(), key, now) is null
                && RememberedDevice.Open(protectedToken, account with { Email = "other@example.invalid" }, device, key, now) is null
                && RememberedDevice.Open(protectedToken, account with { Endpoints = new(Identity: "https://other.invalid") }, device, key, now) is null
                && RememberedDevice.Open(protectedToken, account, device, new byte[32], now) is null
                && RememberedDevice.Open(protectedToken with { Ciphertext = "malformed-base64" }, account, device, key, now) is null,
                "The local token expires and fails closed on account, device, server, password or integrity mismatch.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(secret);
        }

        server.ExpectOptIn = true;
        server.OmitRememberToken = true;
        var omitted = await client.SignInWithRememberedDeviceAsync(account, Fixture.Password, device,
            new("123456", 0) { RememberDevice = true }, token);
        using (omitted.Session)
            Check(omitted.Session.IsUnlocked && omitted.RememberDeviceFailed && omitted.DeviceToken is null,
                "Servers that omit the token still complete successful sign-in.");
        server.ExpectOptIn = false;
        server.OmitRememberToken = false;
        Console.WriteLine("PASS: two-step device opt-in, provider 5 reuse, revocation challenge, expiry, password and DPAPI binding, and no-token fallback.");
    }

    private static async Task<BitwardenException> ExpectAsync(Func<Task<VaultSession>> signIn, BitwardenProblem expected)
    {
        try { using var unexpected = await signIn(); }
        catch (BitwardenException error) when (error.Problem == expected) { return error; }
        throw new InvalidOperationException($"Expected the synthetic challenge {expected}.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Fixture : HttpMessageHandler
    {
        public const string Email = "fixture@example.invalid";
        public const string Password = " synthetic password ";
        public const string RememberToken = "synthetic-device-token+A/==";
        public const string HardwareCode = "ccccccbcdefghijklnrtuvccccccbcdefghijklnrtuv";
        private readonly Guid _device;
        private readonly Guid _user = Guid.NewGuid();
        private readonly string _key;
        private readonly string _authHash;
        public int EmailRequests { get; private set; }
        public int PasswordHintRequests { get; private set; }
        public bool PasswordHintLimited { get; set; }
        public int RememberedRequests { get; private set; }
        public bool ExpectOptIn { get; set; }
        public bool RejectRemembered { get; set; }
        public bool OmitRememberToken { get; set; }
        public string Challenge { get; set; } = """{"TwoFactorProviders2":{"1":{"Email":"f****@example.invalid"},"7":null,"0":null,"3":{"Nfc":false}}}""";

        public Fixture(Guid device)
        {
            _device = device;
            var password = Encoding.UTF8.GetBytes(Password);
            var masterKey = Rfc2898DeriveBytes.Pbkdf2(password, Encoding.UTF8.GetBytes(Email), 6000, HashAlgorithmName.SHA256, 32);
            var masterHash = Rfc2898DeriveBytes.Pbkdf2(masterKey, password, 1, HashAlgorithmName.SHA256, 32);
            var encryptionKey = RandomNumberGenerator.GetBytes(64);
            var stretched = new byte[64];
            try
            {
                HKDF.Expand(HashAlgorithmName.SHA256, masterKey, stretched.AsSpan(0, 32), "enc"u8);
                HKDF.Expand(HashAlgorithmName.SHA256, masterKey, stretched.AsSpan(32), "mac"u8);
                _key = BitwardenCrypto.EncryptMessage(encryptionKey, stretched);
                _authHash = Convert.ToBase64String(masterHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(password);
                CryptographicOperations.ZeroMemory(masterKey);
                CryptographicOperations.ZeroMemory(masterHash);
                CryptographicOperations.ZeroMemory(encryptionKey);
                CryptographicOperations.ZeroMemory(stretched);
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            var url = request.RequestUri!;
            var path = url.AbsolutePath;
            if (url.Host == "identity.fixture.invalid" && request.Method == HttpMethod.Post)
            {
                if (path == "/accounts/prelogin/password")
                    return Json("""{"kdf":0,"kdfIterations":6000}""");
                if (path == "/connect/token")
                {
                    var transport = await request.Content!.ReadAsStringAsync(cancellation);
                    var values = transport.Split('&').Select(pair => pair.Split('=', 2))
                        .ToDictionary(pair => pair[0], pair => WebUtility.UrlDecode(pair[1]));
                    Check(values["password"] == _authHash && values["username"] == Email
                        && values["deviceIdentifier"] == _device.ToString(), "Token request keeps its hash and device binding");
                    var provider = values.GetValueOrDefault("twoFactorProvider");
                    var code = values.GetValueOrDefault("twoFactorToken");
                    var deviceOtp = values.GetValueOrDefault("newDeviceOtp");
                    if (code is null && deviceOtp is null) return Json(Challenge, HttpStatusCode.BadRequest);
                    var remember = values.GetValueOrDefault("twoFactorRemember");
                    if (provider == "5")
                    {
                        RememberedRequests++;
                        Check(code == RememberToken && remember == "0" && deviceOtp is null, "Remembered login must use provider 5 without renewing it.");
                        if (RejectRemembered) return Json(Challenge, HttpStatusCode.BadRequest);
                    }
                    else Check(remember == (provider is null ? null : ExpectOptIn ? "1" : "0"),
                        "Remembering a device requires explicit two-step opt-in and does not affect new-device OTP.");
                    var accepted = (provider, code, deviceOtp) switch
                    {
                        ("3", HardwareCode, null) => true,
                        ("2" or "6", "synthetic-code|fixture+duo/state=", null) => true,
                        ("1", "987654", null) => EmailRequests == 1,
                        ("0", "123456", null) => true,
                        ("5", RememberToken, null) => true,
                        ("7", { } assertion, null) => JsonElement.Parse(assertion).Text("rawId") == WebAuthnTwoStepChecks.Credential,
                        (null, null, "765432") => EmailRequests == 2,
                        _ => false,
                    };
                    return accepted ? Json(JsonSerializer.Serialize(new
                        {
                            key = _key, access_token = "fixture-access",
                            TwoFactorToken = remember == "1" && !OmitRememberToken ? RememberToken : null,
                        }))
                        : Json("""{"error":"invalid_grant"}""", HttpStatusCode.BadRequest);
                }
            }
            if (url.Host == "api.fixture.invalid")
            {
                if (request.Method == HttpMethod.Get && path == "/sync")
                {
                    Check(request.Headers.Authorization?.Parameter == "fixture-access", "Sync requires the token issued after verification");
                    return Json(JsonSerializer.Serialize(new { profile = new { id = _user, email = Email, key = _key }, ciphers = Array.Empty<object>() }));
                }
                if (request.Method == HttpMethod.Post && path == "/accounts/password-hint")
                {
                    using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellation));
                    Check(body.RootElement.Text("email") == Email && body.RootElement.EnumerateObject().Count() == 1
                        && request.Headers.Authorization is null && request.Headers.CacheControl?.NoStore == true
                        && request.Headers.Host is null, "Only the normalized email is sent to the account's API without authentication.");
                    PasswordHintRequests++;
                    return new(PasswordHintLimited ? HttpStatusCode.TooManyRequests : HttpStatusCode.NoContent);
                }
                if (request.Method == HttpMethod.Post && path is "/two-factor/send-email-login" or "/accounts/resend-new-device-otp")
                {
                    using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellation));
                    Check(body.RootElement.Text("email") == Email && body.RootElement.Text("masterPasswordHash") == _authHash
                        && body.RootElement.Text("deviceIdentifier") == _device.ToString()
                        && request.Headers.GetValues("Device-Identifier").Single() == _device.ToString()
                        && request.Headers.Authorization is null, "Email request uses the same endpoint, device and password hash as login");
                    Check(EmailRequests == (path == "/two-factor/send-email-login" ? 0 : 1), "Email flows use separate endpoints.");
                    EmailRequests++;
                    return new(HttpStatusCode.NoContent);
                }
            }
            throw new InvalidOperationException("Unexpected request in the synthetic login flow.");
        }

        private static HttpResponseMessage Json(string value, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(value, Encoding.UTF8, "application/json") };
    }
}
