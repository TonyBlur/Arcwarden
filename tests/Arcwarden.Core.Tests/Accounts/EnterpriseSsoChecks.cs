using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;

internal static class EnterpriseSsoChecks
{
    private const string Email = "sso@example.invalid";
    private const string Password = "synthetic master password";
    private const string Code = "sso-test-grant";

    public static async Task RunAsync()
    {
        using var end = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var cancellation = end.Token;
        var account = new AccountProfile(Guid.NewGuid(), Email, AccountServer.SelfHosted, "https://primary.fixture.invalid")
        {
            Endpoints = new(WebVault: "https://vault.fixture.invalid/private", Api: "https://api.fixture.invalid",
                Identity: "https://identity.fixture.invalid"),
        };
        using var listener = EnterpriseSsoLoopback.Open();
        var request = new EnterpriseSsoRequest(account, listener.Port);
        var settings = Fields(request.BrowserUri.Fragment.Split('?', 2)[1]);
        var state = settings["state"];
        var device = Guid.NewGuid();
        Check(request.BrowserUri.GetLeftPart(UriPartial.Path) == "https://vault.fixture.invalid/private/"
            && settings["clientId"] == "desktop" && settings["email"] == Email && settings["redirectUri"] == request.RedirectUri
            && Base64Url.DecodeFromChars(state).Length == 32
            && Base64Url.DecodeFromChars(settings["codeChallenge"]).Length == 32,
            "The browser uses the chosen web vault and configured desktop redirect with fresh PKCE and state.");
        Check(request.ReadCallback("/wrong?code=abc&state=" + state) is null
            && request.ReadCallback("/?code=abc&state=wrong") is null
            && request.ReadCallback($"/?code=abc&state={state}&st%61te=duplicate") is null
            && request.ReadCallback($"/?code=abc&error=bad&state={state}") is null
            && request.ReadCallback($"/?error=access_denied&state={state}") is { Code: null },
            "Unexpected paths, state, duplicates, and ambiguous callback results are rejected.");
        using var browser = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false });
        var callbackTask = listener.WaitAsync(request, "Return to Arcwarden", cancellation);
        using (var incorrectHost = new HttpRequestMessage(HttpMethod.Get, request.RedirectUri + $"/?code={Code}&state={state}"))
        {
            incorrectHost.Headers.Host = "other.fixture.invalid:" + listener.Port;
            using var response = await browser.SendAsync(incorrectHost, cancellation);
            Check(response.StatusCode == HttpStatusCode.BadRequest && !callbackTask.IsCompleted, "The Host header is bound to localhost.");
        }
        using (var incorrectState = await browser.GetAsync(request.RedirectUri + "/?code=bogus&state=bogus", cancellation))
            Check(incorrectState.StatusCode == HttpStatusCode.BadRequest && !callbackTask.IsCompleted,
                "A stale callback cannot complete the listener.");
        using (var callback = await browser.GetAsync(request.RedirectUri + $"/?code={Code}&state={state}_identifier=enterprise", cancellation))
            Check(callback.StatusCode == HttpStatusCode.OK && callback.Headers.CacheControl?.NoStore == true
                && !(await callback.Content.ReadAsStringAsync(cancellation)).Contains(Code, StringComparison.Ordinal),
                "The authenticated callback returns a local, non-cacheable page without the authorization code.");
        var grant = await callbackTask ?? throw new InvalidOperationException("No code was received.");
        using var fixture = new Fixture(device, settings["codeChallenge"], request.RedirectUri);
        using var http = new HttpClient(fixture, disposeHandler: false);
        var client = new BitwardenClient(http);

        var challenge = await Expect(BitwardenProblem.TwoFactorRequired,
            () => client.ExchangeEnterpriseSsoAsync(grant, device, null, cancellation));
        Check(challenge.TwoFactorMethods.Contains(TwoFactorMethod.Authenticator)
            && challenge.SsoEmailSessionToken == "fixture-email-session", "The authorization-code grant uses the normal MFA challenge.");
        await client.RequestEnterpriseSsoEmailAsync(grant, device, challenge.SsoEmailSessionToken, cancellation);
        Check(fixture.Resends == 1, "Email resend authorizes with the SSO challenge, without a password.");
        var pending = await client.ExchangeEnterpriseSsoAsync(grant, device, new("123456", 0), cancellation);
        await Expect(BitwardenProblem.SsoAccountMismatch,
            () => client.UnlockAuthenticatedVaultAsync(account with { Endpoints = new(Identity: "https://elsewhere.invalid") },
                pending, Password, cancellation));
        try { using var wrong = await client.UnlockAuthenticatedVaultAsync(account, pending, "incorrect", cancellation); }
        catch (CryptographicException) { }
        Check(fixture.Syncs == 0, "A local password failure does not fetch the vault.");
        fixture.AccountEmail = "another@example.invalid";
        await Expect(BitwardenProblem.SsoAccountMismatch,
            () => client.UnlockAuthenticatedVaultAsync(account, pending, Password, cancellation));
        fixture.AccountEmail = Email;
        using (var session = await client.UnlockAuthenticatedVaultAsync(account with { Id = Guid.NewGuid() }, pending, Password, cancellation))
            Check(session.IsUnlocked && fixture.Syncs == 2, "A verified session unlocks only for its corresponding account.");
        fixture.Passwordless = true;
        await Expect(BitwardenProblem.UnsupportedSsoUnlock,
            () => client.ExchangeEnterpriseSsoAsync(grant, device, new("123456", 0), cancellation));
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var abandoned = listener.WaitAsync(new EnterpriseSsoRequest(account, listener.Port), "Return", abort.Token);
        abort.Cancel();
        try
        {
            await abandoned;
            throw new InvalidOperationException("An abandoned SSO listener did not cancel.");
        }
        catch (OperationCanceledException) when (abort.IsCancellationRequested) { }
        Console.WriteLine("PASS: enterprise SSO browser route, PKCE, state, live loopback, cancellation, MFA, email resend, local unlock and account binding.");
    }

    private static Dictionary<string, string> Fields(string query) => query.Split('&').Select(field => field.Split('=', 2))
        .ToDictionary(field => field[0], field => WebUtility.UrlDecode(field[1]), StringComparer.Ordinal);

    private static void Check(bool result, string subject)
    {
        if (!result) throw new InvalidOperationException(subject);
    }

    private static async Task<BitwardenException> Expect(BitwardenProblem problem, Func<Task> action)
    {
        try { await action(); }
        catch (BitwardenException error) when (error.Problem == problem) { return error; }
        throw new InvalidOperationException("SSO expected " + problem);
    }

    private sealed class Fixture(Guid device, string pkce, string redirect) : HttpMessageHandler
    {
        private readonly Guid _account = Guid.NewGuid();
        private readonly string _wrapped = MakeEnvelope();
        public int Resends { get; private set; }
        public int Syncs { get; private set; }
        public string AccountEmail { get; set; } = Email;
        public bool Passwordless { get; set; }

        private static string MakeEnvelope()
        {
            var master = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Password), Encoding.UTF8.GetBytes(Email), 6000,
                HashAlgorithmName.SHA256, 32);
            var stretched = new byte[64];
            HKDF.Expand(HashAlgorithmName.SHA256, master, stretched.AsSpan(0, 32), "enc"u8);
            HKDF.Expand(HashAlgorithmName.SHA256, master, stretched.AsSpan(32), "mac"u8);
            return BitwardenCrypto.EncryptMessage(RandomNumberGenerator.GetBytes(64), stretched);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            switch (request.RequestUri!.AbsoluteUri)
            {
                case "https://identity.fixture.invalid/connect/token":
                    var fields = Fields(await request.Content!.ReadAsStringAsync(cancellation));
                    Check(request.Method == HttpMethod.Post && fields["grant_type"] == "authorization_code"
                        && fields["client_id"] == "desktop" && fields["scope"] == "api offline_access"
                        && fields["code"] == Code && fields["redirect_uri"] == redirect
                        && fields["deviceIdentifier"] == device.ToString() && !fields.ContainsKey("password")
                        && Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(fields["code_verifier"]))) == pkce,
                        "The selected identity service receives the original redirect and PKCE verifier.");
                    if (fields.GetValueOrDefault("twoFactorToken") != "123456")
                        return Reply("""{"twoFactorProviders2":{"0":null,"1":{"email":"s***@example.invalid"}},"ssoEmail2FaSessionToken":"fixture-email-session"}""",
                            HttpStatusCode.BadRequest);
                    Check(fields.GetValueOrDefault("twoFactorProvider") == "0", "The selected factor is part of the token request.");
                    return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(new
                    {
                        access_token = "access", refresh_token = "refresh", key = _wrapped, kdf = 0, kdfIterations = 6000,
                        userDecryptionOptions = new { hasMasterPassword = !Passwordless },
                    })) };
                case "https://api.fixture.invalid/two-factor/send-email-login":
                    using (var payload = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellation)))
                    {
                        Check(payload.RootElement.Text("ssoEmail2FaSessionToken") == "fixture-email-session"
                            && payload.RootElement.Text("deviceIdentifier") == device.ToString()
                            && payload.RootElement.Text("masterPasswordHash") is null,
                            "Verification resends are scoped to the same device and SSO challenge.");
                    }
                    Resends++;
                    return new(HttpStatusCode.NoContent);
                case "https://api.fixture.invalid/sync?excludeDomains=true":
                    Check(request.Headers.Authorization?.Parameter == "access", "Sync uses the SSO access token.");
                    Syncs++;
                    return Reply(JsonSerializer.Serialize(new
                    {
                        profile = new { id = _account, email = AccountEmail, key = _wrapped },
                        ciphers = Array.Empty<object>(),
                    }));
                default:
                    throw new InvalidOperationException("Unexpected SSO fixture endpoint.");
            }
        }
        private static HttpResponseMessage Reply(string body, HttpStatusCode code = HttpStatusCode.OK) =>
            new(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
