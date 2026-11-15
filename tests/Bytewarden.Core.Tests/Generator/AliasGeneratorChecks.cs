using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bytewarden.Core;

internal static class AliasGeneratorChecks
{
    private const string Key = "synthetic-provider-key";
    private const string Capability = "https://www.fastmail.com/dev/maskedemail";

    public static async Task RunAsync()
    {
        using var handler = new FixtureHandler();
        using var http = new HttpClient(handler);
        var client = new EmailAliasClient(http);
        var cancellation = CancellationToken.None;
        var website = new Uri("https://login.example.invalid:8443/private?session=must-not-leave#private");
        var providers = new[]
        {
            (AliasProvider.SimpleLogin, "simple@alias.invalid", "", "https://simple.example.invalid/custom", (string?)null),
            (AliasProvider.AddyIo, "addy@alias.invalid", "MÜNCHEN.example", "http://localhost:8060/addy", "http://localhost:8060/addy"),
            (AliasProvider.FirefoxRelay, "relay@mozmail.com", "", "", null),
            (AliasProvider.Fastmail, "fast@alias.invalid", "", "", null),
            (AliasProvider.ForwardEmail, "forward@hideaddress.net", "hideaddress.net", "", null),
            (AliasProvider.DuckDuckGo, "duck@duck.com", "", "", null),
        };
        foreach (var (provider, expected, domain, endpoint, trust) in providers)
            Assert(await client.CreateAsync(provider, Key, domain, endpoint, trust, cancellation, website) == expected,
                $"Alias response from {provider}");
        Assert(handler.Count == 7, "Six providers produce seven requests including Fastmail discovery");

        await Expect(AliasProblem.UntrustedServer, () => client.CreateAsync(AliasProvider.AddyIo, Key, "alias.invalid",
            "http://localhost:8060/addy", "http://localhost:8061/addy", cancellation));
        await Expect(AliasProblem.UntrustedServer, () => client.CreateAsync(AliasProvider.SimpleLogin, Key, null,
            "https://[::ffff:127.0.0.1]", null, cancellation));
        await Expect(AliasProblem.InvalidServer, () => client.CreateAsync(AliasProvider.SimpleLogin, Key, null,
            "https://name:password@selfhost.invalid", null, cancellation));
        await Expect(AliasProblem.InvalidServer, () => client.CreateAsync(AliasProvider.Fastmail, Key, null,
            "https://unrelated.invalid", null, cancellation));
        await Expect(AliasProblem.InvalidDomain, () => client.CreateAsync(AliasProvider.ForwardEmail, Key, "alias.invalid/path",
            null, null, cancellation));
        await Expect(AliasProblem.InvalidKey, () => client.CreateAsync(AliasProvider.DuckDuckGo, "bad\r\nkey", null,
            null, null, cancellation));
        Assert(handler.Count == 7, "Invalid inputs never reach a provider");

        foreach (var (status, problem) in new[]
        {
            (HttpStatusCode.Unauthorized, AliasProblem.InvalidKey), (HttpStatusCode.Forbidden, AliasProblem.Denied),
            (HttpStatusCode.TooManyRequests, AliasProblem.RateLimited), (HttpStatusCode.Redirect, AliasProblem.Unavailable),
        })
        {
            handler.Status = status;
            var count = handler.Count;
            await Expect(problem, () => client.CreateAsync(AliasProvider.DuckDuckGo, Key, null, null, null, cancellation));
            Assert(handler.Count == count + 1, "A provider failure or redirect is not retried");
        }
        handler.Status = HttpStatusCode.Created;
        handler.BodyOverride = """{"address":"bad@unexpected.invalid"}""";
        await Expect(AliasProblem.InvalidResponse, () => client.CreateAsync(AliasProvider.DuckDuckGo, Key, null, null, null, cancellation));
        handler.BodyOverride = """{"address":123}""";
        await Expect(AliasProblem.InvalidResponse, () => client.CreateAsync(AliasProvider.DuckDuckGo, Key, null, null, null, cancellation));
        handler.BodyOverride = new string('x', 300 * 1024);
        await Expect(AliasProblem.Unavailable, () => client.CreateAsync(AliasProvider.DuckDuckGo, Key, null, null, null, cancellation));
        handler.BodyOverride = null;
        using var abort = new CancellationTokenSource();
        handler.CancelWhenSent = abort;
        try
        {
            await client.CreateAsync(AliasProvider.DuckDuckGo, Key, null, null, null, abort.Token);
            throw new InvalidOperationException("A cancelled response cannot provide an alias");
        }
        catch (OperationCanceledException) { }
        VerifyLocalAddresses();
        await VerifyStorageAsync();
        Console.WriteLine("PASS: six email alias providers, exact authentication and destinations, minimal website data, trust gating, cancellation, and encrypted account/provider settings.");
    }

    private static void VerifyLocalAddresses()
    {
        var site = EmailAddressGenerator.WebsiteLabel(new Uri("https://LOGIN.example.co.uk:8443/signin?q=private#fragment"));
        Assert(site == "login.example.co.uk", "Website labels use the full hostname without a port, path or query");
        Assert(EmailAddressGenerator.PlusAddress("alice@example.net", site) == "alice+login.example.co.uk@example.net"
            && EmailAddressGenerator.PlusAddress("alice+work@example.net", site) == "alice+worklogin.example.co.uk@example.net",
            "Website plus addresses preserve the mailbox and extend an existing subaddress");
        Assert(EmailAddressGenerator.PlusAddress("\"a b\"@example.net", site) == "\"a b+login.example.co.uk\"@example.net",
            "Quoted local parts remain quoted");
        Assert(EmailAddressGenerator.CatchAll(" @EXAMPLE.NET ", site) == "login.example.co.uk@example.net",
            "A catch-all website address uses the selected delivery domain");

        var idn = EmailAddressGenerator.WebsiteLabel(new Uri("https://MÜNCHEN.example./signin"));
        Assert(idn == "xn--mnchen-3ya.example"
            && EmailAddressGenerator.CatchAll("münchen.example", idn) == "xn--mnchen-3ya.example@xn--mnchen-3ya.example",
            "Internationalized names are represented as valid ASCII labels");
        Assert(EmailAddressGenerator.WebsiteLabel(new Uri("http://localhost:8080")) == "localhost"
            && EmailAddressGenerator.WebsiteLabel(new Uri("http://127.0.0.1:8080")) == "127.0.0.1",
            "Localhost and IPv4 labels are valid in email local parts");

        foreach (var invalid in new[] { "file:///tmp/account", "https://user@example.com", "http://[::1]:8080",
            "https://" + new string('a', 60) + ".example.com" })
            Assert(EmailAddressGenerator.WebsiteLabel(new Uri(invalid)) is null, "Unusable website labels are rejected");
        foreach (var invalid in new[] { "", "example", "@", "example..net", "example.net/path", "https://example.net" })
            Assert(EmailAddressGenerator.CatchAll(invalid, site) is null, "Malformed catch-all destinations are rejected");
        Assert(EmailAddressGenerator.PlusAddress("invalid", site) is null
            && EmailAddressGenerator.PlusAddress(new string('a', 58) + "@example.net", site) is null
            && EmailAddressGenerator.PlusAddress(new string('你', 20) + "@example.net", site) is null,
            "Plus-address generation enforces valid mailboxes and byte-length limits");

        var random = Enumerable.Range(0, 24).Select(_ => EmailAddressGenerator.CatchAll("example.net", null)!).ToArray();
        Assert(random.Distinct().Count() > 1 && random.All(value => value.Length == 20
            && value.EndsWith("@example.net", StringComparison.Ordinal)
            && value[..8].All(character => char.IsAsciiLetterLower(character) || char.IsAsciiDigit(character))),
            "Random mode uses eight lowercase alphanumeric characters");
        var plus = EmailAddressGenerator.PlusAddress("alice+work@example.net", null);
        Assert(plus is { Length: 30 } && plus.StartsWith("alice+work", StringComparison.Ordinal)
            && plus.EndsWith("@example.net", StringComparison.Ordinal), "Random plus addresses keep the existing tag");
        Console.WriteLine("PASS: local email generation with exact website hostnames, preserved tags, IDN, and email bounds.");
    }

    private static async Task VerifyStorageAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), "bytewarden-alias-" + Guid.NewGuid().ToString("N"));
        var store = new AliasSettingsStore(path);
        var user = Guid.NewGuid();
        var profile = new AccountProfile(Guid.NewGuid(), "owner@example.invalid", AccountServer.SelfHosted, "https://vault.invalid");
        var key = RandomNumberGenerator.GetBytes(64);
        var nextKey = RandomNumberGenerator.GetBytes(64);
        using var doc = JsonDocument.Parse("{}");
        var snapshot = new VaultSnapshot(user, doc.RootElement);
        var client = new BitwardenClient();
        var cancellation = CancellationToken.None;
        try
        {
            using var session = new VaultSession(client, profile, "synthetic", null, snapshot, key.ToArray(), "synthetic");
            Assert(await store.LoadAsync(session, AliasProvider.SimpleLogin, cancellation) is null, "Fresh account has no saved key");
            await store.SaveAsync(session, AliasProvider.SimpleLogin, new("http://localhost:9090/sl", "", Key, true), cancellation);
            await store.SaveAsync(session, AliasProvider.AddyIo, new("https://app.addy.io", "example.invalid", "second-key", false), cancellation);
            Assert(Directory.GetFiles(path, "*.alias").All(file => File.ReadAllText(file).StartsWith("2.", StringComparison.Ordinal)
                && !File.ReadAllText(file).Contains(Key, StringComparison.Ordinal)
                && !File.ReadAllText(file).Contains("localhost", StringComparison.Ordinal)), "No API keys or server settings are persisted in cleartext");
            using var reopened = new VaultSession(client, profile, "synthetic", null, snapshot, key.ToArray(), "synthetic");
            Assert(await store.LoadAsync(reopened, AliasProvider.SimpleLogin, cancellation) is
                { ApiKey: Key, Server: "http://localhost:9090/sl", Trusted: true }
                && await store.LoadAsync(reopened, AliasProvider.AddyIo, cancellation) is
                    { ApiKey: "second-key", Domain: "example.invalid", Trusted: false }, "A new unlocked session restores separate provider settings");

            using var otherAccount = new VaultSession(client, profile with { Id = Guid.NewGuid() }, "synthetic", null,
                snapshot, key.ToArray(), "synthetic");
            Assert(await store.LoadAsync(otherAccount, AliasProvider.SimpleLogin, cancellation) is null,
                "Another account does not inherit alias settings");
            using var wrongKey = new VaultSession(client, profile, "synthetic", null, snapshot, nextKey.ToArray(), "synthetic");
            await RejectCrypto(() => store.LoadAsync(wrongKey, AliasProvider.SimpleLogin, cancellation));
            using var otherUser = new VaultSession(client, profile, "synthetic", null,
                new VaultSnapshot(Guid.NewGuid(), doc.RootElement), key.ToArray(), "synthetic");
            await RejectCrypto(() => store.LoadAsync(otherUser, AliasProvider.SimpleLogin, cancellation));
            var stored = Directory.GetFiles(path, "*-0.alias").Single();
            var misplaced = Path.Combine(path, Path.GetFileName(stored).Replace("-0.alias", "-2.alias"));
            File.Copy(stored, misplaced);
            await RejectCrypto(() => store.LoadAsync(reopened, AliasProvider.FirefoxRelay, cancellation));

            reopened.Lock();
            try
            {
                await store.LoadAsync(reopened, AliasProvider.SimpleLogin, cancellation);
                throw new InvalidOperationException("Locked vault exposed an API key");
            }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
            Assert(reopened.Unlock(key), "Synthetic vault can reopen");
            await store.DeleteAsync(reopened, AliasProvider.SimpleLogin, cancellation);
            Assert(await store.LoadAsync(reopened, AliasProvider.SimpleLogin, cancellation) is null
                && await store.LoadAsync(reopened, AliasProvider.AddyIo, cancellation) is not null,
                "Forget removes only the selected provider");
            await store.DeleteAsync(profile, null, cancellation);
            Assert(!Directory.EnumerateFiles(path).Any(), "Account cleanup removes all provider settings");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(nextKey);
            if (Directory.Exists(path))
            {
                foreach (var file in Directory.EnumerateFiles(path, "*.alias")) File.Delete(file);
                Directory.Delete(path);
            }
        }
    }

    private static async Task RejectCrypto(Func<Task> action)
    {
        try { await action(); }
        catch (CryptographicException) { return; }
        throw new InvalidOperationException("Unbound alias ciphertext was accepted");
    }

    private static async Task Expect(AliasProblem problem, Func<Task> action)
    {
        try { await action(); }
        catch (EmailAliasException error) when (error.Problem == problem) { return; }
        throw new InvalidOperationException($"Expected alias error {problem}");
    }

    private static void Assert(bool condition, string detail)
    {
        if (!condition) throw new InvalidOperationException(detail);
    }

    private sealed class FixtureHandler : HttpMessageHandler
    {
        public int Count { get; private set; }
        public HttpStatusCode Status { get; set; } = HttpStatusCode.Created;
        public string? BodyOverride { get; set; }
        public CancellationTokenSource? CancelWhenSent { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Count++;
            CancelWhenSent?.Cancel();
            cancellation.ThrowIfCancellationRequested();
            var uri = request.RequestUri!;
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellation);
            Assert(!uri.AbsoluteUri.Contains("must-not-leave", StringComparison.Ordinal)
                && !body.Contains("must-not-leave", StringComparison.Ordinal) && !body.Contains("/private", StringComparison.Ordinal),
                "Provider cannot receive item URL paths, fragments or queries");
            var auth = request.Headers.Authorization;
            var data = uri.Host switch
            {
                "simple.example.invalid" when request.Method == HttpMethod.Post && uri.PathAndQuery == "/custom/api/alias/random/new?hostname=login.example.invalid"
                    && request.Headers.GetValues("Authentication").Single() == Key && body.Contains("login.example.invalid", StringComparison.Ordinal)
                    => """{"alias":"simple@alias.invalid"}""",
                "localhost" when request.Method == HttpMethod.Post && uri.Port == 8060 && uri.AbsolutePath == "/addy/api/v1/aliases"
                    && auth?.ToString() == "Bearer " + Key && request.Headers.GetValues("X-Requested-With").Single() == "XMLHttpRequest"
                    && body.Contains("xn--mnchen-3ya.example", StringComparison.Ordinal)
                    => """{"data":{"email":"addy@alias.invalid"}}""",
                "relay.firefox.com" when request.Method == HttpMethod.Post && uri.AbsolutePath == "/api/v1/relayaddresses/"
                    && auth?.ToString() == "Token " + Key && body.Contains("https://login.example.invalid:8443", StringComparison.Ordinal)
                    => """{"full_address":"relay@mozmail.com"}""",
                "api.fastmail.com" when request.Method == HttpMethod.Get && uri.AbsolutePath == "/jmap/session"
                    && auth?.ToString() == "Bearer " + Key
                    => """{"primaryAccounts":{"https://www.fastmail.com/dev/maskedemail":"fixture-account"}}""",
                "api.fastmail.com" when request.Method == HttpMethod.Post && uri.AbsolutePath == "/jmap/api/"
                    && auth?.ToString() == "Bearer " + Key && body.Contains(Capability, StringComparison.Ordinal)
                    && body.Contains("fixture-account", StringComparison.Ordinal) && body.Contains("https://login.example.invalid:8443", StringComparison.Ordinal)
                    => """{"methodResponses":[["MaskedEmail/set",{"created":{"new-masked-email":{"email":"fast@alias.invalid"}}},"0"]]}""",
                "api.forwardemail.net" when request.Method == HttpMethod.Post && uri.AbsolutePath == "/v1/domains/hideaddress.net/aliases"
                    && auth?.ToString() == "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes(Key + ":"))
                    && body.Contains("login.example.invalid", StringComparison.Ordinal)
                    => """{"name":"forward","domain":{"name":"hideaddress.net"}}""",
                "quack.duckduckgo.com" when request.Method == HttpMethod.Post && uri.AbsolutePath == "/api/email/addresses"
                    && auth?.ToString() == "Bearer " + Key && body.Length == 0
                    => """{"address":"duck"}""",
                _ => throw new InvalidOperationException($"Unexpected fixture request to {uri.Host}{uri.AbsolutePath}"),
            };
            var response = new HttpResponseMessage(Status)
            {
                Content = new StringContent(BodyOverride ?? data, Encoding.UTF8, "application/json"),
            };
            if (Status == HttpStatusCode.Redirect) response.Headers.Location = new Uri("https://unrelated.invalid/");
            return response;
        }
    }
}
