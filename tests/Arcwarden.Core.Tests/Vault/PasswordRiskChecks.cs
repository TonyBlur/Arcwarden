using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;

internal static class PasswordRiskChecks
{
    public static async Task RunAsync()
    {
        await VerifyExposureAsync();
        using var server = new RiskServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var revision = session.Revision;
        var cancellation = CancellationToken.None;
        var weak = await session.CheckLoginPasswordAsync(server.Weak, revision, cancellation);
        Check(weak == (LoginPasswordRisk.Weak | LoginPasswordRisk.Reused), "The same weak password in two active logins must report both findings.");
        Check(await session.CheckLoginPasswordAsync(server.Strong, revision, cancellation) == LoginPasswordRisk.Reused,
            "A strong password reused verbatim is still flagged.");
        Check(await session.CheckLoginPasswordAsync(server.Unique, revision, cancellation) == LoginPasswordRisk.None,
            "Deleted and re-prompted duplicates must not disclose that a unique visible password matches them.");
        Check(await session.CheckLoginPasswordAsync(server.Guarded, revision, cancellation) is null
            && await session.CheckLoginPasswordAsync(server.Deleted, revision, cancellation) is null
            && await session.CheckLoginPasswordAsync(server.Empty, revision, cancellation) is null
            && server.Requests == 0, "Protected, deleted and passwordless logins return no diagnosis. Scans stay local.");

        using (var free = server.Open(http, premium: false))
            Check(!free.CanCheckLoginPassword(server.Weak)
                && await free.CheckLoginPasswordAsync(server.Weak, free.Revision, cancellation) is null,
                "The control follows the account entitlement.");
        using (var sponsored = server.Open(http, premium: false, sponsored: true))
            Check(sponsored.CanCheckLoginPassword(server.Weak), "Organization-sponsored Premium qualifies.");

        server.RemoveWeakDuplicate = true;
        await session.SyncAsync(cancellation);
        Check(await session.CheckLoginPasswordAsync(server.Weak, revision, cancellation) is null
            && await session.CheckLoginPasswordAsync(server.Weak, session.Revision, cancellation) == LoginPasswordRisk.Weak
            && server.Requests == 1, "A sync invalidates prior findings and the reuse scan uses the new encrypted snapshot.");

        session.DeactivateView();
        Check(!session.CanCheckLoginPassword(server.Weak)
            && await session.CheckLoginPasswordAsync(server.Weak, session.Revision, cancellation) is null,
            "Switching away blocks risk evaluation even if the inactive key is parked.");
        session.ActivateView();
        using (var source = new CancellationTokenSource())
        {
            source.Cancel();
            try
            {
                _ = await session.CheckLoginPasswordAsync(server.Weak, session.Revision, source.Token);
                throw new InvalidOperationException("A cancelled scan ran.");
            }
            catch (OperationCanceledException) { }
        }
        session.Lock();
        Check(!session.CanCheckLoginPassword(server.Weak)
            && await session.CheckLoginPasswordAsync(server.Weak, session.Revision, cancellation) is null,
            "Locking clears cached findings and denies more scans.");
        Console.WriteLine("PASS: local weak and reused password warnings, exact comparisons, access guards, entitlement, cancellation and sync invalidation.");
    }

    private static async Task VerifyExposureAsync()
    {
        using var server = new RiskServer();
        using var vaultTransport = new HttpClient(server);
        using var session = server.Open(vaultTransport);
        var range = PasswordExposureClient.GetRange("password123");
        Check(range == ("CBFDA", "C6008F9CAB4083784CBD1874F76618D2A97"), "The UTF-8 digest must split at five characters.");
        var unicode = PasswordExposureClient.GetRange(" 密码 🧪 ");
        Check(unicode.Prefix + unicode.Suffix == Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(" 密码 🧪 "))),
            "Unicode and surrounding spaces participate in the exact fingerprint.");
        using var route = new ExposureServer(range.Prefix, range.Suffix.ToLowerInvariant() + ":11\r\n");
        using var riskTransport = new HttpClient(route);
        var api = new PasswordExposureClient(riskTransport);
        var revision = session.Revision;
        var cancellation = CancellationToken.None;
        Task<bool?> CheckItem(Guid id) => session.CheckLoginPasswordExposureAsync(id, revision, api, cancellation);

        Check(await CheckItem(server.Guarded) is null && await CheckItem(server.Deleted) is null
            && await CheckItem(server.Empty) is null && route.Requests == 0,
            "Protected, deleted and passwordless records must not leave the process.");
        using (var unsubscribed = server.Open(vaultTransport, premium: false))
            Check(await unsubscribed.CheckLoginPasswordExposureAsync(server.Weak, unsubscribed.Revision, api, cancellation) is null
                && route.Requests == 0, "Free accounts cannot make a Premium login disclosure.");

        Check(await CheckItem(server.Weak) == true && await CheckItem(server.Weak) == true && route.Requests == 1
            && server.Requests == 0, "Positive results use a single range request and the suffix comparison stays local.");
        route.Body = range.Suffix + ":0\n";
        session.DeactivateView();
        Check(await CheckItem(server.Weak) is null && route.Requests == 1, "An inactive view cannot disclose a new prefix.");
        session.ActivateView();
        revision = session.Revision;
        Check(await CheckItem(server.Weak) == false && route.Requests == 2, "Padding is ignored and switching accounts clears cached verdicts.");

        route.Body = range.Suffix + ":3\n<html>blocked</html>";
        await RejectExposureAsync<InvalidDataException>(() => api.IsExposedAsync(range, cancellation));
        route.Body = "";
        await RejectExposureAsync<InvalidDataException>(() => api.IsExposedAsync(range, cancellation));
        route.Body = new string('0', 131073);
        await RejectExposureAsync<HttpRequestException>(() => api.IsExposedAsync(range, cancellation));
        route.Status = HttpStatusCode.Redirect;
        route.Body = range.Suffix + ":3\n";
        await RejectExposureAsync<HttpRequestException>(() => api.IsExposedAsync(range, cancellation));

        using var pendingSession = server.Open(vaultTransport);
        route.Status = HttpStatusCode.OK;
        route.Hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var busy = pendingSession.CheckLoginPasswordExposureAsync(server.Weak, pendingSession.Revision, api, cancellation);
        await route.Hold.Task.WaitAsync(TimeSpan.FromSeconds(5));
        pendingSession.Lock();
        await RejectExposureAsync<OperationCanceledException>(async () => await busy.WaitAsync(TimeSpan.FromSeconds(5)));
        Check(!pendingSession.IsUnlocked, "Lock cancels an outstanding query before it can publish a result.");

        var targets = PasswordChangeTarget.FromWebsites([
            new("https://example.invalid:8443/login?tenant=private#secret"),
            new("https://example.invalid:8443/recover"),
            new("https://例子.invalid/login?token=private"),
            new("https://username:password@example.invalid/"),
            new("http://example.invalid/login"),
            new("http://localhost:8080/login"),
            new("javascript:alert(1)"),
            new("https://matcher.invalid/", Match: 4),
        ]);
        Check(targets.Length == 3 && targets[0].Change.AbsoluteUri == "https://example.invalid:8443/.well-known/change-password"
            && targets[1].Home.IdnHost == "xn--fsqu00a.invalid" && targets[2].Change.AbsoluteUri == "http://localhost:8080/.well-known/change-password",
            "Change-password destinations preserve origin and port, discard credentials and private URL data, and reject unsafe schemes.");
        Console.WriteLine("PASS: padded HTTPS exposure lookups, prefix-only transport, guarded records, cached verdicts, malformed/redirect handling, lock cancellation and safe password-change URLs.");
    }

    private static async Task RejectExposureAsync<T>(Func<Task> check) where T : Exception
    {
        try { await check(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private sealed class ExposureServer(string prefix, string body) : HttpMessageHandler
    {
        internal string Body { get; set; } = body;
        internal HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        internal TaskCompletionSource? Hold { get; set; }
        internal int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Requests++;
            Check(request.Method == HttpMethod.Get && request.RequestUri == new Uri($"https://api.pwnedpasswords.com/range/{prefix}")
                && request.Content is null && request.Headers.Authorization is null && !request.Headers.Contains("Cookie")
                && request.Headers.CacheControl?.NoStore == true && request.Headers.GetValues("Add-Padding").Single() == "true",
                "The disclosure must contain only the configured synthetic five-character prefix, with padding and no account information.");
            if (Hold is { } hold)
            {
                hold.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            }
            var result = new HttpResponseMessage(Status) { Content = new StringContent(Body, Encoding.ASCII, "text/plain") };
            if (Status == HttpStatusCode.Redirect) result.Headers.Location = new Uri("https://unexpected.invalid/");
            return result;
        }
    }


    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private sealed class RiskServer : HttpMessageHandler
    {
        private const string StrongPassword = "r1y{j%q?P+N?fG]kXT6!jw/3Q";
        private const string UniquePassword = "6^;Q+3VkgC3/5.&n9a$Xr_W]";
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(64);
        private readonly Guid _user = Guid.NewGuid();
        private readonly Guid _weakDuplicate = Guid.NewGuid();
        private readonly Guid _strongDuplicate = Guid.NewGuid();
        public Guid Weak { get; } = Guid.NewGuid();
        public Guid Strong { get; } = Guid.NewGuid();
        public Guid Unique { get; } = Guid.NewGuid();
        public Guid Guarded { get; } = Guid.NewGuid();
        public Guid Deleted { get; } = Guid.NewGuid();
        public Guid Empty { get; } = Guid.NewGuid();
        public bool RemoveWeakDuplicate { get; set; }
        public int Requests { get; private set; }

        public VaultSession Open(HttpClient http, bool premium = true, bool sponsored = false)
        {
            var account = new AccountProfile(Guid.NewGuid(), "risk@example.invalid", AccountServer.SelfHosted, "https://health.invalid");
            return new(new BitwardenClient(http), account, "fixture-token", null, new(_user, Snapshot(premium, sponsored)), _key.ToArray(), "risk-envelope");
        }

        private JsonElement Snapshot(bool premium, bool sponsored)
        {
            var rows = new List<object>
            {
                Login(Weak, "Weak login", "password123"),
                Login(Strong, "Reused login", StrongPassword),
                Login(_strongDuplicate, "Reused second login", StrongPassword),
                Login(Unique, "Unique login", UniquePassword),
                Login(Guid.NewGuid(), "Case differs", UniquePassword.ToLowerInvariant()),
                Login(Guarded, "Re-prompted login", UniquePassword, reprompt: 1),
                Login(Deleted, "Deleted login", UniquePassword, deleted: DateTimeOffset.UtcNow),
                Login(Empty, "No password", ""),
            };
            if (!RemoveWeakDuplicate) rows.Add(Login(_weakDuplicate, "Weak second login", "password123"));
            return JsonSerializer.SerializeToElement(new
            {
                profile = new { id = _user, email = "risk@example.invalid", premium, premiumFromOrganization = sponsored },
                ciphers = rows,
                folders = Array.Empty<object>(),
            });
        }

        private object Login(Guid id, string name, string password, int reprompt = 0, DateTimeOffset? deleted = null) => new
        {
            id, type = 1, name = Encrypt(name), reprompt, deletedDate = deleted, revisionDate = DateTimeOffset.UnixEpoch,
            login = new { username = Encrypt("fixture"), password = Encrypt(password) },
        };

        private string Encrypt(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), _key);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Requests++;
            Check(request.Method == HttpMethod.Get && request.RequestUri is { Host: "health.invalid", AbsolutePath: "/api/sync" },
                "Only the commanded account sync may use the network.");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(Snapshot(true, false).GetRawText(), Encoding.UTF8, "application/json"),
            });
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(_key);
            base.Dispose(disposing);
        }
    }
}
