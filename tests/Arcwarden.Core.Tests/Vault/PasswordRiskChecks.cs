using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class PasswordRiskChecks
{
    public static async Task RunAsync()
    {
        await VerifyExposureAsync();
        await VerifyHealthReportAsync();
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

    private static async Task VerifyHealthReportAsync()
    {
        using var server = new RiskServer();
        using var vaultTransport = new HttpClient(server);
        using var session = server.Open(vaultTransport);
        var revision = session.Revision;
        var cancellation = CancellationToken.None;
        Check(session.CanViewPasswordHealth, "Premium vault sessions can open the password health report.");

        var report = await session.ScanPasswordHealthAsync(revision, cancellation);
        Check(report is not null && report.Revision == revision && report.CheckedCount == 6 && report.ExcludedCount == 1
            && report.WeakItems.Count == 2 && report.ReusedItems.Count == 4 && report.UnsecuredItems.Count == 2
            && report.ItemsById[server.Weak] is { IsWeak: true, IsReused: true, IsUnsecured: true, ReuseCount: 2 }
            && report.ItemsById[server.Strong] is { IsWeak: false, IsReused: true, IsUnsecured: false, ReuseCount: 2 }
            && report.ItemsById[server.Unique] is { IsWeak: false, IsReused: false, IsUnsecured: false, ReuseCount: 1 }
            && report.ItemsById[server.Empty] is { IsWeak: false, IsReused: false, IsUnsecured: true, ReuseCount: 1 }
            && !report.ItemsById.ContainsKey(server.Guarded)
            && !report.ItemsById.ContainsKey(server.Deleted)
            && server.Requests == 0,
            "Vault password health report must classify weak, reused, and unsecured-URL logins locally, report exact reuse counts, and exclude loopback HTTP and re-prompted/deleted items.");

        var cached = await session.ScanPasswordHealthAsync(revision, cancellation);
        Check(ReferenceEquals(report, cached), "Repeated health scans at the same revision reuse the cached report.");

        using (var free = server.Open(vaultTransport, premium: false))
            Check(!free.CanViewPasswordHealth && await free.ScanPasswordHealthAsync(free.Revision, cancellation) is null,
                "Non-premium accounts cannot run the password health report.");

        var weakRange = PasswordExposureClient.GetRange("password123");
        var strongRange = PasswordExposureClient.GetRange("r1y{j%q?P+N?fG]kXT6!jw/3Q");
        var responses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [weakRange.Prefix] = weakRange.Suffix.ToLowerInvariant() + ":42\r\n",
            [strongRange.Prefix] = strongRange.Suffix.ToLowerInvariant() + ":0\r\n",
        };
        using var batchRoute = new BatchExposureServer(responses);
        using var batchHttp = new HttpClient(batchRoute);
        var api = new PasswordExposureClient(batchHttp);
        var progressEvents = new List<VaultPasswordExposureScanProgress>();
        var progress = new SyncProgress<VaultPasswordExposureScanProgress>(progressEvents.Add);

        var exposures = await session.ScanPasswordExposuresAsync(revision, api, progress, cancellation);
        Check(exposures is not null && exposures.Revision == revision && exposures.CheckedCount == 6 && exposures.FailedCount == 0
            && exposures.ExposedIds.Count == 2 && exposures.ExposedIds.Contains(server.Weak)
            && !exposures.ExposedIds.Contains(server.Strong) && !exposures.ExposedIds.Contains(server.Unique)
            && batchRoute.Requests == 4 && progressEvents.Count > 0 && progressEvents[^1].Checked == 6 && progressEvents[^1].Total == 6,
            "Batch exposure scans deduplicate shared prefixes (6 passwords across 4 unique prefixes = 4 requests), report progress, and flag all logins sharing an exposed password.");
        Check(ReferenceEquals(exposures, session.CachedPasswordExposureReport(revision)),
            "Completed exposure reports remain cached for the active revision.");

        // Re-running uses the cached per-item exposure verdicts without hitting the network again.
        var secondRun = await session.ScanPasswordExposuresAsync(revision, api, null, cancellation);
        Check(secondRun is not null && secondRun.ExposedIds.Count == 2 && batchRoute.Requests == 4,
            "Cached exposure verdicts avoid duplicate range lookups on re-scan.");

        // Partial prefix failure reports failed count without losing successful matches.
        using var partialSession = server.Open(vaultTransport);
        batchRoute.FailPrefix = strongRange.Prefix;
        var partial = await partialSession.ScanPasswordExposuresAsync(partialSession.Revision, api, null, cancellation);
        Check(partial is not null && partial.FailedCount == 2 && partial.CheckedCount == 4
            && partial.ExposedIds.Count == 2 && partial.ExposedIds.Contains(server.Weak),
            "Failed prefix lookups are counted without discarding exposed matches from other prefixes.");

        // Locking clears cached health and exposure reports and rejects new scans.
        Check(VaultSession.IsUnsecuredWebsite("http://example.invalid/login")
            && !VaultSession.IsUnsecuredWebsite("https://example.invalid/login")
            && !VaultSession.IsUnsecuredWebsite("http://localhost:8080")
            && !VaultSession.IsUnsecuredWebsite("http://127.0.0.1/test")
            && !VaultSession.IsUnsecuredWebsite("http://example.invalid/login", match: 4)
            && !VaultSession.IsUnsecuredWebsite("http://example.invalid/login", match: 5),
            "IsUnsecuredWebsite must flag only non-loopback HTTP URIs without regex/never match modes.");

        var uniqueDetails = session.ReadItemDetails(server.Unique);
        Check(uniqueDetails is { PasswordUpdated: { } pwdUpdated, PasswordHistoryCount: 2 }
            && pwdUpdated == new DateTimeOffset(2026, 11, 15, 10, 30, 0, TimeSpan.Zero),
            "ReadItemDetails must expose login password revision timestamp and password history count.");

        session.Lock();
        Check(!session.CanViewPasswordHealth && session.CachedPasswordExposureReport(revision) is null
            && await session.ScanPasswordHealthAsync(revision, cancellation) is null
            && await session.ScanPasswordExposuresAsync(revision, api, null, cancellation) is null,
            "Locking clears cached vault health and exposure reports.");
        Console.WriteLine("PASS: vault-wide password health report, exact reuse counts, prefix-deduplicated batch exposure scan, partial failure handling and lock cleanup.");
    }

    private sealed class SyncProgress<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }

    private sealed class BatchExposureServer(Dictionary<string, string> overrides) : HttpMessageHandler
    {
        internal string? FailPrefix { get; set; }
        internal int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Requests++;
            var uri = request.RequestUri!;
            Check(request.Method == HttpMethod.Get && uri.Host == "api.pwnedpasswords.com"
                && uri.AbsolutePath.StartsWith("/range/", StringComparison.Ordinal)
                && request.Headers.CacheControl?.NoStore == true
                && request.Headers.GetValues("Add-Padding").Single() == "true",
                "Batch exposure requests must use padded range lookups without credentials.");
            var prefix = uri.AbsolutePath["/range/".Length..];
            Check(prefix.Length == 5, "Only a five-character prefix may be transmitted.");
            if (FailPrefix is not null && prefix.Equals(FailPrefix, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            var body = overrides.TryGetValue(prefix, out var custom)
                ? custom : new string('0', 35) + ":0\r\n";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.ASCII, "text/plain"),
            });
        }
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
            var rows = new JsonArray
            {
                Login(Weak, "Weak login", "password123", uri: "http://legacy.invalid/login"),
                Login(Strong, "Reused login", StrongPassword, uri: "https://secure.invalid/login"),
                Login(_strongDuplicate, "Reused second login", StrongPassword, uri: "http://localhost:8080/login"),
                Login(Unique, "Unique login", UniquePassword, uri: "https://unique.invalid/",
                    passwordUpdated: new DateTimeOffset(2026, 11, 15, 10, 30, 0, TimeSpan.Zero), historyCount: 2),
                Login(Guid.NewGuid(), "Case differs", UniquePassword.ToLowerInvariant()),
                Login(Guarded, "Re-prompted login", UniquePassword, reprompt: 1, uri: "http://guarded.invalid/"),
                Login(Deleted, "Deleted login", UniquePassword, deleted: DateTimeOffset.UtcNow, uri: "http://deleted.invalid/"),
                Login(Empty, "No password", "", uri: "http://nopass.invalid/"),
            };
            if (!RemoveWeakDuplicate) rows.Add(Login(_weakDuplicate, "Weak second login", "password123"));
            var payload = new JsonObject
            {
                ["profile"] = new JsonObject
                {
                    ["id"] = _user.ToString(),
                    ["email"] = "risk@example.invalid",
                    ["premium"] = premium,
                    ["premiumFromOrganization"] = sponsored,
                },
                ["ciphers"] = rows,
                ["folders"] = new JsonArray(),
            };
            using var document = JsonDocument.Parse(payload.ToJsonString());
            return document.RootElement.Clone();
        }

        private JsonObject Login(Guid id, string name, string password, int reprompt = 0, DateTimeOffset? deleted = null,
            string? uri = null, DateTimeOffset? passwordUpdated = null, int historyCount = 0)
        {
            var login = new JsonObject
            {
                ["username"] = Encrypt("fixture"),
                ["password"] = Encrypt(password),
                ["uris"] = uri is null ? new JsonArray() : new JsonArray
                {
                    new JsonObject { ["uri"] = Encrypt(uri), ["match"] = null },
                },
            };
            if (passwordUpdated is { } updated) login["passwordRevisionDate"] = updated.ToString("O");
            var history = new JsonArray();
            for (var index = 0; index < historyCount; index++)
            {
                history.Add(new JsonObject
                {
                    ["password"] = Encrypt($"previous-password-{index}"),
                    ["lastUsedDate"] = DateTimeOffset.UnixEpoch.AddDays(index + 1).ToString("O"),
                });
            }
            return new()
            {
                ["id"] = id.ToString(),
                ["type"] = 1,
                ["name"] = Encrypt(name),
                ["reprompt"] = reprompt,
                ["deletedDate"] = deleted?.ToString("O"),
                ["revisionDate"] = DateTimeOffset.UnixEpoch.ToString("O"),
                ["login"] = login,
                ["passwordHistory"] = history,
            };
        }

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
