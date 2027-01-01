using System.Net;
using System.Text;
using Arcwarden.Core;

internal static class StabilityHardeningChecks
{
    public static async Task RunAsync()
    {
        VerifyCrashDiagnosticsZeroSecrets();
        VerifyCrashDiagnosticsBoundedRotation();
        VerifyBrowserProcessMatcher();
        await VerifyGitHubUpdateCheckerAsync();
        Console.WriteLine("PASS: zero-secret crash diagnostics, bounded log rotation, multi-browser matching, and GitHub update checker.");
    }

    private static void VerifyCrashDiagnosticsZeroSecrets()
    {
        Exception captured;
        try
        {
            ThrowWithSecretMessage();
            throw new InvalidOperationException("unreachable");
        }
        catch (Exception ex)
        {
            captured = ex;
        }

        var formatted = CrashDiagnostics.Format(
            captured,
            "VaultWindow.ManageSitePasskeys",
            "0.40.0",
            "Microsoft Windows NT 10.0.26100.0",
            packaged: true,
            new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero));

        Check(formatted.Contains("System.InvalidOperationException", StringComparison.Ordinal), "Outer exception type missing.");
        Check(formatted.Contains("System.FormatException", StringComparison.Ordinal), "Inner exception type missing.");
        Check(formatted.Contains("VaultWindow.ManageSitePasskeys", StringComparison.Ordinal), "Source header missing.");
        Check(formatted.Contains("v0.40.0", StringComparison.Ordinal), "Version header missing.");
        Check(!formatted.Contains("TOP-SECRET-MASTER-PASSWORD", StringComparison.Ordinal), "Exception.Message leaked!");
        Check(!formatted.Contains("user@example.invalid", StringComparison.Ordinal), "Inner Exception.Message leaked!");
        Check(!formatted.Contains("secret-token-value", StringComparison.Ordinal), "Exception.Data leaked!");

        var enStripped = CrashDiagnostics.SanitizeStackLine(@"   at Arcwarden.VaultWindow.Save() in D:\Users\alice\Arcwarden\VaultWindow.cs:line 42");
        Check(enStripped == "at Arcwarden.VaultWindow.Save()", $"English file path not stripped: {enStripped}");

        var zhStripped = CrashDiagnostics.SanitizeStackLine(@"   在 Arcwarden.VaultWindow.Save() 位置 C:\Users\alice\Arcwarden\VaultWindow.cs:行号 42");
        Check(zhStripped == "在 Arcwarden.VaultWindow.Save()", $"Chinese file path not stripped: {zhStripped}");
    }

    private static void ThrowWithSecretMessage()
    {
        var inner = new FormatException("user@example.invalid failed token parse");
        inner.Data["token"] = "secret-token-value";
        throw new InvalidOperationException("TOP-SECRET-MASTER-PASSWORD", inner);
    }

    private static void VerifyCrashDiagnosticsBoundedRotation()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "arcwarden-crash-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var entry = CrashDiagnostics.Format(
                new InvalidOperationException("secret"),
                "Test.Source",
                "0.40.0",
                "Windows",
                packaged: false,
                DateTimeOffset.UtcNow);
            for (var i = 0; i < 40; i++)
                Check(CrashDiagnostics.TryAppend(tempRoot, entry, maxBytes: 2048), "Crash log append failed.");

            var logPath = Path.Combine(tempRoot, CrashDiagnostics.LogFileName);
            Check(File.Exists(logPath), "crash.log not created.");
            var size = new FileInfo(logPath).Length;
            Check(size is > 0 and <= 2048, $"crash.log exceeded maxBytes: {size}");

            // StorageHygiene should prune stale crash.log.*.tmp files while preserving crash.log.
            var staleTmp = Path.Combine(tempRoot, "crash.log.1234.tmp");
            File.WriteAllText(staleTmp, "tmp");
            File.SetLastWriteTimeUtc(staleTmp, DateTime.UtcNow.AddMinutes(-15));
            var report = StorageHygiene.PruneOrphans(tempRoot, []);
            Check(report.RemovedTempFiles == 1, $"Expected stale crash tmp removed, got {report.RemovedTempFiles}");
            Check(!File.Exists(staleTmp), "Stale crash tmp still exists.");
            Check(File.Exists(logPath), "Active crash.log should be preserved.");
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static void VerifyBrowserProcessMatcher()
    {
        foreach (var chromium in new[] { "chrome", "msedge", "MSEdge.exe", "chromium", "brave", "vivaldi", "opera", "arc", "thorium", "supermium", "comet", "dia" })
        {
            Check(BrowserProcessMatcher.Matches(chromium, isFirefoxFamily: false), $"Expected Chromium match: {chromium}");
            Check(!BrowserProcessMatcher.Matches(chromium, isFirefoxFamily: true), $"Unexpected Firefox match: {chromium}");
        }

        foreach (var gecko in new[] { "firefox", "FIREFOX.EXE", "zen", "librewolf", "waterfox", "floorp", "mullvadbrowser", "firedragon" })
        {
            Check(BrowserProcessMatcher.Matches(gecko, isFirefoxFamily: true), $"Expected Firefox match: {gecko}");
            Check(!BrowserProcessMatcher.Matches(gecko, isFirefoxFamily: false), $"Unexpected Chromium match: {gecko}");
        }

        foreach (var nonBrowser in new[] { null, "", " ", "explorer", "powershell", "cmd", "notepad", "Arcwarden", "browser" })
        {
            Check(!BrowserProcessMatcher.Matches(nonBrowser, isFirefoxFamily: false), $"Unexpected Chromium match: {nonBrowser}");
            Check(!BrowserProcessMatcher.Matches(nonBrowser, isFirefoxFamily: true), $"Unexpected Firefox match: {nonBrowser}");
        }
    }

    private static async Task VerifyGitHubUpdateCheckerAsync()
    {
        const string payload = """
        [
          { "tag_name": "v0.42.0", "draft": true, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v0.42.0" },
          { "tag_name": "v0.41.0", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v0.41.0" },
          { "tag_name": "v0.40.0", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v0.40.0" },
          { "tag_name": "v9.9.9", "draft": false, "prerelease": false, "html_url": "https://evil.example/releases/tag/v9.9.9" }
        ]
        """;
        var bytes = Encoding.UTF8.GetBytes(payload);

        // 0.x preview channel discovers newer prerelease, ignores drafts and untrusted URLs.
        var previewUpdate = GitHubUpdateChecker.EvaluateReleasesJson(bytes, "0.40.0");
        Check(previewUpdate.Status == UpdateCheckStatus.UpdateAvailable, "Expected UpdateAvailable on 0.40.0.");
        Check(previewUpdate.LatestVersion == "0.41.0", $"Unexpected latest version: {previewUpdate.LatestVersion}");
        Check(previewUpdate.IsPrerelease, "Expected IsPrerelease=true.");
        Check(previewUpdate.ReleaseUrl?.AbsoluteUri == "https://github.com/TonyBlur/Arcwarden/releases/tag/v0.41.0", "Unexpected release URL.");

        // Already at latest 0.41.0 -> UpToDate.
        var upToDate = GitHubUpdateChecker.EvaluateReleasesJson(bytes, "0.41.0");
        Check(upToDate.Status == UpdateCheckStatus.UpToDate, "Expected UpToDate on 0.41.0.");

        // 1.x stable channel ignores prereleases (including -rc.x), detects newer stable releases.
        const string stablePayload = """
        [
          { "tag_name": "v1.2.0-rc.1", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.2.0-rc.1" },
          { "tag_name": "v1.2.0", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.2.0" },
          { "tag_name": "v1.1.0", "draft": false, "prerelease": false, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.1.0" }
        ]
        """;
        var stableUpdate = GitHubUpdateChecker.EvaluateReleasesJson(Encoding.UTF8.GetBytes(stablePayload), "1.0.0");
        Check(stableUpdate.Status == UpdateCheckStatus.UpdateAvailable && stableUpdate.LatestVersion == "1.1.0" && !stableUpdate.IsPrerelease,
            "Stable channel should pick 1.1.0 and skip 1.2.0 / 1.2.0-rc.1 prereleases.");

        // 1.0.0-rc.x channel orders numeric RCs properly (rc.1 < rc.2 < rc.10 < 1.0.0) and receives final 1.0.0.
        const string rcPayload = """
        [
          { "tag_name": "v1.0.0-rc.10", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.0.0-rc.10" },
          { "tag_name": "v1.0.0-rc.2", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.0.0-rc.2" },
          { "tag_name": "v1.0.0-rc.1", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.0.0-rc.1" }
        ]
        """;
        var fromPreviewToRc = GitHubUpdateChecker.EvaluateReleasesJson(Encoding.UTF8.GetBytes(rcPayload), "0.52.3");
        Check(fromPreviewToRc.Status == UpdateCheckStatus.UpdateAvailable && fromPreviewToRc.LatestVersion == "1.0.0-rc.10" && fromPreviewToRc.IsPrerelease,
            $"0.52.3 should discover 1.0.0-rc.10, got {fromPreviewToRc.LatestVersion}");
        var fromRc1ToRc10 = GitHubUpdateChecker.EvaluateReleasesJson(Encoding.UTF8.GetBytes(rcPayload), "1.0.0-rc.1");
        Check(fromRc1ToRc10.Status == UpdateCheckStatus.UpdateAvailable && fromRc1ToRc10.LatestVersion == "1.0.0-rc.10",
            $"1.0.0-rc.1 should discover 1.0.0-rc.10, got {fromRc1ToRc10.LatestVersion}");
        var rcUpToDate = GitHubUpdateChecker.EvaluateReleasesJson(Encoding.UTF8.GetBytes(rcPayload), "1.0.0-rc.10");
        Check(rcUpToDate.Status == UpdateCheckStatus.UpToDate && rcUpToDate.LatestVersion == "1.0.0-rc.10",
            "1.0.0-rc.10 should be UpToDate.");

        const string rcToStablePayload = """
        [
          { "tag_name": "v1.0.0", "draft": false, "prerelease": false, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.0.0" },
          { "tag_name": "v1.0.0-rc.10", "draft": false, "prerelease": true, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.0.0-rc.10" }
        ]
        """;
        var rcToFinal = GitHubUpdateChecker.EvaluateReleasesJson(Encoding.UTF8.GetBytes(rcToStablePayload), "1.0.0-rc.10");
        Check(rcToFinal.Status == UpdateCheckStatus.UpdateAvailable && rcToFinal.LatestVersion == "1.0.0" && !rcToFinal.IsPrerelease,
            "1.0.0-rc.10 must upgrade to final 1.0.0.");

        // HTTP failure & malformed JSON return Failed safely.
        using var failingHandler = new StubHttpHandler(HttpStatusCode.Forbidden, "{}");
        var failed = await GitHubUpdateChecker.CheckAsync("0.40.0", CancellationToken.None, failingHandler);
        Check(failed.Status == UpdateCheckStatus.Failed, "Expected Failed on HTTP 403.");

        using var okHandler = new StubHttpHandler(HttpStatusCode.OK, payload);
        var viaHttp = await GitHubUpdateChecker.CheckAsync("0.40.0", CancellationToken.None, okHandler);
        Check(viaHttp.Status == UpdateCheckStatus.UpdateAvailable && viaHttp.LatestVersion == "0.41.0",
            "Expected UpdateAvailable via HTTP handler.");
        Check(okHandler.LastRequestUri?.AbsoluteUri.EndsWith("/releases?per_page=30", StringComparison.Ordinal) == true,
            $"Preview channel should query /releases?per_page=30, got {okHandler.LastRequestUri}");

        // Stable 1.x channel queries /releases/latest directly so intervening prereleases never hide stable updates.
        const string latestObjectPayload = """
        { "tag_name": "v1.0.1", "draft": false, "prerelease": false, "html_url": "https://github.com/TonyBlur/Arcwarden/releases/tag/v1.0.1" }
        """;
        using var stableLatestHandler = new StubHttpHandler(HttpStatusCode.OK, latestObjectPayload);
        var stableViaLatest = await GitHubUpdateChecker.CheckAsync("1.0.0", CancellationToken.None, stableLatestHandler);
        Check(stableLatestHandler.LastRequestUri?.AbsoluteUri.EndsWith("/releases/latest", StringComparison.Ordinal) == true,
            $"Stable channel should query /releases/latest, got {stableLatestHandler.LastRequestUri}");
        Check(stableViaLatest.Status == UpdateCheckStatus.UpdateAvailable && stableViaLatest.LatestVersion == "1.0.1" && !stableViaLatest.IsPrerelease,
            $"Stable channel should detect 1.0.1 from /releases/latest, got {stableViaLatest.Status}/{stableViaLatest.LatestVersion}");

        using var stableSameHandler = new StubHttpHandler(HttpStatusCode.OK, latestObjectPayload);
        var stableSame = await GitHubUpdateChecker.CheckAsync("1.0.1", CancellationToken.None, stableSameHandler);
        Check(stableSame.Status == UpdateCheckStatus.UpToDate && stableSame.LatestVersion == "1.0.1",
            "Stable 1.0.1 matching /releases/latest should be UpToDate.");

        using var stableNotFoundHandler = new StubHttpHandler(HttpStatusCode.NotFound, "{}");
        var stableNotFound = await GitHubUpdateChecker.CheckAsync("1.0.0", CancellationToken.None, stableNotFoundHandler);
        Check(stableNotFound.Status == UpdateCheckStatus.UpToDate && stableNotFound.LatestVersion == "1.0.0",
            "Stable channel should treat HTTP 404 from /releases/latest as UpToDate.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class StubHttpHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public Uri? LastRequestUri { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequestUri = request.RequestUri;
            var response = new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
            return Task.FromResult(response);
        }
    }
}
