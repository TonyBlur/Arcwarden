using System.Net.Http.Headers;
using System.Text.Json;

namespace Arcwarden.Core;

public enum UpdateCheckStatus { UpToDate, UpdateAvailable, Failed }

public sealed record UpdateCheckResult(UpdateCheckStatus Status, string? LatestVersion = null,
    Uri? ReleaseUrl = null, bool IsPrerelease = false);

public static class GitHubUpdateChecker
{
    private const int MaxResponseBytes = 256 * 1024;
    private static readonly Uri ReleasesEndpoint = new("https://api.github.com/repos/TonyBlur/Arcwarden/releases?per_page=10");
    private const string ExpectedReleasePrefix = "https://github.com/TonyBlur/Arcwarden/releases/tag/";
    private static readonly HttpClient SharedHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
    })
    {
        Timeout = TimeSpan.FromSeconds(10),
    };

    public static async Task<UpdateCheckResult> CheckAsync(string currentVersion, CancellationToken cancellation,
        HttpMessageHandler? handler = null)
    {
        if (!TryParseSemVer(currentVersion, out var current))
            return new(UpdateCheckStatus.Failed);

        using var customClient = handler is null ? null : new HttpClient(handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
        var client = customClient ?? SharedHttp;
        using var request = new HttpRequestMessage(HttpMethod.Get, ReleasesEndpoint);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        request.Headers.UserAgent.ParseAdd($"Arcwarden/{currentVersion}");

        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode) return new(UpdateCheckStatus.Failed);
            if (response.Content.Headers.ContentLength > MaxResponseBytes) return new(UpdateCheckStatus.Failed);

            await using var stream = await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false);
            var bytes = await ReadBoundedAsync(stream, MaxResponseBytes, cancellation).ConfigureAwait(false);
            if (bytes is null) return new(UpdateCheckStatus.Failed);
            return EvaluateReleasesJson(bytes, current);
        }
        catch (Exception error) when (error is HttpRequestException or TaskCanceledException or JsonException or IOException)
        {
            if (cancellation.IsCancellationRequested) throw new OperationCanceledException(cancellation);
            return new(UpdateCheckStatus.Failed);
        }
    }

    public static UpdateCheckResult EvaluateReleasesJson(ReadOnlyMemory<byte> json, string currentVersion) =>
        TryParseSemVer(currentVersion, out var current)
            ? EvaluateReleasesJson(json, current)
            : new(UpdateCheckStatus.Failed);

    private static UpdateCheckResult EvaluateReleasesJson(ReadOnlyMemory<byte> json, Version current)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Array)
                return new(UpdateCheckStatus.Failed);

            var allowPrereleases = current.Major == 0;
            Version? bestVersion = null;
            string? bestLabel = null;
            Uri? bestUrl = null;
            var bestPrerelease = false;

            foreach (var item in document.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                if (item.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True) continue;
                var isPrerelease = item.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True;
                if (isPrerelease && !allowPrereleases) continue;

                var tag = item.TryGetProperty("tag_name", out var tagEl) && tagEl.ValueKind == JsonValueKind.String
                    ? tagEl.GetString() : null;
                var htmlUrl = item.TryGetProperty("html_url", out var urlEl) && urlEl.ValueKind == JsonValueKind.String
                    ? urlEl.GetString() : null;
                if (!TryParseTag(tag, out var parsed, out var normalized)) continue;
                if (string.IsNullOrWhiteSpace(htmlUrl)
                    || !htmlUrl.StartsWith(ExpectedReleasePrefix, StringComparison.OrdinalIgnoreCase)
                    || !Uri.TryCreate(htmlUrl, UriKind.Absolute, out var uri)
                    || uri.Scheme != Uri.UriSchemeHttps)
                    continue;

                if (parsed > current && (bestVersion is null || parsed > bestVersion))
                {
                    bestVersion = parsed;
                    bestLabel = normalized;
                    bestUrl = uri;
                    bestPrerelease = isPrerelease;
                }
            }

            return bestVersion is not null
                ? new(UpdateCheckStatus.UpdateAvailable, bestLabel, bestUrl, bestPrerelease)
                : new(UpdateCheckStatus.UpToDate, FormatSemVer(current));
        }
        catch (JsonException)
        {
            return new(UpdateCheckStatus.Failed);
        }
    }

    internal static bool TryParseTag(string? tag, out Version version, out string normalized)
    {
        version = new Version(0, 0, 0);
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(tag)) return false;
        var span = tag.Trim();
        if (span.StartsWith("v", StringComparison.OrdinalIgnoreCase)) span = span[1..];
        if (!TryParseSemVer(span, out version)) return false;
        normalized = FormatSemVer(version);
        return true;
    }

    internal static bool TryParseSemVer(string? text, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(text)) return false;
        var clean = text.Trim().Split('+', '-')[0];
        var parts = clean.Split('.');
        if (parts.Length != 3) return false;
        if (!int.TryParse(parts[0], out var major) || major < 0 || major > 65535) return false;
        if (!int.TryParse(parts[1], out var minor) || minor < 0 || minor > 65535) return false;
        if (!int.TryParse(parts[2], out var patch) || patch < 0 || patch > 65535) return false;
        version = new Version(major, minor, patch);
        return true;
    }

    private static string FormatSemVer(Version version) => $"{version.Major}.{version.Minor}.{version.Build}";

    private static async Task<byte[]?> ReadBoundedAsync(Stream stream, int limit, CancellationToken cancellation)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellation).ConfigureAwait(false);
            if (read == 0) return buffer.ToArray();
            if (buffer.Length + read > limit) return null;
            buffer.Write(chunk, 0, read);
        }
    }
}
