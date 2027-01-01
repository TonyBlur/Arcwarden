using System.Net.Http.Headers;
using System.Text.Json;

namespace Arcwarden.Core;

public enum UpdateCheckStatus { UpToDate, UpdateAvailable, Failed }

public sealed record UpdateCheckResult(UpdateCheckStatus Status, string? LatestVersion = null,
    Uri? ReleaseUrl = null, bool IsPrerelease = false);

public static class GitHubUpdateChecker
{
    private const int MaxResponseBytes = 256 * 1024;
    private static readonly Uri LatestReleaseEndpoint = new("https://api.github.com/repos/TonyBlur/Arcwarden/releases/latest");
    private static readonly Uri ReleasesEndpoint = new("https://api.github.com/repos/TonyBlur/Arcwarden/releases?per_page=30");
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

        var allowPrereleases = AllowsPrereleases(current);
        var endpoint = allowPrereleases ? ReleasesEndpoint : LatestReleaseEndpoint;

        using var customClient = handler is null ? null : new HttpClient(handler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
        var client = customClient ?? SharedHttp;
        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        request.Headers.UserAgent.ParseAdd($"Arcwarden/{currentVersion}");

        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation)
                .ConfigureAwait(false);
            if (!allowPrereleases && response.StatusCode == System.Net.HttpStatusCode.NotFound)
                return new(UpdateCheckStatus.UpToDate, FormatSemVer(current));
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

    private static bool AllowsPrereleases(SemVer current) => current.Major == 0 || current.IsPrerelease;

    private static UpdateCheckResult EvaluateReleasesJson(ReadOnlyMemory<byte> json, SemVer current)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind is not (JsonValueKind.Array or JsonValueKind.Object))
                return new(UpdateCheckStatus.Failed);

            var allowPrereleases = AllowsPrereleases(current);
            SemVer? bestVersion = null;
            string? bestLabel = null;
            Uri? bestUrl = null;
            var bestPrerelease = false;

            if (root.ValueKind == JsonValueKind.Object)
            {
                ConsiderRelease(root, current, allowPrereleases, ref bestVersion, ref bestLabel, ref bestUrl, ref bestPrerelease);
            }
            else
            {
                foreach (var item in root.EnumerateArray())
                    ConsiderRelease(item, current, allowPrereleases, ref bestVersion, ref bestLabel, ref bestUrl, ref bestPrerelease);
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

    private static void ConsiderRelease(JsonElement item, SemVer current, bool allowPrereleases,
        ref SemVer? bestVersion, ref string? bestLabel, ref Uri? bestUrl, ref bool bestPrerelease)
    {
        if (item.ValueKind != JsonValueKind.Object) return;
        if (item.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True) return;
        var isPrerelease = item.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True;

        var tag = item.TryGetProperty("tag_name", out var tagEl) && tagEl.ValueKind == JsonValueKind.String
            ? tagEl.GetString() : null;
        var htmlUrl = item.TryGetProperty("html_url", out var urlEl) && urlEl.ValueKind == JsonValueKind.String
            ? urlEl.GetString() : null;
        if (!TryParseTag(tag, out var parsed, out var normalized)) return;
        if ((isPrerelease || parsed.IsPrerelease) && !allowPrereleases) return;
        if (string.IsNullOrWhiteSpace(htmlUrl)
            || !htmlUrl.StartsWith(ExpectedReleasePrefix, StringComparison.OrdinalIgnoreCase)
            || !Uri.TryCreate(htmlUrl, UriKind.Absolute, out var uri)
            || uri.Scheme != Uri.UriSchemeHttps)
            return;

        if (parsed.CompareTo(current) > 0 && (bestVersion is null || parsed.CompareTo(bestVersion.Value) > 0))
        {
            bestVersion = parsed;
            bestLabel = normalized;
            bestUrl = uri;
            bestPrerelease = isPrerelease || parsed.IsPrerelease;
        }
    }

    internal static bool TryParseTag(string? tag, out SemVer version, out string normalized)
    {
        version = default;
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(tag)) return false;
        var span = tag.Trim();
        if (span.StartsWith("v", StringComparison.OrdinalIgnoreCase)) span = span[1..];
        if (!TryParseSemVer(span, out version)) return false;
        normalized = FormatSemVer(version);
        return true;
    }

    internal static bool TryParseSemVer(string? text, out SemVer version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var clean = text.Trim().Split('+')[0];
        var dash = clean.IndexOf('-');
        var core = dash >= 0 ? clean[..dash] : clean;
        string? prerelease = null;
        if (dash >= 0)
        {
            prerelease = clean[(dash + 1)..];
            if (string.IsNullOrEmpty(prerelease)) return false;
            foreach (var segment in prerelease.Split('.'))
            {
                if (segment.Length == 0) return false;
                foreach (var ch in segment)
                {
                    if (!char.IsAsciiLetterOrDigit(ch) && ch != '-') return false;
                }
            }
        }
        var parts = core.Split('.');
        if (parts.Length != 3) return false;
        if (!int.TryParse(parts[0], out var major) || major < 0 || major > 65535) return false;
        if (!int.TryParse(parts[1], out var minor) || minor < 0 || minor > 65535) return false;
        if (!int.TryParse(parts[2], out var patch) || patch < 0 || patch > 65535) return false;
        version = new SemVer(major, minor, patch, prerelease);
        return true;
    }

    private static string FormatSemVer(SemVer version) => version.IsPrerelease
        ? $"{version.Major}.{version.Minor}.{version.Patch}-{version.Prerelease}"
        : $"{version.Major}.{version.Minor}.{version.Patch}";

    internal readonly record struct SemVer(int Major, int Minor, int Patch, string? Prerelease) : IComparable<SemVer>
    {
        public bool IsPrerelease => !string.IsNullOrEmpty(Prerelease);

        public int CompareTo(SemVer other)
        {
            var cmp = Major.CompareTo(other.Major);
            if (cmp != 0) return cmp;
            cmp = Minor.CompareTo(other.Minor);
            if (cmp != 0) return cmp;
            cmp = Patch.CompareTo(other.Patch);
            if (cmp != 0) return cmp;

            if (!IsPrerelease && !other.IsPrerelease) return 0;
            if (!IsPrerelease) return 1;
            if (!other.IsPrerelease) return -1;

            var left = Prerelease!.Split('.');
            var right = other.Prerelease!.Split('.');
            var count = Math.Min(left.Length, right.Length);
            for (var i = 0; i < count; i++)
            {
                var leftNum = int.TryParse(left[i], out var lv);
                var rightNum = int.TryParse(right[i], out var rv);
                if (leftNum && rightNum)
                {
                    cmp = lv.CompareTo(rv);
                    if (cmp != 0) return cmp;
                }
                else if (leftNum != rightNum)
                {
                    return leftNum ? -1 : 1;
                }
                else
                {
                    cmp = StringComparer.Ordinal.Compare(left[i], right[i]);
                    if (cmp != 0) return cmp;
                }
            }
            return left.Length.CompareTo(right.Length);
        }
    }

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
