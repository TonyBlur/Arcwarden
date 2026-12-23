namespace Arcwarden.Core;

public static class BrowserProcessMatcher
{
    private static readonly HashSet<string> ChromiumBrowsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome",
        "msedge",
        "chromium",
        "brave",
        "vivaldi",
        "opera",
        "arc",
        "thorium",
        "supermium",
        "comet",
        "dia",
    };

    private static readonly HashSet<string> FirefoxBrowsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "firefox",
        "zen",
        "librewolf",
        "waterfox",
        "floorp",
        "mullvadbrowser",
        "firedragon",
    };

    public static bool Matches(string? processName, bool isFirefoxFamily)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        var name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            name = name[..^4];
        if (name.Length == 0) return false;
        return isFirefoxFamily ? FirefoxBrowsers.Contains(name) : ChromiumBrowsers.Contains(name);
    }
}
