using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;

namespace Arcwarden;

internal static partial class BrowserHelloWindow
{
    private const uint RootWindow = 2;

    internal static nint ParseParent(string[] args)
    {
        const string prefix = "--parent-window=";
        foreach (var argument in args)
            if (argument.StartsWith(prefix, StringComparison.Ordinal) &&
                long.TryParse(argument.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var handle))
                return (nint)handle;
        return 0;
    }

    internal static nint Resolve(BrowserFamily family, nint parent)
    {
        // Windows restores focus to the consent owner. Keep the foreground popup
        // as owner so it does not deactivate when Hello returns to the browser.
        var foreground = GetForegroundWindow();
        if (IsBrowserWindow(foreground, family)) return foreground;

        var fallback = parent == 0 ? 0 : GetAncestor(parent, RootWindow);
        return IsBrowserWindow(fallback, family) ? fallback : 0;
    }

    private static bool IsBrowserWindow(nint window, BrowserFamily family)
    {
        if (window == 0 || !IsWindowVisible(window) || GetWindowThreadProcessId(window, out var processId) == 0) return false;
        try
        {
            using var process = Process.GetProcessById(checked((int)processId));
            using var current = Process.GetCurrentProcess();
            if (process.SessionId != current.SessionId) return false;
            var name = process.ProcessName.ToLowerInvariant();
            return family == BrowserFamily.Firefox ? name == "firefox" : name is "chrome" or "msedge" or "chromium";
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or Win32Exception or OverflowException)
        { return false; }
    }

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    private static partial nint GetAncestor(nint window, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint window);

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint window, out uint processId);
}
