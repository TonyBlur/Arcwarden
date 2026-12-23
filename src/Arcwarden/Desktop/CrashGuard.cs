using System.Reflection;
using Arcwarden.Core;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal static class CrashGuard
{
    private static readonly Lock SyncRoot = new();
    private static bool _installed;
    private static bool _winUiAttached;
    private static string _directory = string.Empty;
    private static string _version = "0.0.0";

    public static string CurrentVersion => ResolveVersion();

    public static void Install(string directory)
    {
        lock (SyncRoot)
        {
            _directory = directory;
            _version = ResolveVersion();
            if (_installed) return;
            _installed = true;
        }

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception error)
                Record(error, "AppDomain.UnhandledException");
        };

        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            args.SetObserved();
            Record(args.Exception, "TaskScheduler.UnobservedTaskException");
        };
    }

    public static void AttachWinUI()
    {
        lock (SyncRoot)
        {
            if (_winUiAttached) return;
            if (Application.Current is not { } app) return;
            _winUiAttached = true;
            app.UnhandledException += (_, args) =>
            {
                if (args.Exception is { } error)
                    Record(error, "WinUI.UnhandledException");
            };
        }
    }

    public static void Record(Exception error, string source)
    {
        string dir;
        string ver;
        lock (SyncRoot)
        {
            dir = _directory;
            ver = _version;
        }
        if (string.IsNullOrEmpty(dir)) return;
        try
        {
            var entry = CrashDiagnostics.Format(error, source, ver, Environment.OSVersion.VersionString,
                AppStorage.IsPackaged, DateTimeOffset.UtcNow);
            CrashDiagnostics.TryAppend(dir, entry);
        }
        catch
        {
            // Never throw from the crash recorder.
        }
    }

    public static async void Run(string source, Func<Task> operation, Action? onUnexpectedError = null)
    {
        try
        {
            await operation();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception error)
        {
            Record(error, source);
            try { onUnexpectedError?.Invoke(); }
            catch (Exception fallback) { Record(fallback, source + ".Fallback"); }
        }
    }

    private static string ResolveVersion()
    {
        var assembly = typeof(CrashGuard).Assembly;
        return assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
            ?? assembly.GetName().Version?.ToString(3) ?? "0.0.0";
    }
}
