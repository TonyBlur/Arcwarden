using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private WindowSignals? _signals;
    private WindowEfficiencyMode? _windowEfficiency;
    private static readonly TimeSpan SystemIdleLimit = TimeSpan.FromMinutes(5);

    private Action BindWindowSignals(Window window, Action refresh, Action captureFailed,
        Action<bool, bool, bool, bool> shortcutConflicts,
        Action openMainWindow, Action lockVault, Action openCommandPalette, Action exitApp,
        Action<int> onDeviceTimeout, Action checkTimeout, Action onEnterBackground)
    {
        var signals = new WindowSignals(window);
        _signals = signals;
        if (!signals.HasSessionLockMonitor) refresh();
        if (!signals.TrySetScreenCaptureAllowed(_preferences.AllowScreenCapture)) captureFailed();
        var openWindowFailed = _preferences.EffectiveOpenWindowShortcut is { } openShortcut && !signals.SetOpenWindowShortcut(openShortcut);
        var paletteFailed = _preferences.EffectiveCommandPaletteShortcut is { } paletteShortcut && !signals.SetCommandPaletteShortcut(paletteShortcut);
        var quickLockFailed = _preferences.EffectiveQuickLockShortcut is { } lockShortcut && !signals.SetShortcut(lockShortcut);
        var exitAppFailed = _preferences.EffectiveExitAppShortcut is { } exitShortcut && !signals.SetExitAppShortcut(exitShortcut);
        if (openWindowFailed || paletteFailed || quickLockFailed || exitAppFailed)
            shortcutConflicts(openWindowFailed, paletteFailed, quickLockFailed, exitAppFailed);

        void Resume() => window.DispatcherQueue.TryEnqueue(() => { if (ReferenceEquals(_signals, signals)) checkTimeout(); });
        signals.OpenWindowPressed += openMainWindow;
        signals.HotkeyPressed += lockVault;
        signals.CommandPalettePressed += openCommandPalette;
        signals.ExitAppPressed += exitApp;
        signals.DeviceTimeout += onDeviceTimeout;
        signals.Resumed += Resume;
        var efficiency = new WindowEfficiencyMode(window, _activity, SystemIdleLimit, onEnterBackground);
        _windowEfficiency = efficiency;
        return () =>
        {
            _windowEfficiency = null;
            _signals = null;
            signals.OpenWindowPressed -= openMainWindow;
            signals.HotkeyPressed -= lockVault;
            signals.CommandPalettePressed -= openCommandPalette;
            signals.ExitAppPressed -= exitApp;
            signals.DeviceTimeout -= onDeviceTimeout;
            signals.Resumed -= Resume;
            efficiency.Dispose();
            _activity.Dispose();
            signals.Dispose();
        };
    }

    private static Action ScheduleSessionTimeout(DispatcherQueue dispatcher, Func<TimeSpan?> nextDeadline, Action checkTimeout)
    {
        var timer = dispatcher.CreateTimer();
        timer.IsRepeating = false;
        void Schedule()
        {
            if (nextDeadline() is not { } remaining) return;
            timer.Interval = remaining < TimeSpan.FromMilliseconds(50) ? TimeSpan.FromMilliseconds(50) : remaining;
            timer.Start();
        }

        void Tick(DispatcherQueueTimer sender, object args)
        {
            checkTimeout();
            Schedule();
        }

        timer.Tick += Tick;
        Schedule();
        return () =>
        {
            timer.Tick -= Tick;
            timer.Stop();
        };
    }
}
