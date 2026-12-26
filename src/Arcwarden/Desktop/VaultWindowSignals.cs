using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private WindowSignals? _signals;
    private WindowEfficiencyMode? _windowEfficiency;
    private static readonly TimeSpan SystemIdleLimit = TimeSpan.FromMinutes(5);

    private Action BindWindowSignals(Window window, Action refresh, Action captureFailed, Action shortcutFailed,
        Action lockVault, Action openCommandPalette, Action<int> onDeviceTimeout, Action checkTimeout)
    {
        var signals = new WindowSignals(window);
        _signals = signals;
        if (!signals.HasSessionLockMonitor) refresh();
        if (!signals.TrySetScreenCaptureAllowed(_preferences.AllowScreenCapture)) captureFailed();
        if (!signals.SetShortcut(_preferences.QuickLockShortcut)) shortcutFailed();
        _ = signals.SetCommandPaletteShortcut(_preferences.EffectiveCommandPaletteShortcut);

        void Resume() => window.DispatcherQueue.TryEnqueue(() => { if (ReferenceEquals(_signals, signals)) checkTimeout(); });
        signals.HotkeyPressed += lockVault;
        signals.CommandPalettePressed += openCommandPalette;
        signals.DeviceTimeout += onDeviceTimeout;
        signals.Resumed += Resume;
        var efficiency = new WindowEfficiencyMode(window, _activity, SystemIdleLimit);
        _windowEfficiency = efficiency;
        return () =>
        {
            _windowEfficiency = null;
            _signals = null;
            signals.HotkeyPressed -= lockVault;
            signals.CommandPalettePressed -= openCommandPalette;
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
