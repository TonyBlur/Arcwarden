using System.Runtime.InteropServices;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Windows.Networking.Connectivity;

namespace Arcwarden;

internal static class VaultSyncScheduler
{
    public static Action SchedulePeriodic(DispatcherQueue dispatcher, AppWindow window, WindowSignals signals,
        VaultSession session, Func<bool> isCurrent, Func<bool> isBusy, Func<DateTimeOffset> lastAttempt, Action sync)
    {
        var timer = dispatcher.CreateTimer();
        timer.IsRepeating = false;

        bool CanSchedule() => isCurrent() && !signals.IsSuspended;

        TimeSpan UntilNextSync()
        {
            var background = true;
            try
            {
                background = !window.IsVisible || window.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized };
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            var interval = session.HasPendingChanges || session.IsOffline
                ? TimeSpan.FromMinutes(background && signals.EnergySaverOn ? 3 : 1)
                : TimeSpan.FromMinutes(background && signals.EnergySaverOn ? 30 : 15);
            var last = session.LastSynced;
            var attempted = lastAttempt();
            if (attempted > last) last = attempted;
            var elapsed = DateTimeOffset.UtcNow - last;
            if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
            return interval - elapsed;
        }

        void Schedule()
        {
            timer.Stop();
            if (!CanSchedule()) return;
            var remaining = UntilNextSync();
            timer.Interval = remaining > TimeSpan.FromSeconds(1) ? remaining : TimeSpan.FromSeconds(1);
            timer.Start();
        }

        void OnTick(DispatcherQueueTimer sender, object args)
        {
            if (!CanSchedule()) return;
            if (UntilNextSync() <= TimeSpan.Zero)
            {
                if (isBusy())
                {
                    timer.Interval = TimeSpan.FromMinutes(1);
                    timer.Start();
                    return;
                }
                sync();
            }
            Schedule();
        }

        void WindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
        {
            if (args.DidVisibilityChange || args.DidPresenterChange) Schedule();
        }

        timer.Tick += OnTick;
        var windowSubscribed = false;
        try
        {
            window.Changed += WindowChanged;
            windowSubscribed = true;
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        signals.PowerStateChanged += Schedule;
        Schedule();
        return () =>
        {
            timer.Tick -= OnTick;
            if (windowSubscribed)
            {
                try { window.Changed -= WindowChanged; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            }
            signals.PowerStateChanged -= Schedule;
            timer.Stop();
        };
    }

    public static Action ScheduleReconnect(DispatcherQueue dispatcher, WindowSignals signals, AccountServer server,
        VaultSession session, Func<bool> isCurrent, Func<bool> isBusy, Action sync)
    {
        var timer = dispatcher.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(450);
        timer.IsRepeating = false;
        var reconnect = new VaultReconnectGate(HasUsableNetwork(server));
        var subscribed = true;

        bool IsCurrent() => subscribed && isCurrent();

        void ObserveNetwork(bool available)
        {
            if (!IsCurrent()) return;
            if (!reconnect.ObserveNetwork(available, session.IsOffline, session.LastSynced, session.HasPendingChanges) || signals.IsSuspended)
                timer.Stop();
            else if (!timer.IsRunning)
                timer.Start();
        }

        void RecheckNetwork() => dispatcher.TryEnqueue(() =>
        {
            if (IsCurrent()) ObserveNetwork(HasUsableNetwork(server));
        });

        void NetworkChanged(object sender)
        {
            // Read inside the Windows event so queued down-and-up changes stay distinct.
            var available = HasUsableNetwork(server);
            try { dispatcher.TryEnqueue(() => ObserveNetwork(available)); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        }

        void OnTick(DispatcherQueueTimer sender, object args)
        {
            if (!IsCurrent()) return;
            switch (reconnect.OnTimer(signals.IsSuspended, isBusy(), session.IsOffline, session.LastSynced, session.HasPendingChanges))
            {
                case ReconnectSyncAction.Wait:
                    timer.Start();
                    break;
                case ReconnectSyncAction.Synchronize:
                    sync();
                    break;
            }
        }

        timer.Tick += OnTick;
        signals.Resumed += RecheckNetwork;
        NetworkInformation.NetworkStatusChanged += NetworkChanged;
        return () =>
        {
            subscribed = false;
            timer.Tick -= OnTick;
            NetworkInformation.NetworkStatusChanged -= NetworkChanged;
            signals.Resumed -= RecheckNetwork;
            timer.Stop();
        };
    }

    internal static bool HasUsableNetwork(AccountServer server)
    {
        try
        {
            var level = NetworkInformation.GetInternetConnectionProfile()?.GetNetworkConnectivityLevel() ?? NetworkConnectivityLevel.None;
            if (level == NetworkConnectivityLevel.InternetAccess) return true;
            return server == AccountServer.SelfHosted && (level != NetworkConnectivityLevel.None
                || NetworkInformation.GetConnectionProfiles().Any(profile => profile.GetNetworkConnectivityLevel() != NetworkConnectivityLevel.None));
        }
        catch (Exception error) when (error is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
