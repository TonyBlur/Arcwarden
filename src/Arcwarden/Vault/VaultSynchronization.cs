using Arcwarden.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private void UseVaultSynchronization(Window? window, AccountProfile? account, VaultOperationScope scope,
        int epoch, Func<bool> isBusy, VaultPushHandlers handlers)
    {
        var session = scope.Session;
        var unlocked = session?.IsUnlocked == true;
        var windowKey = window ?? (object)"no-window";
        var sessionKey = session ?? (object)"no-session";

        bool IsCurrent() => session is { IsUnlocked: true } && scope.IsCurrent() && scope.IsActiveSession(session);
        void Sync(SyncTrigger trigger) => _vaultOperations.Sync(scope, trigger, CancellationToken.None, null);

        UseEffect(() =>
        {
            if (window is null || _signals is not { } signals || session is null || !unlocked
                || (!_preferences.AutomaticSync && !session.IsOffline && !session.HasPendingChanges))
                return () => { };

            return VaultSyncScheduler.SchedulePeriodic(window.DispatcherQueue, window.AppWindow, signals, session,
                () => IsCurrent() && (_preferences.AutomaticSync || session.IsOffline || session.HasPendingChanges),
                isBusy, () => _vaultOperations.LastAttemptFor(session),
                () => Sync(SyncTrigger.Periodic));
        }, windowKey, sessionKey, unlocked, session?.LastSynced ?? default, session?.IsOffline ?? false,
            session?.HasPendingChanges ?? false, _preferences.AutomaticSync, epoch);

        UseEffect(() =>
        {
            if (window is null || _signals is not { } signals || session is null || account is null || !unlocked)
                return () => { };

            return VaultSyncScheduler.ScheduleReconnect(window.DispatcherQueue, signals, account.Server, session,
                IsCurrent, isBusy, () => Sync(SyncTrigger.Reconnect));
        }, windowKey, sessionKey, unlocked, epoch);

        UseEffect(() =>
        {
            if (window is null || _signals is not { } signals || account is null || session is not { IsOffline: false } || !unlocked)
                return () => { };

            return VaultPushSubscription.Start(window.DispatcherQueue, signals, _notifications, account, session,
                _preferences.DeviceId, () => IsCurrent() && !session.IsOffline,
                () => _preferences.AutomaticSync, isBusy, handlers);
        }, windowKey, sessionKey, unlocked, session?.IsOffline ?? false, epoch);
    }
}
