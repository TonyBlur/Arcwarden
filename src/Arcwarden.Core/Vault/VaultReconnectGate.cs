namespace Arcwarden.Core;

internal enum ReconnectSyncAction { None, Wait, Synchronize }

internal sealed class VaultReconnectGate(bool initiallyConnected)
{
    private bool _connected = initiallyConnected;
    private DateTimeOffset? _pendingSince;

    // Each observation runs on the window dispatcher, in addition to the timer and resume callbacks.
    public bool ObserveNetwork(bool connected, bool offline, DateTimeOffset lastSynced)
    {
        var restored = connected && !_connected;
        _connected = connected;
        if (!connected) _pendingSince = null;
        else if (restored || offline) _pendingSince ??= lastSynced;
        return _pendingSince is not null;
    }

    public ReconnectSyncAction OnTimer(bool suspended, bool busy, bool offline, DateTimeOffset lastSynced)
    {
        if (suspended || _pendingSince is not { } previousSync) return ReconnectSyncAction.None;
        if (!offline && lastSynced != previousSync)
        {
            // An unlock, manual, or push-triggered request already refreshed this vault.
            _pendingSince = null;
            return ReconnectSyncAction.None;
        }
        if (busy) return ReconnectSyncAction.Wait;
        _pendingSince = null;
        return ReconnectSyncAction.Synchronize;
    }
}
