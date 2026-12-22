namespace Arcwarden.Core;

// A login has already downloaded its snapshot. Other unlocks request one sync;
// an in-flight operation defers that request, and a lock/account switch cancels it.
internal sealed class UnlockSyncGate<T> where T : class
{
    private T? _session;
    private bool _unlocked;
    private bool _pending;
    private T? _activation;

    public void RequestOnActivation(T session) => _activation = session;

    public bool ShouldSync(T? session, bool unlocked, bool offline, bool busy)
    {
        var sameSession = ReferenceEquals(_session, session);
        _pending = unlocked && session is not null && (ReferenceEquals(_activation, session) || (sameSession && _pending) ||
            ((!sameSession || !_unlocked) && (offline || sameSession)));
        _activation = null;
        _session = session;
        _unlocked = unlocked;
        if (!_pending || busy) return false;
        _pending = false;
        return true;
    }
}
