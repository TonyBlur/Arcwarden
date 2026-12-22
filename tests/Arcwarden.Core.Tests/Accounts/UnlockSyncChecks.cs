using Arcwarden.Core;

internal static class UnlockSyncChecks
{
    public static void Run()
    {
        var account = new object();
        var other = new object();
        var gate = new UnlockSyncGate<object>();
        Check(!gate.ShouldSync(account, true, false, false), "Fresh login must not download its snapshot twice");
        Check(!gate.ShouldSync(account, false, false, false), "Lock must not sync");
        Check(gate.ShouldSync(account, true, false, false), "A quick unlock must sync even when the snapshot was online");
        Check(!gate.ShouldSync(account, true, false, true), "Starting the sync must not queue another");
        Check(!gate.ShouldSync(account, true, true, false), "A failed request must not cause an immediate retry loop");
        Check(!gate.ShouldSync(account, false, true, false), "Offline lock must not sync");
        Check(!gate.ShouldSync(account, true, true, true), "Unlock must wait for an in-flight operation");
        Check(gate.ShouldSync(account, true, true, false), "The deferred unlock must sync when the operation ends");
        Check(!gate.ShouldSync(account, true, false, false), "Completed sync and subsequent renders must not repeat the request");
        Check(!gate.ShouldSync(account, false, false, true), "Lock during a request must not sync");
        Check(!gate.ShouldSync(account, true, false, true), "Quick unlock while a prior request settles must be queued");
        Check(!gate.ShouldSync(other, false, true, false), "Switching accounts cancels an old pending unlock");
        Check(!gate.ShouldSync(other, false, true, false), "A locked account must stay idle");
        Check(gate.ShouldSync(other, true, true, false), "The selected account syncs on its own unlock");
        Check(!gate.ShouldSync(null, false, false, false), "Sign-out must clear pending state");
        gate.RequestOnActivation(account);
        Check(!gate.ShouldSync(account, true, false, true), "Switch refresh is deferred while another operation finishes");
        Check(gate.ShouldSync(account, true, false, false), "A switched-to unlocked account refreshes once");
        Check(!gate.ShouldSync(account, true, false, false), "Account activation does not create a sync loop");
        gate.RequestOnActivation(other);
        Check(!gate.ShouldSync(other, false, false, false), "Lock takes precedence over a queued account refresh");
        var cold = new UnlockSyncGate<object>();
        Check(cold.ShouldSync(account, true, true, false), "A restored encrypted cache must reconnect immediately");
        Check(!cold.ShouldSync(account, true, true, false), "Offline renders must not repeat a failed reconnect");
        Check(!cold.ShouldSync(account, false, true, true), "Lock cancels an outstanding cache-unlock request");
        Check(!cold.ShouldSync(account, false, true, false), "Operation completion after lock must not sync");
        VerifyReconnect();
        Console.WriteLine("PASS: unlock and reconnect sync scheduling, account switches, queued network transitions, deferred writes, suspension, and duplicate avoidance.");
    }

    private static void VerifyReconnect()
    {
        var previous = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
        var newer = previous.AddSeconds(1);
        var gate = new VaultReconnectGate(initiallyConnected: true);
        Check(!gate.ObserveNetwork(true, false, previous), "Repeated online observations do not trigger sync");
        Check(!gate.ObserveNetwork(false, false, previous), "Network loss leaves no reconnect timer");
        Check(gate.ObserveNetwork(true, false, previous), "A queued down-and-up edge is recognized on the same dispatcher turn");
        Check(gate.ObserveNetwork(true, false, previous), "Unrelated network notifications keep the pending restoration");
        Check(gate.OnTimer(false, true, false, previous) == ReconnectSyncAction.Wait, "Reconnect waits for edits to finish");
        Check(gate.OnTimer(true, false, false, previous) == ReconnectSyncAction.None, "Suspension prevents sync");
        Check(gate.ObserveNetwork(true, false, previous), "Resume allows the pending edge to be scheduled again");
        Check(gate.OnTimer(false, false, false, previous) == ReconnectSyncAction.Synchronize, "Reconnect starts one sync");
        Check(gate.OnTimer(false, false, false, previous) == ReconnectSyncAction.None, "Another timer cannot repeat that sync");

        Check(!gate.ObserveNetwork(false, false, previous) && gate.ObserveNetwork(true, false, previous), "A second outage creates a new edge");
        Check(gate.ObserveNetwork(true, false, newer)
            && gate.OnTimer(false, false, false, newer) == ReconnectSyncAction.None, "A concurrent manual refresh cancels duplicate sync");
        Check(gate.ObserveNetwork(true, true, newer), "Offline session can reconnect on a usable network without a preceding down event");
        Check(!gate.ObserveNetwork(false, true, newer)
            && gate.OnTimer(false, false, true, newer) == ReconnectSyncAction.None, "A subsequent outage cancels queued reconnection");
        Check(gate.ObserveNetwork(true, true, newer)
            && gate.OnTimer(false, false, true, newer) == ReconnectSyncAction.Synchronize, "Offline session reconnects when its server is reachable");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
