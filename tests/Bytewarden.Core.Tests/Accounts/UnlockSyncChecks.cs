using Bytewarden;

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
        var cold = new UnlockSyncGate<object>();
        Check(cold.ShouldSync(account, true, true, false), "A restored encrypted cache must reconnect immediately");
        Check(!cold.ShouldSync(account, true, true, false), "Offline renders must not repeat a failed reconnect");
        Check(!cold.ShouldSync(account, false, true, true), "Lock cancels an outstanding cache-unlock request");
        Check(!cold.ShouldSync(account, false, true, false), "Operation completion after lock must not sync");
        Console.WriteLine("PASS: unlock sync scheduling, cached and quick unlocks, pending operations, account switches, and bounded offline retries.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
