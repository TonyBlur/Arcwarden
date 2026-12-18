using System.Runtime;
using System.Runtime.InteropServices;

namespace Arcwarden;

internal static partial class TrayMemory
{
    private static readonly object IdleGate = new();
    private static CancellationTokenSource? _idleReclaim;

    internal static void ScheduleIdleReclaim()
    {
        const long Threshold = 48L * 1024 * 1024;
        if (GC.GetTotalMemory(forceFullCollection: false) < Threshold) return;
        CancellationTokenSource next;
        lock (IdleGate)
        {
            _idleReclaim?.Cancel();
            _idleReclaim?.Dispose();
            _idleReclaim = next = new();
        }
        var token = next.Token;
        _ = Task.Run(async () =>
        {
            try { await Task.Delay(TimeSpan.FromSeconds(2.5), token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            if (!token.IsCancellationRequested && GC.GetTotalMemory(forceFullCollection: false) >= Threshold)
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, blocking: false);
        });
    }

    internal static async Task ReclaimAsync(CancellationToken cancellation)
    {
        // Give a quick reopen a chance to reuse the resident pages.
        try { await Task.Delay(TimeSpan.FromSeconds(4), cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return; }

        if (cancellation.IsCancellationRequested) return;
        if (GC.GetTotalMemory(forceFullCollection: false) >= 6L * 1024 * 1024)
        {
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        }
        if (!cancellation.IsCancellationRequested && Environment.WorkingSet >= 24L * 1024 * 1024)
            _ = K32EmptyWorkingSet(GetCurrentProcess());
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool K32EmptyWorkingSet(nint process);
}
