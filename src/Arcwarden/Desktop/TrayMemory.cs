using System.Runtime;
using System.Runtime.InteropServices;

namespace Arcwarden;

internal static partial class TrayMemory
{
    private static readonly object IdleGate = new();
    private static readonly object TrimGate = new();
    private static CancellationTokenSource? _idleReclaim;
    private static CancellationTokenSource? _backgroundTrim;

    internal static void ScheduleIdleReclaim(bool force = false)
    {
        const long HeapThreshold = 10L * 1024 * 1024;
        const long WorkingSetThreshold = 64L * 1024 * 1024;
        if (!force && GC.GetTotalMemory(forceFullCollection: false) < HeapThreshold
            && Environment.WorkingSet < WorkingSetThreshold)
            return;
        CancellationToken token;
        lock (IdleGate)
        {
            _idleReclaim?.Cancel();
            _idleReclaim?.Dispose();
            var next = new CancellationTokenSource();
            _idleReclaim = next;
            token = next.Token;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2.5), token).ConfigureAwait(false);
                if (token.IsCancellationRequested) return;
                if (!force && GC.GetTotalMemory(forceFullCollection: false) < HeapThreshold
                    && Environment.WorkingSet < WorkingSetThreshold)
                    return;
                CollectManagedHeap(aggressive: false, token);
            }
            catch (OperationCanceledException) { }
            catch (Exception error) { CrashGuard.Record(error, "TrayMemory.ScheduleIdleReclaim"); }
        });
    }

    internal static void CancelIdleReclaim()
    {
        lock (IdleGate)
        {
            _idleReclaim?.Cancel();
            _idleReclaim?.Dispose();
            _idleReclaim = null;
        }
    }

    internal static void CancelBackgroundTrim()
    {
        lock (TrimGate)
        {
            _backgroundTrim?.Cancel();
            _backgroundTrim?.Dispose();
            _backgroundTrim = null;
        }
    }

    internal static void ScheduleBackgroundTrim(bool aggressive = false)
    {
        CancelIdleReclaim();
        CancellationToken token;
        lock (TrimGate)
        {
            _backgroundTrim?.Cancel();
            _backgroundTrim?.Dispose();
            var next = new CancellationTokenSource();
            _backgroundTrim = next;
            token = next.Token;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                var delay = aggressive ? TimeSpan.FromSeconds(3.5) : TimeSpan.FromSeconds(5);
                await Task.Delay(delay, token).ConfigureAwait(false);
                if (token.IsCancellationRequested) return;
                CollectManagedHeap(aggressive: true, token);
                var workingSetThreshold = aggressive ? 16L * 1024 * 1024 : 24L * 1024 * 1024;
                if (!token.IsCancellationRequested && Environment.WorkingSet >= workingSetThreshold)
                    _ = K32EmptyWorkingSet(GetCurrentProcess());
            }
            catch (OperationCanceledException) { }
            catch (Exception error) { CrashGuard.Record(error, "TrayMemory.ScheduleBackgroundTrim"); }
        });
    }

    internal static async Task ReclaimAsync(CancellationToken cancellation)
    {
        CancelIdleReclaim();
        CancelBackgroundTrim();
        // Give a quick reopen a chance to reuse the resident pages.
        try { await Task.Delay(TimeSpan.FromSeconds(3.5), cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return; }

        if (cancellation.IsCancellationRequested) return;
        CollectManagedHeap(aggressive: true, cancellation);
        if (!cancellation.IsCancellationRequested && Environment.WorkingSet >= 16L * 1024 * 1024)
            _ = K32EmptyWorkingSet(GetCurrentProcess());

        // Second lighter sweep catches deferred WinUI / Composition / push teardowns after initial hide.
        try { await Task.Delay(TimeSpan.FromSeconds(10), cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return; }

        if (cancellation.IsCancellationRequested) return;
        if (GC.GetTotalMemory(forceFullCollection: false) >= 8L * 1024 * 1024
            || Environment.WorkingSet >= 16L * 1024 * 1024)
        {
            CollectManagedHeap(aggressive: true, cancellation);
            if (!cancellation.IsCancellationRequested && Environment.WorkingSet >= 12L * 1024 * 1024)
                _ = K32EmptyWorkingSet(GetCurrentProcess());
        }
    }

    private static void CollectManagedHeap(bool aggressive, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested) return;
        var mode = aggressive ? GCCollectionMode.Aggressive : GCCollectionMode.Forced;
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, mode, blocking: true, compacting: true);
        if (cancellation.IsCancellationRequested) return;
        // WinUI 3 / CsWinRT wrappers release native C++ XAML subtrees via finalizers;
        // draining finalizers followed by a second pass reclaims both wrappers and native trees cleanly.
        GC.WaitForPendingFinalizers();
        if (cancellation.IsCancellationRequested) return;
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, mode, blocking: true, compacting: true);
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool K32EmptyWorkingSet(nint process);
}
