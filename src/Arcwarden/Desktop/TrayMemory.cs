using System.Runtime;
using System.Runtime.InteropServices;

namespace Arcwarden;

internal static partial class TrayMemory
{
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
