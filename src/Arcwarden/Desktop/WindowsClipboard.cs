using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Windows.ApplicationModel.DataTransfer;

namespace Arcwarden;

internal sealed partial class WindowsClipboard
{
    private const string CopyIdFormat = "Arcwarden.CopyId";
    private string? _copyId;
    private uint _copySequence;
    private DispatcherQueueTimer? _clearTimer;
    private CancellationTokenSource? _pendingClear;

    public bool TryCopy(string text, int clearAfterSeconds)
    {
        try
        {
            var id = Guid.NewGuid().ToString("N");
            var data = new DataPackage();
            data.SetText(text);
            data.SetData(CopyIdFormat, id);
            var options = new ClipboardContentOptions
            {
                IsAllowedInHistory = false,
                IsRoamable = false,
            };
            if (!Clipboard.SetContentWithOptions(data, options)) return false;
            _copyId = id;
            _copySequence = GetClipboardSequenceNumber();
            CancelPendingClear();
            if (clearAfterSeconds > 0) ScheduleClear(id, TimeSpan.FromSeconds(clearAfterSeconds), retry: 0);
            return true;
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    public Task ClearIfOwnedAsync(bool closing = false)
    {
        CancelPendingClear();
        return _copyId is { } id ? ClearAsync(id, retry: 0, closing) : Task.CompletedTask;
    }

    private async Task ClearAsync(string id, int retry, bool closing = false)
    {
        using var deadline = new CancellationTokenSource(closing ? TimeSpan.FromSeconds(2) : TimeSpan.FromMilliseconds(350));
        _pendingClear = deadline;
        var token = deadline.Token;
        try
        {
            var attempts = closing ? int.MaxValue : retry == 0 ? 4 : 1;
            for (var attempt = 0; attempt < attempts && _copyId == id; attempt++)
            {
                if (await TryClearAsync(id, token))
                {
                    if (_copyId == id && !token.IsCancellationRequested)
                    {
                        _copyId = null;
                        _copySequence = 0;
                    }
                    return;
                }
                if (attempt + 1 < attempts) await Task.Delay(40, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            if (ReferenceEquals(_pendingClear, deadline))
            {
                _pendingClear = null;
                if (_copyId == id && !closing && retry < 40)
                {
                    var delay = TimeSpan.FromMilliseconds(250 << Math.Min(retry, 3));
                    ScheduleClear(id, delay, retry + 1);
                }
            }
        }
    }

    private void ScheduleClear(string id, TimeSpan delay, int retry)
    {
        _clearTimer?.Stop();
        _clearTimer = null;
        if (DispatcherQueue.GetForCurrentThread() is not { } queue) return;
        var timer = queue.CreateTimer();
        timer.Interval = delay;
        timer.IsRepeating = false;
        timer.Tick += (_, _) =>
        {
            if (!ReferenceEquals(_clearTimer, timer)) return;
            _clearTimer = null;
            if (_copyId == id) _ = ClearAsync(id, retry);
        };
        _clearTimer = timer;
        timer.Start();
    }

    private void CancelPendingClear()
    {
        _clearTimer?.Stop();
        _clearTimer = null;
        var pending = _pendingClear;
        _pendingClear = null;
        pending?.Cancel();
    }

    private async Task<bool> TryClearAsync(string id, CancellationToken cancellation)
    {
        try
        {
            var expectedSequence = _copySequence;
            if (expectedSequence != 0)
            {
                // Win32 sequence check works even when hidden in the tray, locked, or inside MSIX
                // where WinRT Clipboard.GetContent() throws UnauthorizedAccessException.
                if (GetClipboardSequenceNumber() != expectedSequence) return true;
                if (!OpenClipboard(0)) return false;
                try
                {
                    var currentSequence = GetClipboardSequenceNumber();
                    return currentSequence != expectedSequence || EmptyClipboard();
                }
                finally { _ = CloseClipboard(); }
            }

            // Fallback when sequence number was unavailable at copy time.
            if (!OpenClipboard(0)) return false;
            uint sequence;
            try { sequence = GetClipboardSequenceNumber(); }
            finally { _ = CloseClipboard(); }

            var content = Clipboard.GetContent();
            if (!content.Contains(CopyIdFormat)
                || await content.GetDataAsync(CopyIdFormat).AsTask(cancellation) is not string current || current != id)
                return true;

            cancellation.ThrowIfCancellationRequested();
            if (_copyId != id) return true;
            if (!OpenClipboard(0)) return false;
            try
            {
                return sequence != 0 && GetClipboardSequenceNumber() == sequence && EmptyClipboard();
            }
            finally { _ = CloseClipboard(); }
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return false;
        }
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetClipboardSequenceNumber();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint window);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();
}
