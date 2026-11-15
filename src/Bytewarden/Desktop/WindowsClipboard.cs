using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Windows.ApplicationModel.DataTransfer;

namespace Bytewarden;

internal sealed partial class WindowsClipboard
{
    private const string CopyIdFormat = "Bytewarden.CopyId";
    private string? _copyId;
    private DispatcherQueueTimer? _expiration;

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
            StopExpiration();
            if (clearAfterSeconds > 0)
            {
                var timer = DispatcherQueue.GetForCurrentThread().CreateTimer();
                timer.Interval = TimeSpan.FromSeconds(clearAfterSeconds);
                timer.IsRepeating = false;
                timer.Tick += (_, _) =>
                {
                    if (_copyId == id) _ = ClearIfOwnedAsync();
                };
                _expiration = timer;
                timer.Start();
            }
            return true;
        }
        catch (COMException)
        {
            return false;
        }
    }

    public async Task ClearIfOwnedAsync()
    {
        var id = _copyId;
        StopExpiration();
        if (id is null) return;

        for (var attempt = 0; attempt < 4 && _copyId == id; attempt++)
        {
            if (await TryClearAsync(id))
            {
                if (_copyId == id) _copyId = null;
                return;
            }
            if (attempt < 3) await Task.Delay(40);
        }
    }

    private void StopExpiration()
    {
        _expiration?.Stop();
        _expiration = null;
    }

    private async Task<bool> TryClearAsync(string id)
    {
        try
        {
            var sequence = GetClipboardSequenceNumber();
            var content = Clipboard.GetContent();
            if (!content.Contains(CopyIdFormat) || await content.GetDataAsync(CopyIdFormat) is not string current || current != id)
                return true;

            // Compare under the clipboard lock so a newer copy cannot be erased between the check and clear.
            if (!OpenClipboard(0)) return false;
            try
            {
                return sequence != 0 && GetClipboardSequenceNumber() == sequence && EmptyClipboard();
            }
            finally
            {
                _ = CloseClipboard();
            }
        }
        catch (COMException)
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
