using System.Runtime.InteropServices;
using Windows.ApplicationModel.DataTransfer;

namespace Bytewarden;

internal sealed partial class WindowsClipboard
{
    private const string CopyIdFormat = "Bytewarden.CopyId";
    private string? _copyId;

    public bool TryCopy(string text)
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
        _copyId = null;
        if (id is null) return;

        try
        {
            var sequence = GetClipboardSequenceNumber();
            var content = Clipboard.GetContent();
            if (!content.Contains(CopyIdFormat) || await content.GetDataAsync(CopyIdFormat) is not string current || current != id)
                return;

            // Compare under the clipboard lock so a newer copy cannot be erased between the check and clear.
            if (!OpenClipboard(0)) return;
            try
            {
                if (sequence != 0 && GetClipboardSequenceNumber() == sequence)
                    _ = EmptyClipboard();
            }
            finally
            {
                _ = CloseClipboard();
            }
        }
        catch (COMException)
        {
            // An unavailable clipboard must never prevent the vault from locking.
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
