using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Bytewarden;

internal sealed record LockShortcut(uint Modifiers, uint Key)
{
    public bool IsValid() => (Modifiers is > 0 and <= 7) &&
        (Key is >= 0x30 and <= 0x39 or >= 0x41 and <= 0x5A or >= 0x70 and <= 0x7B);

    public string Label => string.Join(" + ",
        new[] { (Modifiers & 2) != 0 ? "Ctrl" : "", (Modifiers & 1) != 0 ? "Alt" : "", (Modifiers & 4) != 0 ? "Shift" : "",
            Key >= 0x70 ? $"F{Key - 0x6F}" : ((char)Key).ToString() }.Where(part => part.Length != 0));
}

internal sealed partial class WindowSignals : IDisposable
{
    private const uint HotkeyMessage = 0x0312;
    private const uint SessionMessage = 0x02B1;
    private const uint PowerMessage = 0x0218;
    private const uint SessionLock = 7;
    private const uint PowerSuspend = 4;
    private const int FirstHotkey = 0x4257;
    private const uint NoRepeat = 0x4000;
    private const uint CaptureAllowed = 0;
    private const uint ExcludeFromCapture = 0x11;
    private const nuint SubclassId = 0x4257;

    private readonly nint _window;
    private readonly SubclassCallback _callback;
    private readonly bool _attached;
    private int _hotkey;
    private LockShortcut? _shortcut;
    public event Action? HotkeyPressed;
    public event Action<int>? DeviceTimeout;

    public WindowSignals(Window window)
    {
        _window = WinRT.Interop.WindowNative.GetWindowHandle(window);
        _callback = ProcessMessage;
        _attached = SetWindowSubclass(_window, _callback, SubclassId, 0);
        if (_attached) _ = WTSRegisterSessionNotification(_window, 0);
    }

    public bool TrySetScreenCaptureAllowed(bool allowed) =>
        SetWindowDisplayAffinity(_window, allowed ? CaptureAllowed : ExcludeFromCapture);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowDisplayAffinity(nint window, uint affinity);

    public bool SetShortcut(LockShortcut? shortcut)
    {
        if (shortcut == _shortcut) return true;
        if (shortcut is null)
        {
            if (_hotkey != 0) _ = UnregisterHotKey(_window, _hotkey);
            _shortcut = null;
            _hotkey = 0;
            return true;
        }
        var next = _hotkey == FirstHotkey ? FirstHotkey + 1 : FirstHotkey;
        if (!_attached || !shortcut.IsValid() || !RegisterHotKey(_window, next, shortcut.Modifiers | NoRepeat, shortcut.Key))
            return false;
        if (_hotkey != 0) _ = UnregisterHotKey(_window, _hotkey);
        _shortcut = shortcut;
        _hotkey = next;
        return true;
    }

    public static bool SystemIdle(TimeSpan timeout)
    {
        var input = new LastInput { Size = 8 };
        return GetLastInputInfo(ref input) && unchecked((uint)Environment.TickCount - input.Tick) >= timeout.TotalMilliseconds;
    }

    private nint ProcessMessage(nint hwnd, uint message, nuint wparam, nint lparam, nuint id, nuint data)
    {
        if (message == HotkeyMessage && wparam == (nuint)_hotkey) HotkeyPressed?.Invoke();
        if (message == SessionMessage && wparam == SessionLock) DeviceTimeout?.Invoke(Preferences.WhenSystemLocks);
        if (message == PowerMessage && wparam == PowerSuspend) DeviceTimeout?.Invoke(Preferences.WhenSystemSleeps);
        return DefSubclassProc(hwnd, message, wparam, lparam);
    }

    public void Dispose()
    {
        SetShortcut(null);
        if (!_attached) return;
        _ = WTSUnRegisterSessionNotification(_window);
        _ = RemoveWindowSubclass(_window, _callback, SubclassId);
    }

    public static async Task<(bool Accepted, LockShortcut? Shortcut)> PromptAsync(Window window, UiText text, LockShortcut? current)
    {
        if (window.Content is not FrameworkElement root || root.XamlRoot is null) return (false, null);
        var value = new TextBox
        {
            IsReadOnly = true,
            Text = current?.Label ?? "",
            PlaceholderText = text.Choose("按下组合键", "Press a key combination"),
            Header = text.Choose("按住 Ctrl、Alt 或 Shift，再按字母、数字或功能键。", "Hold Ctrl, Alt, or Shift and press a letter, number, or function key."),
        };
        var result = current;
        var dialog = new ContentDialog
        {
            XamlRoot = root.XamlRoot,
            RequestedTheme = root.RequestedTheme,
            Title = text.Choose("快速锁定密码库", "Quick lock vault"),
            Content = value,
            PrimaryButtonText = text.Choose("保存", "Save"),
            SecondaryButtonText = text.Choose("移除快捷键", "Remove shortcut"),
            CloseButtonText = text.Choose("取消", "Cancel"),
            IsPrimaryButtonEnabled = current is not null,
        };
        void Capture(object sender, KeyRoutedEventArgs args)
        {
            if (args.Key is VirtualKey.Escape or VirtualKey.Tab) return;
            var modifiers = (GetKeyState(0x12) < 0 ? 1u : 0) | (GetKeyState(0x11) < 0 ? 2u : 0) | (GetKeyState(0x10) < 0 ? 4u : 0);
            var candidate = new LockShortcut(modifiers, (uint)args.Key);
            if (!candidate.IsValid()) return;
            args.Handled = true;
            result = candidate;
            value.Text = candidate.Label;
            dialog.IsPrimaryButtonEnabled = true;
        }
        value.PreviewKeyDown += Capture;
        try
        {
#pragma warning disable REACTOR_DIALOG_001 // The native dialog captures a key chord.
            return await dialog.ShowAsync() switch
            {
                ContentDialogResult.Primary => (true, result),
                ContentDialogResult.Secondary => (true, null),
                _ => (false, null),
            };
#pragma warning restore REACTOR_DIALOG_001
        }
        finally { value.PreviewKeyDown -= Capture; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInput { public uint Size; public uint Tick; }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint SubclassCallback(nint hwnd, uint message, nuint wparam, nint lparam, nuint id, nuint data);

    [DllImport("comctl32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowSubclass(nint hwnd, SubclassCallback callback, nuint id, nuint data);
    [DllImport("comctl32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RemoveWindowSubclass(nint hwnd, SubclassCallback callback, nuint id);
    [LibraryImport("comctl32.dll")]
    private static partial nint DefSubclassProc(nint hwnd, uint message, nuint wparam, nint lparam);
    [LibraryImport("wtsapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSRegisterSessionNotification(nint hwnd, uint flags);
    [LibraryImport("wtsapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSUnRegisterSessionNotification(nint hwnd);
    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RegisterHotKey(nint hwnd, int id, uint modifiers, uint key);
    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnregisterHotKey(nint hwnd, int id);
    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetLastInputInfo(ref LastInput info);
    [LibraryImport("user32.dll")]
    private static partial short GetKeyState(int key);
}
