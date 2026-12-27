using System.Runtime.InteropServices;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal sealed record LockShortcut(uint Modifiers, uint Key)
{
    public bool IsValid() => (Modifiers is > 0 and <= 15) &&
        (Key is 0x20 or >= 0x30 and <= 0x39 or >= 0x41 and <= 0x5A or >= 0x70 and <= 0x7B);

    public string[] KeyParts
    {
        get
        {
            var list = new List<string>(5);
            if ((Modifiers & 8) != 0) list.Add("Win");
            if ((Modifiers & 2) != 0) list.Add("Ctrl");
            if ((Modifiers & 1) != 0) list.Add("Alt");
            if ((Modifiers & 4) != 0) list.Add("Shift");
            list.Add(Key == 0x20 ? "Space" : Key >= 0x70 ? $"F{Key - 0x6F}" : ((char)Key).ToString());
            return list.ToArray();
        }
    }

    public string Label => string.Join(" + ", KeyParts);
}

internal sealed partial class WindowSignals : IDisposable
{
    private const uint HotkeyMessage = 0x0312;
    private const uint SessionMessage = 0x02B1;
    private const uint PowerMessage = 0x0218;
    private const uint SessionLock = 7;
    private const uint PowerSuspend = 4;
    private const uint PowerResumeFromSuspend = 7;
    private const uint PowerResumeCritical = 6;
    private const uint PowerResumeAutomatic = 18;
    private const uint PowerStatusChange = 10;
    private const uint PowerSettingChange = 0x8013;
    private static readonly Guid PowerSavingStatus = new("E00958C0-C213-4ACE-AC77-FECCED2EEEA5");
    private const int FirstHotkey = 0x4257;
    private const int FirstPaletteHotkey = 0x4259;
    private const int FirstOpenWindowHotkey = 0x425B;
    private const int FirstExitAppHotkey = 0x425D;
    private const uint NoRepeat = 0x4000;
    private const uint CaptureAllowed = 0;
    private const uint ExcludeFromCapture = 0x11;
    private const nuint SubclassId = 0x4257;

    private readonly nint _window;
    private readonly DispatcherQueue _dispatcher;
    private readonly SubclassCallback _callback;
    private readonly bool _attached;
    private readonly nint _powerNotification;
    private readonly nint _suspendNotification;
    private bool _disposed;
    private int _hotkey;
    private LockShortcut? _shortcut;
    private int _paletteHotkey;
    private LockShortcut? _paletteShortcut;
    private int _openWindowHotkey;
    private LockShortcut? _openWindowShortcut;
    private int _exitAppHotkey;
    private LockShortcut? _exitAppShortcut;
    public event Action? HotkeyPressed;
    public event Action? CommandPalettePressed;
    public event Action? OpenWindowPressed;
    public event Action? ExitAppPressed;
    public event Action<int>? DeviceTimeout;
    public event Action? Resumed;
    public event Action? PowerStateChanged;
    public bool IsSuspended { get; private set; }
    public bool EnergySaverOn { get; private set; }
    public bool HasSessionLockMonitor { get; }
    public bool HasPowerMonitor => _attached;

    public WindowSignals(Window window)
    {
        _window = WinRT.Interop.WindowNative.GetWindowHandle(window);
        _dispatcher = window.DispatcherQueue;
        _callback = ProcessMessage;
        _attached = SetWindowSubclass(_window, _callback, SubclassId, 0);
        HasSessionLockMonitor = _attached && WTSRegisterSessionNotification(_window, 0);
        if (_attached)
        {
            _powerNotification = RegisterPowerSettingNotification(_window, in PowerSavingStatus, 0);
            _suspendNotification = RegisterSuspendResumeNotification(_window, 0);
        }
        EnergySaverOn = ReadEnergySaver();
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
        if (!_attached || !shortcut.IsValid() || shortcut == _paletteShortcut || shortcut == _openWindowShortcut || shortcut == _exitAppShortcut
            || LockShortcutDialog.IsReservedSystemShortcut(shortcut)
            || !RegisterHotKey(_window, next, shortcut.Modifiers | NoRepeat, shortcut.Key))
            return false;
        if (_hotkey != 0) _ = UnregisterHotKey(_window, _hotkey);
        _shortcut = shortcut;
        _hotkey = next;
        return true;
    }

    public bool SetCommandPaletteShortcut(LockShortcut? shortcut)
    {
        if (shortcut == _paletteShortcut) return true;
        if (shortcut is null)
        {
            if (_paletteHotkey != 0) _ = UnregisterHotKey(_window, _paletteHotkey);
            _paletteShortcut = null;
            _paletteHotkey = 0;
            return true;
        }
        var next = _paletteHotkey == FirstPaletteHotkey ? FirstPaletteHotkey + 1 : FirstPaletteHotkey;
        if (!_attached || !shortcut.IsValid() || shortcut == _shortcut || shortcut == _openWindowShortcut || shortcut == _exitAppShortcut
            || LockShortcutDialog.IsReservedSystemShortcut(shortcut)
            || !RegisterHotKey(_window, next, shortcut.Modifiers | NoRepeat, shortcut.Key))
            return false;
        if (_paletteHotkey != 0) _ = UnregisterHotKey(_window, _paletteHotkey);
        _paletteShortcut = shortcut;
        _paletteHotkey = next;
        return true;
    }

    public bool SetOpenWindowShortcut(LockShortcut? shortcut)
    {
        if (shortcut == _openWindowShortcut) return true;
        if (shortcut is null)
        {
            if (_openWindowHotkey != 0) _ = UnregisterHotKey(_window, _openWindowHotkey);
            _openWindowShortcut = null;
            _openWindowHotkey = 0;
            return true;
        }
        var next = _openWindowHotkey == FirstOpenWindowHotkey ? FirstOpenWindowHotkey + 1 : FirstOpenWindowHotkey;
        if (!_attached || !shortcut.IsValid() || shortcut == _shortcut || shortcut == _paletteShortcut || shortcut == _exitAppShortcut
            || LockShortcutDialog.IsReservedSystemShortcut(shortcut)
            || !RegisterHotKey(_window, next, shortcut.Modifiers | NoRepeat, shortcut.Key))
            return false;
        if (_openWindowHotkey != 0) _ = UnregisterHotKey(_window, _openWindowHotkey);
        _openWindowShortcut = shortcut;
        _openWindowHotkey = next;
        return true;
    }

    public bool SetExitAppShortcut(LockShortcut? shortcut)
    {
        if (shortcut == _exitAppShortcut) return true;
        if (shortcut is null)
        {
            if (_exitAppHotkey != 0) _ = UnregisterHotKey(_window, _exitAppHotkey);
            _exitAppShortcut = null;
            _exitAppHotkey = 0;
            return true;
        }
        var next = _exitAppHotkey == FirstExitAppHotkey ? FirstExitAppHotkey + 1 : FirstExitAppHotkey;
        if (!_attached || !shortcut.IsValid() || shortcut == _shortcut || shortcut == _paletteShortcut || shortcut == _openWindowShortcut
            || LockShortcutDialog.IsReservedSystemShortcut(shortcut)
            || !RegisterHotKey(_window, next, shortcut.Modifiers | NoRepeat, shortcut.Key))
            return false;
        if (_exitAppHotkey != 0) _ = UnregisterHotKey(_window, _exitAppHotkey);
        _exitAppShortcut = shortcut;
        _exitAppHotkey = next;
        return true;
    }

    public static TimeSpan TimeUntilSystemIdle(TimeSpan timeout)
    {
        var input = new LastInput { Size = 8 };
        return GetLastInputInfo(ref input)
            ? timeout - TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - input.Tick))
            : TimeSpan.FromMinutes(1);
    }

    private static bool ReadEnergySaver() => GetSystemPowerStatus(out var status) && status.EnergySaver == 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte EnergySaver;
        public uint BatteryLifeTime;
        public uint BatteryFullLifeTime;
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemPowerStatus(out SystemPowerStatus status);

    private nint ProcessMessage(nint hwnd, uint message, nuint wparam, nint lparam, nuint id, nuint data)
    {
        if (message == HotkeyMessage && _hotkey != 0 && wparam == (nuint)_hotkey)
            _dispatcher.TryEnqueue(() => { if (!_disposed) HotkeyPressed?.Invoke(); });
        if (message == HotkeyMessage && _paletteHotkey != 0 && wparam == (nuint)_paletteHotkey)
            _dispatcher.TryEnqueue(() => { if (!_disposed) CommandPalettePressed?.Invoke(); });
        if (message == HotkeyMessage && _openWindowHotkey != 0 && wparam == (nuint)_openWindowHotkey)
            _dispatcher.TryEnqueue(() => { if (!_disposed) OpenWindowPressed?.Invoke(); });
        if (message == HotkeyMessage && _exitAppHotkey != 0 && wparam == (nuint)_exitAppHotkey)
            _dispatcher.TryEnqueue(() => { if (!_disposed) ExitAppPressed?.Invoke(); });
        if (message == SessionMessage && wparam == SessionLock) DeviceTimeout?.Invoke(SessionTimeoutSettings.WhenSystemLocks);
        if (message == PowerMessage) OnPowerMessage(wparam, lparam);
        return DefSubclassProc(hwnd, message, wparam, lparam);
    }

    private void OnPowerMessage(nuint reason, nint data)
    {
        var resumed = false;
        switch (reason)
        {
            case PowerSuspend when !IsSuspended:
                IsSuspended = true;
                DeviceTimeout?.Invoke(SessionTimeoutSettings.WhenSystemSleeps);
                break;
            case PowerResumeFromSuspend when IsSuspended:
            case PowerResumeCritical:
            case PowerResumeAutomatic:
                IsSuspended = false;
                EnergySaverOn = ReadEnergySaver();
                resumed = true;
                break;
            case PowerSettingChange when data != 0 && Marshal.PtrToStructure<PowerSetting>(data) is
                { DataLength: sizeof(int) } setting && setting.Setting == PowerSavingStatus:
                EnergySaverOn = Marshal.ReadInt32(data, Marshal.SizeOf<PowerSetting>()) == 1;
                break;
            case PowerStatusChange when _powerNotification == 0:
                EnergySaverOn = ReadEnergySaver();
                break;
            default:
                return;
        }
        // Power broadcasts can be delivered by a synchronous window message.
        // WinRT network and window calls must run after the native callback returns.
        _dispatcher.TryEnqueue(() =>
        {
            if (_disposed) return;
            if (resumed && !IsSuspended) Resumed?.Invoke();
            PowerStateChanged?.Invoke();
        });
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        SetShortcut(null);
        SetCommandPaletteShortcut(null);
        SetOpenWindowShortcut(null);
        SetExitAppShortcut(null);
        if (!_attached) return;
        if (HasSessionLockMonitor) _ = WTSUnRegisterSessionNotification(_window);
        if (_powerNotification != 0) _ = UnregisterPowerSettingNotification(_powerNotification);
        if (_suspendNotification != 0) _ = UnregisterSuspendResumeNotification(_suspendNotification);
        _ = RemoveWindowSubclass(_window, _callback, SubclassId);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInput { public uint Size; public uint Tick; }

    [StructLayout(LayoutKind.Sequential)]
    private struct PowerSetting { public Guid Setting; public uint DataLength; }

    [LibraryImport("user32.dll")]
    private static partial nint RegisterPowerSettingNotification(nint recipient, in Guid setting, uint flags);
    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnregisterPowerSettingNotification(nint handle);
    [LibraryImport("user32.dll")]
    private static partial nint RegisterSuspendResumeNotification(nint recipient, uint flags);
    [LibraryImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnregisterSuspendResumeNotification(nint handle);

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
}
