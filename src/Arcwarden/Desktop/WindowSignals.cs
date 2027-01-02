using System.Diagnostics;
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
    private const uint NcDestroyMessage = 0x0082;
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
    private const int LowLevelKeyboard = 13;
    private const nuint WmKeyDown = 0x0100;
    private const nuint WmKeyUp = 0x0101;
    private const nuint WmSysKeyDown = 0x0104;
    private const nuint WmSysKeyUp = 0x0105;
    private const uint LlkhfInjected = 0x10;
    private const double TriggerDebounceMs = 220;

    private static int _suppressHooks;

    internal static void BeginSuppressHooks() => Interlocked.Increment(ref _suppressHooks);
    internal static void EndSuppressHooks() => Interlocked.Decrement(ref _suppressHooks);

    private readonly nint _window;
    private readonly DispatcherQueue _dispatcher;
    private readonly SubclassCallback _callback;
    private readonly KeyboardHookCallback _keyboardHookCallback;
    private readonly bool _attached;
    private readonly nint _powerNotification;
    private readonly nint _suspendNotification;
    private nint _keyboardHook;
    private bool _disposed;
    private int _hotkey;
    private LockShortcut? _shortcut;
    private int _paletteHotkey;
    private LockShortcut? _paletteShortcut;
    private int _openWindowHotkey;
    private LockShortcut? _openWindowShortcut;
    private int _exitAppHotkey;
    private LockShortcut? _exitAppShortcut;
    private long _lastLockTick;
    private long _lastPaletteTick;
    private long _lastOpenTick;
    private long _lastExitTick;
    private uint _heldHotkeyVk;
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
        _keyboardHookCallback = OnKeyboardInput;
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
            SyncKeyboardHook();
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
        SyncKeyboardHook();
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
            SyncKeyboardHook();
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
        SyncKeyboardHook();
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
            SyncKeyboardHook();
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
        SyncKeyboardHook();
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
            SyncKeyboardHook();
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
        SyncKeyboardHook();
        return true;
    }

    private void SyncKeyboardHook()
    {
        var needed = !_disposed && (_shortcut is not null || _paletteShortcut is not null
            || _openWindowShortcut is not null || _exitAppShortcut is not null);
        if (needed && _keyboardHook == 0)
        {
            _keyboardHook = SetWindowsHookEx(LowLevelKeyboard,
                Marshal.GetFunctionPointerForDelegate(_keyboardHookCallback), GetModuleHandle(0), 0);
        }
        else if (!needed && _keyboardHook != 0)
        {
            _ = UnhookWindowsHookEx(_keyboardHook);
            _keyboardHook = 0;
            _heldHotkeyVk = 0;
        }
    }

    private bool TryClaimTrigger(ref long lastTick)
    {
        var now = Stopwatch.GetTimestamp();
        var prev = Volatile.Read(ref lastTick);
        if (prev != 0 && Stopwatch.GetElapsedTime(prev, now).TotalMilliseconds < TriggerDebounceMs)
            return false;
        Volatile.Write(ref lastTick, now);
        return true;
    }

    private nint OnKeyboardInput(int code, nuint wparam, nint lparam)
    {
        try
        {
            if (code == 0 && !_disposed)
            {
                if (wparam == WmKeyUp || wparam == WmSysKeyUp)
                {
                    if (_heldHotkeyVk != 0)
                    {
                        var upVk = (uint)Marshal.ReadInt32(lparam);
                        if (upVk == _heldHotkeyVk || IsModifierVk(upVk))
                            _heldHotkeyVk = 0;
                    }
                }
                else if (Volatile.Read(ref _suppressHooks) != 0)
                {
                    _heldHotkeyVk = 0;
                }
                else if (wparam == WmKeyDown || wparam == WmSysKeyDown)
                {
                    var flags = (uint)Marshal.ReadInt32(lparam, 8);
                    if ((flags & LlkhfInjected) == 0)
                    {
                        var vk = (uint)Marshal.ReadInt32(lparam);
                        // Fast reject 99.9% of keystrokes before querying modifier state.
                        if (vk == _paletteShortcut?.Key || vk == _shortcut?.Key
                            || vk == _openWindowShortcut?.Key || vk == _exitAppShortcut?.Key)
                        {
                            var modifiers = (GetAsyncKeyState(0x12) < 0 ? 1u : 0)
                                | (GetAsyncKeyState(0x11) < 0 ? 2u : 0)
                                | (GetAsyncKeyState(0x10) < 0 ? 4u : 0)
                                | ((GetAsyncKeyState(0x5B) < 0 || GetAsyncKeyState(0x5C) < 0) ? 8u : 0);
                            if (modifiers != 0)
                            {
                                if (_paletteShortcut is { } p && p.Key == vk && p.Modifiers == modifiers)
                                {
                                    if (_heldHotkeyVk != vk)
                                    {
                                        _heldHotkeyVk = vk;
                                        if (TryClaimTrigger(ref _lastPaletteTick))
                                        {
                                            ForegroundWindowHelper.AllowForegroundActivation();
                                            _dispatcher.TryEnqueue(() => { if (!_disposed) CommandPalettePressed?.Invoke(); });
                                        }
                                    }
                                    return 1;
                                }
                                if (_shortcut is { } l && l.Key == vk && l.Modifiers == modifiers)
                                {
                                    if (_heldHotkeyVk != vk)
                                    {
                                        _heldHotkeyVk = vk;
                                        if (TryClaimTrigger(ref _lastLockTick))
                                        {
                                            ForegroundWindowHelper.AllowForegroundActivation();
                                            _dispatcher.TryEnqueue(() => { if (!_disposed) HotkeyPressed?.Invoke(); });
                                        }
                                    }
                                    return 1;
                                }
                                if (_openWindowShortcut is { } o && o.Key == vk && o.Modifiers == modifiers)
                                {
                                    if (_heldHotkeyVk != vk)
                                    {
                                        _heldHotkeyVk = vk;
                                        if (TryClaimTrigger(ref _lastOpenTick))
                                        {
                                            ForegroundWindowHelper.AllowForegroundActivation();
                                            _dispatcher.TryEnqueue(() => { if (!_disposed) OpenWindowPressed?.Invoke(); });
                                        }
                                    }
                                    return 1;
                                }
                                if (_exitAppShortcut is { } e && e.Key == vk && e.Modifiers == modifiers)
                                {
                                    if (_heldHotkeyVk != vk)
                                    {
                                        _heldHotkeyVk = vk;
                                        if (TryClaimTrigger(ref _lastExitTick))
                                        {
                                            _dispatcher.TryEnqueue(() => { if (!_disposed) ExitAppPressed?.Invoke(); });
                                        }
                                    }
                                    return 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        catch (Exception error)
        {
            CrashGuard.Record(error, "WindowSignals.OnKeyboardInput");
        }
        return CallNextHookEx(0, code, wparam, lparam);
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
        try
        {
            if (message == NcDestroyMessage)
            {
                Dispose();
                return DefSubclassProc(hwnd, message, wparam, lparam);
            }
            if (message == HotkeyMessage && _hotkey != 0 && wparam == (nuint)_hotkey && TryClaimTrigger(ref _lastLockTick))
            {
                ForegroundWindowHelper.AllowForegroundActivation();
                _dispatcher.TryEnqueue(() => { if (!_disposed) HotkeyPressed?.Invoke(); });
            }
            if (message == HotkeyMessage && _paletteHotkey != 0 && wparam == (nuint)_paletteHotkey && TryClaimTrigger(ref _lastPaletteTick))
            {
                ForegroundWindowHelper.AllowForegroundActivation();
                _dispatcher.TryEnqueue(() => { if (!_disposed) CommandPalettePressed?.Invoke(); });
            }
            if (message == HotkeyMessage && _openWindowHotkey != 0 && wparam == (nuint)_openWindowHotkey && TryClaimTrigger(ref _lastOpenTick))
            {
                ForegroundWindowHelper.AllowForegroundActivation();
                _dispatcher.TryEnqueue(() => { if (!_disposed) OpenWindowPressed?.Invoke(); });
            }
            if (message == HotkeyMessage && _exitAppHotkey != 0 && wparam == (nuint)_exitAppHotkey && TryClaimTrigger(ref _lastExitTick))
                _dispatcher.TryEnqueue(() => { if (!_disposed) ExitAppPressed?.Invoke(); });
            if (message == SessionMessage)
            {
                _heldHotkeyVk = 0;
                if (wparam == SessionLock)
                    _dispatcher.TryEnqueue(() => { if (!_disposed) DeviceTimeout?.Invoke(SessionTimeoutSettings.WhenSystemLocks); });
            }
            if (message == PowerMessage) OnPowerMessage(wparam, lparam);
        }
        catch (Exception error)
        {
            CrashGuard.Record(error, "WindowSignals.ProcessMessage");
        }
        return DefSubclassProc(hwnd, message, wparam, lparam);
    }

    private static bool IsModifierVk(uint vk) =>
        vk is 0x10 or 0x11 or 0x12 or 0xA0 or 0xA1 or 0xA2 or 0xA3 or 0xA4 or 0xA5 or 0x5B or 0x5C;

    private void OnPowerMessage(nuint reason, nint data)
    {
        var resumed = false;
        var suspendedNow = false;
        switch (reason)
        {
            case PowerSuspend when !IsSuspended:
                IsSuspended = true;
                _heldHotkeyVk = 0;
                suspendedNow = true;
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
            if (suspendedNow) DeviceTimeout?.Invoke(SessionTimeoutSettings.WhenSystemSleeps);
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
        SyncKeyboardHook();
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

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint KeyboardHookCallback(int code, nuint wparam, nint lparam);

    [LibraryImport("user32.dll", EntryPoint = "SetWindowsHookExW")]
    private static partial nint SetWindowsHookEx(int type, nint callback, nint module, uint thread);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWindowsHookEx(nint hook);
    [LibraryImport("user32.dll")]
    private static partial nint CallNextHookEx(nint hook, int code, nuint wparam, nint lparam);
    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW")]
    private static partial nint GetModuleHandle(nint moduleName);
    [LibraryImport("user32.dll")]
    private static partial short GetAsyncKeyState(int virtualKey);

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
