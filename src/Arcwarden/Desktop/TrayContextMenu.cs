using System.Diagnostics;
using System.Runtime.InteropServices;
using DispatcherQueueTimer = Microsoft.UI.Dispatching.DispatcherQueueTimer;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;
using Windows.System;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal sealed partial class TrayContextMenu : IDisposable
{
    private const int MinimumWidth = 248;
    private const int MaximumWidth = 360;
    private const int ScreenGap = 4;
    private const int TouchScreenGap = 12;
    private const double TouchActivationGraceMs = 220;
    private const double RawTouchOpenGraceMs = 120;
    private const double RawTouchVerifyDelayMs = 45;
    private const double MenuPointerMatchWindowMs = 35;
    private const uint PenOrTouchSignatureMask = 0xFFFFFF00;
    private const uint PenOrTouchSignature = 0xFF515700;
    private const int CornerPreferenceAttribute = 33;
    private const int BorderColorAttribute = 34;
    private const int NoBorderColor = unchecked((int)0xFFFFFFFE);
    private const int DoNotRound = 1;
    private const int NonClientRenderingPolicy = 2;
    private const int DisableNonClientRendering = 1;
    private const int WindowStyleIndex = -16;
    private const int ExtendedStyleIndex = -20;
    private const int LayeredStyle = 0x00080000;
    private const int NoActivateStyle = 0x08000000;
    private const uint LayeredAlpha = 0x02;
    private const int FrameStyles = 0x00C40000; // WS_BORDER | WS_DLGFRAME | WS_THICKFRAME
    private const uint RefreshFrame = 0x0037; // FRAMECHANGED, NOACTIVATE, NOMOVE, NOSIZE, NOZORDER
    private const uint MoveNoActivate = 0x0015; // NOSIZE, NOZORDER, NOACTIVATE
    private const uint ShowTopMostNoActivate = 0x0053; // NOSIZE, NOMOVE, NOACTIVATE, SHOWWINDOW
    private const nint HwndTopMost = -1;
    private const nint HwndMessage = -3;
    private const uint WmTrayCallback = 0x8001; // WM_APP + 1 (Reactor TrayHiddenWindow)
    private const uint WmDestroy = 0x0002;
    private const uint WmNcDestroy = 0x0082;
    private const uint WmContextMenu = 0x007B;
    private const uint WmInput = 0x00FF;
    private const uint WmRButtonDown = 0x0204;
    private const uint WmRButtonUp = 0x0205;
    private const nuint TraySubclassId = 0x4258;
    private const nuint MenuSubclassId = 0x4259;
    private const uint RimTypeHid = 2;
    private const uint RidInput = 0x10000003;
    private const uint RidiPreparsedData = 0x20000005;
    private const uint RidevRemove = 0x00000001;
    private const uint RidevInputSink = 0x00000100;
    private const ushort HidUsagePageDigitizer = 0x0D;
    private const ushort HidUsagePen = 0x02;
    private const ushort HidUsageTouchScreen = 0x04;
    private const ushort HidUsageTipSwitch = 0x42;
    private const ushort HidUsageContactCount = 0x54;
    private const int HidpStatusSuccess = 0x00110000;
    private const uint EventSystemForeground = 0x0003;
    private const uint EventSystemMenuPopupStart = 0x0006;
    private const uint EventObjectHide = 0x8003;
    private const uint WinEventOutOfContext = 0x0000;
    private const uint WinEventSkipOwnProcess = 0x0002;
    private const int ObjIdWindow = 0;
    private const int VkF10 = 0x79;
    private const int VkApps = 0x5D;
    private const int ImdtKeyboard = 0x00000001;
    private const int ImdtMouse = 0x00000002;
    private const int ImdtTouch = 0x00000004;
    private const int ImdtPen = 0x00000008;
    private const int ImdtTouchpad = 0x00000010;
    private const double OpenDurationMs = 165;
    private const double CloseDurationMs = 115;
    private const double OpenTravelDips = 10;
    private const double CloseTravelDips = 6;
    private const int LowLevelMouse = 14;
    private const nuint LeftButtonDown = 0x0201;
    private const nuint RightButtonDown = 0x0204;
    private const nuint MiddleButtonDown = 0x0207;
    private const nuint ExtraButtonDown = 0x020B;
    private enum MenuState { Hidden, Showing, Closing }
    private Window? _window;
    private bool _releasingWindow;
    private nint _handle;
    private nint _trayHwnd;
    private TraySubclassCallback? _traySubclassCallback;
    private TraySubclassCallback? _menuSubclassCallback;
    private bool _menuSubclassAttached;
    private bool _rawInputRegistered;
    private bool _rawTouchActive;
    private bool _menuPointerDown;
    private long _lastMenuPointerTick;
    private DispatcherQueueTimer? _pendingTouchDismissTimer;
    private Dictionary<nint, byte[]>? _hidPreparsedCache;
    private WinEventCallback? _winEventCallback;
    private nint _winEventHookForeground;
    private nint _winEventHookOverflow;
    private nint _initialForeground;
    private nint _overflowHwnd;
    private PointInt32 _lastTrayPoint;
    private uint _lastTrayIconId;
    private long _lastTrayTick;
    private long _lastRightButtonTick;
    private bool _lastTrayTouch;
    private nint _outsideClickHook;
    private MouseHook? _mouseHook;
    private MenuState _state;
    private DispatcherQueueTimer? _motionTimer;
    private DispatcherQueueTimer? _idleReleaseTimer;
    private RectInt32 _targetBounds;
    private double _scale = 1;
    private bool _opensUpward = true;
    private bool _touchMode;
    private long _openedAtTick;
    private byte _currentAlpha = 255;
    private int _currentY;
    private Material? _material;

    public void AttachTrayMonitor()
    {
        if (_trayHwnd != 0 && IsWindow(_trayHwnd)) return;
        DetachTrayMonitor();
        var pid = GetCurrentProcessId();
        var hwnd = nint.Zero;
        while ((hwnd = FindWindowEx(HwndMessage, hwnd, "ReactorTrayHiddenWindow", null)) != 0)
        {
            _ = GetWindowThreadProcessId(hwnd, out var windowPid);
            if (windowPid != pid) continue;
            _traySubclassCallback ??= OnTrayMessage;
            if (SetWindowSubclass(hwnd, _traySubclassCallback, TraySubclassId, 0))
            {
                _trayHwnd = hwnd;
                return;
            }
        }
    }

    private void DetachTrayMonitor()
    {
        if (_trayHwnd == 0) return;
        if (_traySubclassCallback is not null)
            _ = RemoveWindowSubclass(_trayHwnd, _traySubclassCallback, TraySubclassId);
        _trayHwnd = 0;
    }

    private nint OnTrayMessage(nint hwnd, uint message, nuint wparam, nint lparam, nuint id, nuint data)
    {
        try
        {
            if (message == WmNcDestroy)
            {
                DetachTrayMonitor();
                return DefSubclassProc(hwnd, message, wparam, lparam);
            }
            if (message == WmTrayCallback)
            {
                var notification = (uint)((ulong)lparam & 0xFFFF);
                var iconId = (uint)(((ulong)lparam >> 16) & 0xFFFF);
                if (notification is WmRButtonDown or WmRButtonUp)
                {
                    _lastRightButtonTick = Stopwatch.GetTimestamp();
                }
                if (notification is WmContextMenu or WmRButtonUp)
                {
                    var x = unchecked((short)((ulong)wparam & 0xFFFF));
                    var y = unchecked((short)(((ulong)wparam >> 16) & 0xFFFF));
                    if (notification == WmContextMenu || x != 0 || y != 0)
                        _lastTrayPoint = new PointInt32(x, y);
                    if (iconId != 0) _lastTrayIconId = iconId;
                    _lastTrayTick = Stopwatch.GetTimestamp();

                    if (notification == WmContextMenu)
                    {
                        _lastTrayTouch = DetectTrayTouch(new PointInt32(x, y));
                        _lastRightButtonTick = 0;
                    }
                }
            }
        }
        catch (Exception error)
        {
            CrashGuard.Record(error, "TrayContextMenu.OnTrayMessage");
        }
        return DefSubclassProc(hwnd, message, wparam, lparam);
    }

    private bool DetectTrayTouch(PointInt32 trayPoint)
    {
        if (GetCurrentInputMessageSource(out var source))
        {
            if (source.DeviceType is ImdtTouch or ImdtPen) return true;
            if (source.DeviceType is ImdtMouse or ImdtTouchpad or ImdtKeyboard) return false;
        }
        var extra = (ulong)GetMessageExtraInfo();
        if ((extra & PenOrTouchSignatureMask) == PenOrTouchSignature) return true;

        if (GetAsyncKeyState(VkF10) < 0 || GetAsyncKeyState(VkApps) < 0)
            return false;

        var hasCursor = GetCursorPos(out var cursor);
        if (hasCursor)
        {
            // On Windows 11 touchscreens, long-pressing a tray icon delivers the touch point in wParam
            // while GetCursorPos() remains at the last mouse position elsewhere on screen.
            if ((trayPoint.X != 0 || trayPoint.Y != 0)
                && (Math.Abs(cursor.X - trayPoint.X) > 16 || Math.Abs(cursor.Y - trayPoint.Y) > 16))
                return true;
            if (TryGetTrayIconRect(out var iconRect)
                && (cursor.X < iconRect.Left - 16 || cursor.X > iconRect.Right + 16
                    || cursor.Y < iconRect.Top - 16 || cursor.Y > iconRect.Bottom + 16))
                return true;
        }

        if (_lastRightButtonTick != 0
            && Stopwatch.GetElapsedTime(_lastRightButtonTick).TotalMilliseconds < 600)
            return false;

        // Default to mouse when the cursor is directly on the tray icon so mouse usage never gets stuck in touch style.
        return false;
    }

    private bool TryGetTrayIconRect(out WindowRect rect)
    {
        rect = default;
        if (_trayHwnd == 0 || !IsWindow(_trayHwnd)) return false;
        if (_lastTrayIconId != 0 && TryQueryNotifyRect(_trayHwnd, _lastTrayIconId, out rect)) return true;
        for (uint uid = 1; uid <= 6; uid++)
        {
            if (TryQueryNotifyRect(_trayHwnd, uid, out rect))
            {
                _lastTrayIconId = uid;
                return true;
            }
        }
        return false;
    }

    private static bool TryQueryNotifyRect(nint hwnd, uint uid, out WindowRect rect)
    {
        var id = new NotifyIconIdentifier
        {
            Size = (uint)Marshal.SizeOf<NotifyIconIdentifier>(),
            Window = hwnd,
            IconId = uid,
        };
        if (Shell_NotifyIconGetRect(in id, out rect) == 0 && rect.Right > rect.Left && rect.Bottom > rect.Top)
            return true;
        rect = default;
        return false;
    }

    public void Show(Preferences preferences, Action open, bool unlocked, Action vaultAction, Action exit,
        Action? openCommandPalette = null)
    {
        AttachTrayMonitor();
        var hasFreshTrayEvent = _lastTrayTick != 0 && Stopwatch.GetElapsedTime(_lastTrayTick).TotalMilliseconds < 600;
        var hasIconRect = TryGetTrayIconRect(out var iconRect);
        var hasCursor = GetCursorPos(out var cursor);

        PointInt32 anchor;
        bool touchInput;
        if (hasFreshTrayEvent)
        {
            touchInput = _lastTrayTouch;
            if (_lastTrayPoint.X != 0 || _lastTrayPoint.Y != 0)
                anchor = _lastTrayPoint;
            else if (hasIconRect)
                anchor = new PointInt32((iconRect.Left + iconRect.Right) / 2, iconRect.Top);
            else if (hasCursor)
                anchor = new PointInt32(cursor.X, cursor.Y);
            else return;
        }
        else if (hasIconRect)
        {
            var cursorNearIcon = hasCursor
                && cursor.X >= iconRect.Left - 24 && cursor.X <= iconRect.Right + 24
                && cursor.Y >= iconRect.Top - 24 && cursor.Y <= iconRect.Bottom + 24;
            touchInput = !cursorNearIcon && (GetAsyncKeyState(VkF10) >= 0 && GetAsyncKeyState(VkApps) >= 0);
            anchor = cursorNearIcon
                ? new PointInt32(cursor.X, cursor.Y)
                : new PointInt32((iconRect.Left + iconRect.Right) / 2, iconRect.Top);
        }
        else if (hasCursor)
        {
            touchInput = false;
            anchor = new PointInt32(cursor.X, cursor.Y);
        }
        else return;

        // If touch long-press coordinates landed outside the icon rect, snap cleanly to the icon itself.
        if (touchInput && hasIconRect
            && (anchor.X < iconRect.Left - 32 || anchor.X > iconRect.Right + 32
                || anchor.Y < iconRect.Top - 32 || anchor.Y > iconRect.Bottom + 32))
        {
            anchor = new PointInt32((iconRect.Left + iconRect.Right) / 2, iconRect.Top);
        }

        ShowAt(anchor, preferences, open, unlocked, vaultAction, exit, openCommandPalette, touchInput: touchInput);
    }

    internal void ShowAt(PointInt32 cursor, Preferences preferences, Action open, bool unlocked, Action vaultAction, Action exit,
        Action? openCommandPalette = null, bool touchInput = false)
    {
        if (_state == MenuState.Showing) return;
        CancelIdleRelease();
        if (_state == MenuState.Closing) StopMotion();
        _touchMode = touchInput;
        _openedAtTick = Stopwatch.GetTimestamp();
        var window = _window ??= CreateWindow();
        var t = new UiText(preferences.Language);
        var menu = new StackPanel
        {
            RequestedTheme = preferences.Theme,
            Padding = new Thickness(touchInput ? 10 : 8),
            Spacing = touchInput ? 4 : 2,
            TabFocusNavigation = KeyboardNavigationMode.Cycle,
            KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden,
            ManipulationMode = ManipulationModes.None,
        };
        AutomationProperties.SetName(menu, t.Get("Tray.TrayMenu"));
        menu.AddHandler(UIElement.PointerWheelChangedEvent,
            new PointerEventHandler((_, args) => args.Handled = true), handledEventsToo: true);
        menu.AddHandler(UIElement.PointerPressedEvent,
            new PointerEventHandler((_, _) =>
            {
                _menuPointerDown = true;
                _lastMenuPointerTick = Stopwatch.GetTimestamp();
                StopPendingTouchDismiss();
            }), handledEventsToo: true);
        menu.AddHandler(UIElement.PointerReleasedEvent,
            new PointerEventHandler((_, _) =>
            {
                _menuPointerDown = false;
                _lastMenuPointerTick = Stopwatch.GetTimestamp();
            }), handledEventsToo: true);
        menu.AddHandler(UIElement.PointerCanceledEvent,
            new PointerEventHandler((_, _) => _menuPointerDown = false), handledEventsToo: true);
        menu.AddHandler(UIElement.PointerCaptureLostEvent,
            new PointerEventHandler((_, _) => _menuPointerDown = false), handledEventsToo: true);
        var commandList = new List<Button>(4);
        var openItem = Item(t.Get("Tray.OpenArcwarden"), AppIcons.OpenExternal, open,
            FormatShortcut(preferences.EffectiveOpenWindowShortcut), touchInput: touchInput);
        commandList.Add(openItem);
        menu.Children.Add(openItem);
        if (preferences.CommandPaletteEnabled && openCommandPalette is not null)
        {
            var paletteItem = Item(t.Get("CommandPalette.Title"), AppIcons.Flash, openCommandPalette,
                FormatShortcut(preferences.EffectiveCommandPaletteShortcut), touchInput: touchInput);
            commandList.Add(paletteItem);
            menu.Children.Add(paletteItem);
        }
        var lockShortcut = FormatShortcut(preferences.EffectiveQuickLockShortcut);
        var vaultItem = Item(unlocked ? t.Get("Settings.LockVault") : t.Get("Unlock.UnlockVault"),
            unlocked ? AppIcons.Lock : AppIcons.Unlock, vaultAction, lockShortcut, touchInput: touchInput);
        commandList.Add(vaultItem);
        menu.Children.Add(vaultItem);
        menu.Children.Add(new MenuFlyoutSeparator
        {
            IsHitTestVisible = false,
            IsTabStop = false,
            Margin = new Thickness(touchInput ? 8 : 6, touchInput ? 2 : 0, touchInput ? 8 : 6, touchInput ? 2 : 0),
        });
        var exitItem = Item(t.Get("Tray.ExitArcwarden"), AppIcons.Exit, exit,
            FormatShortcut(preferences.EffectiveExitAppShortcut), dismissImmediately: true, touchInput: touchInput);
        commandList.Add(exitItem);
        menu.Children.Add(exitItem);
        var commands = commandList.ToArray();
        menu.KeyDown += (_, args) =>
        {
            var count = commands.Length;
            var current = Array.IndexOf(commands, FocusManager.GetFocusedElement(menu.XamlRoot) as Button);
            var target = args.Key switch
            {
                VirtualKey.Up => current <= 0 ? count - 1 : current - 1,
                VirtualKey.Down => (current + 1) % count,
                VirtualKey.Home => 0,
                VirtualKey.End => count - 1,
                _ => -1,
            };
            if (target < 0) return;
            commands[target].Focus(FocusState.Keyboard);
            args.Handled = true;
        };

        var escape = new KeyboardAccelerator { Key = VirtualKey.Escape };
        escape.Invoked += (_, args) =>
        {
            args.Handled = true;
            Dismiss();
        };
        menu.KeyboardAccelerators.Add(escape);
        menu.Loaded += (_, _) =>
        {
            if (_state != MenuState.Showing || !ReferenceEquals(_window, window) || !ReferenceEquals(window.Content, menu))
                return;
            // The menu separator and theme resources can change the desired size on first layout.
            menu.InvalidateMeasure();
            var layout = MeasurePlacement(window, menu, cursor, moveToDisplay: false, applyPosition: _motionTimer is null, touchInput: touchInput);
            _targetBounds = layout.Bounds;
            _scale = layout.Scale;
            _opensUpward = layout.OpensUpward;
            ClipWindowEdge();
            if (!touchInput && commands.Length > 0) commands[0].Focus(FocusState.Pointer);
        };
        menu.SizeChanged += (_, _) => ClipWindowEdge();

        var material = new AccessibilitySettings().HighContrast ? Material.Solid : preferences.Material;
        if (_material != material)
        {
            window.SystemBackdrop = material == Material.Solid ? null : preferences.CreateBackdrop();
            _material = material;
        }
        if (material == Material.Solid)
        {
            menu.ActualThemeChanged += (_, _) => SetSolidBackground(menu);
            SetSolidBackground(menu);
        }
        else
        {
            // Keep menu padding and separator gaps hit-testable so inside-menu touch taps always fire PointerPressed.
            menu.Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        }

        var animate = SystemMotion.AnimationsEnabled;
        window.Title = t.Get("Tray.ArcwardenTrayMenu");
        window.Content = menu;
        var placement = MeasurePlacement(window, menu, cursor, moveToDisplay: true, applyPosition: !animate, touchInput: touchInput);
        _targetBounds = placement.Bounds;
        _scale = placement.Scale;
        _opensUpward = placement.OpensUpward;
        RemoveNativeFrame();
        ClipWindowEdge();
        EnsureLayeredStyle();
        if (animate)
        {
            var travel = (int)Math.Round(OpenTravelDips * _scale);
            var startY = _targetBounds.Y + (_opensUpward ? travel : -travel);
            SetWindowAlpha(0);
            MoveWindowY(startY);
        }
        else
        {
            SetWindowAlpha(255);
            _currentY = _targetBounds.Y;
        }

        _state = MenuState.Showing;
        _rawTouchActive = false;
        _menuPointerDown = false;
        _lastMenuPointerTick = 0;
        UnhookOutsideClicks();
        // Keep light dismissal working when the shell cannot give this window foreground focus.
        _mouseHook ??= OnMouseInput;
        _outsideClickHook = SetWindowsHookEx(LowLevelMouse, Marshal.GetFunctionPointerForDelegate(_mouseHook),
            GetModuleHandle(0), 0);
        RegisterRawTouchDismiss();
        if (touchInput)
            HookTouchShellEvents();
        SetNoActivateStyle(touchInput);
        if (touchInput)
        {
            // Showing without stealing foreground activation keeps Windows 11's folded tray overflow open on touch.
            window.AppWindow.Show(activateWindow: false);
            _ = SetWindowPos(_handle, HwndTopMost, 0, 0, 0, 0, ShowTopMostNoActivate);
        }
        else
        {
            window.AppWindow.Show(activateWindow: true);
            window.Activate();
            _ = SetForegroundWindow(_handle);
        }
        if (animate) StartMotion(opening: true);
    }

    public void Dismiss(bool immediate = false)
    {
        if (_state == MenuState.Hidden || _window is null) return;
        UnhookOutsideClicks();
        if (_window.Content is UIElement content) content.IsHitTestVisible = false;
        if (immediate || !SystemMotion.AnimationsEnabled)
        {
            StopMotion();
            _state = MenuState.Hidden;
            try
            {
                _window.AppWindow.Hide();
                _window.Content = null;
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            SetWindowAlpha(255);
            ScheduleIdleRelease();
            return;
        }
        if (_state == MenuState.Closing) return;
        _state = MenuState.Closing;
        StartMotion(opening: false);
    }

    public void ReleaseIdleWindow()
    {
        if (_state != MenuState.Hidden || _window is null) return;
        ReleaseWindow();
    }

    private void ScheduleIdleRelease()
    {
        CancelIdleRelease();
        if (_window is not { } window) return;
        var timer = window.DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromSeconds(12);
        timer.IsRepeating = false;
        timer.Tick += (sender, _) =>
        {
            if (ReferenceEquals(_idleReleaseTimer, sender))
                _idleReleaseTimer = null;
            if (_state == MenuState.Hidden)
            {
                ReleaseWindow();
                TrayMemory.ScheduleIdleReclaim(force: true);
            }
        };
        _idleReleaseTimer = timer;
        timer.Start();
    }

    private void CancelIdleRelease()
    {
        if (_idleReleaseTimer is not { } timer) return;
        _idleReleaseTimer = null;
        timer.Stop();
    }

    private void ReleaseWindow()
    {
        CancelIdleRelease();
        StopMotion();
        UnhookOutsideClicks();
        DetachMenuSubclass();
        var window = _window;
        _window = null;
        _handle = 0;
        _material = null;
        if (window is null) return;
        _releasingWindow = true;
        try
        {
            try { window.Content = null; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            try { window.SystemBackdrop = null; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            try { window.Close(); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        }
        finally { _releasingWindow = false; }
    }

    public void Dispose()
    {
        DetachTrayMonitor();
        Dismiss(immediate: true);
        ReleaseWindow();
    }

    private void SetNoActivateStyle(bool noActivate)
    {
        if (_handle == 0) return;
        var exStyle = GetWindowLong(_handle, ExtendedStyleIndex);
        var desired = noActivate ? exStyle | NoActivateStyle : exStyle & ~NoActivateStyle;
        if (desired != exStyle)
            _ = SetWindowLong(_handle, ExtendedStyleIndex, desired);
    }

    private void EnsureLayeredStyle()
    {
        if (_handle == 0) return;
        var exStyle = GetWindowLong(_handle, ExtendedStyleIndex);
        if ((exStyle & LayeredStyle) == 0)
            _ = SetWindowLong(_handle, ExtendedStyleIndex, exStyle | LayeredStyle);
    }

    private void SetWindowAlpha(byte alpha)
    {
        _currentAlpha = alpha;
        if (_handle != 0)
            _ = SetLayeredWindowAttributes(_handle, 0, alpha, LayeredAlpha);
    }

    private void MoveWindowY(int y)
    {
        _currentY = y;
        if (_handle != 0)
            _ = SetWindowPos(_handle, 0, _targetBounds.X, y, 0, 0, MoveNoActivate);
    }

    private void UnhookOutsideClicks()
    {
        StopPendingTouchDismiss();
        UnregisterRawTouchDismiss();
        UnhookTouchShellEvents();
        _hidPreparsedCache = null;
        if (_outsideClickHook == 0) return;
        _ = UnhookWindowsHookEx(_outsideClickHook);
        _outsideClickHook = 0;
    }

    private void AttachMenuSubclass()
    {
        if (_menuSubclassAttached || _handle == 0) return;
        _menuSubclassCallback ??= OnMenuMessage;
        _menuSubclassAttached = SetWindowSubclass(_handle, _menuSubclassCallback, MenuSubclassId, 0);
    }

    private void DetachMenuSubclass()
    {
        if (!_menuSubclassAttached || _handle == 0) return;
        if (_menuSubclassCallback is not null)
            _ = RemoveWindowSubclass(_handle, _menuSubclassCallback, MenuSubclassId);
        _menuSubclassAttached = false;
    }

    private unsafe void RegisterRawTouchDismiss()
    {
        if (_handle == 0 || _rawInputRegistered) return;
        AttachMenuSubclass();
        if (!_menuSubclassAttached) return;
        var devices = stackalloc RawInputDevice[2];
        devices[0] = new RawInputDevice { UsagePage = HidUsagePageDigitizer, Usage = HidUsageTouchScreen, Flags = RidevInputSink, Target = _handle };
        devices[1] = new RawInputDevice { UsagePage = HidUsagePageDigitizer, Usage = HidUsagePen, Flags = RidevInputSink, Target = _handle };
        _rawInputRegistered = RegisterRawInputDevices((nint)devices, 2, (uint)sizeof(RawInputDevice));
    }

    private unsafe void UnregisterRawTouchDismiss()
    {
        if (!_rawInputRegistered) return;
        var devices = stackalloc RawInputDevice[2];
        devices[0] = new RawInputDevice { UsagePage = HidUsagePageDigitizer, Usage = HidUsageTouchScreen, Flags = RidevRemove, Target = 0 };
        devices[1] = new RawInputDevice { UsagePage = HidUsagePageDigitizer, Usage = HidUsagePen, Flags = RidevRemove, Target = 0 };
        _ = RegisterRawInputDevices((nint)devices, 2, (uint)sizeof(RawInputDevice));
        _rawInputRegistered = false;
        _rawTouchActive = false;
    }

    private void HookTouchShellEvents()
    {
        _initialForeground = GetForegroundWindow();
        var overflow = FindWindow("TopLevelWindowForOverflowXamlIsland", null);
        _overflowHwnd = overflow != 0 && IsWindowVisible(overflow) ? overflow : 0;
        _winEventCallback ??= OnWinEvent;
        var callbackPtr = Marshal.GetFunctionPointerForDelegate(_winEventCallback);
        _winEventHookForeground = SetWinEventHook(EventSystemForeground, EventSystemMenuPopupStart, 0,
            callbackPtr, 0, 0, WinEventOutOfContext | WinEventSkipOwnProcess);
        if (_overflowHwnd != 0)
        {
            var threadId = GetWindowThreadProcessId(_overflowHwnd, out var processId);
            if (processId != 0 && threadId != 0)
            {
                _winEventHookOverflow = SetWinEventHook(EventObjectHide, EventObjectHide, 0,
                    callbackPtr, processId, threadId, WinEventOutOfContext);
            }
        }
    }

    private void UnhookTouchShellEvents()
    {
        if (_winEventHookForeground != 0)
        {
            _ = UnhookWinEvent(_winEventHookForeground);
            _winEventHookForeground = 0;
        }
        if (_winEventHookOverflow != 0)
        {
            _ = UnhookWinEvent(_winEventHookOverflow);
            _winEventHookOverflow = 0;
        }
        _initialForeground = 0;
        _overflowHwnd = 0;
    }

    private void OnWinEvent(nint hook, uint eventType, nint hwnd, int idObject, int idChild, uint eventThread, uint eventTime)
    {
        try
        {
            if (_state != MenuState.Showing || _window is null) return;
            if (eventType == EventObjectHide)
            {
                if (_overflowHwnd != 0 && hwnd == _overflowHwnd && idObject == ObjIdWindow)
                    Dismiss();
                return;
            }
            if (eventType == EventSystemMenuPopupStart)
            {
                if (hwnd != 0 && hwnd != _handle)
                    Dismiss();
                return;
            }
            if (eventType == EventSystemForeground)
            {
                if (hwnd == 0 || hwnd == _handle || hwnd == _initialForeground) return;
                if (hwnd == _overflowHwnd && Stopwatch.GetElapsedTime(_openedAtTick).TotalMilliseconds < RawTouchOpenGraceMs)
                    return;
                Dismiss();
            }
        }
        catch (Exception error)
        {
            CrashGuard.Record(error, "TrayContextMenu.OnWinEvent");
        }
    }

    private nint OnMenuMessage(nint hwnd, uint message, nuint wparam, nint lparam, nuint id, nuint data)
    {
        try
        {
            if (message == WmDestroy)
            {
                CancelIdleRelease();
                StopMotion();
                UnhookOutsideClicks();
                DetachMenuSubclass();
                _state = MenuState.Hidden;
                if (hwnd == _handle)
                {
                    _window = null;
                    _handle = 0;
                    _material = null;
                }
            }
            else if (message == WmInput && _state == MenuState.Showing)
            {
                HandleRawInput(lparam);
            }
        }
        catch (Exception error)
        {
            CrashGuard.Record(error, "TrayContextMenu.OnMenuMessage");
        }
        return DefSubclassProc(hwnd, message, wparam, lparam);
    }

    private unsafe void HandleRawInput(nint rawInputHandle)
    {
        var headerSize = (uint)Marshal.SizeOf<RawInputHeader>();
        uint size = 0;
        if (GetRawInputData(rawInputHandle, RidInput, 0, ref size, headerSize) != 0 || size < headerSize + 8 || size > 4096)
            return;
        Span<byte> buffer = stackalloc byte[(int)size];
        fixed (byte* bufferPtr = buffer)
        {
            if (GetRawInputData(rawInputHandle, RidInput, (nint)bufferPtr, ref size, headerSize) != size)
                return;
            var header = *(RawInputHeader*)bufferPtr;
            if (header.Type != RimTypeHid) return;

            var reportSize = *(uint*)(bufferPtr + headerSize);
            var reportCount = *(uint*)(bufferPtr + headerSize + 4);
            if (reportSize == 0 || reportCount == 0) return;
            var rawDataOffset = (int)headerSize + 8;
            if ((long)rawDataOffset + (long)reportSize * reportCount > size) return;

            if (TryReadRawTouchContact(header.Device, bufferPtr + rawDataOffset, reportSize, reportCount, out var isTouching))
            {
                var wasTouching = _rawTouchActive;
                _rawTouchActive = isTouching;
                if (!wasTouching && isTouching && Stopwatch.GetElapsedTime(_openedAtTick).TotalMilliseconds >= RawTouchOpenGraceMs)
                    ScheduleRawTouchDismissCheck(Stopwatch.GetTimestamp());
            }
            else if (Stopwatch.GetElapsedTime(_openedAtTick).TotalMilliseconds >= RawTouchOpenGraceMs)
            {
                ScheduleRawTouchDismissCheck(Stopwatch.GetTimestamp());
            }
        }
    }

    private unsafe bool TryReadRawTouchContact(nint device, byte* reports, uint reportSize, uint reportCount, out bool isTouching)
    {
        isTouching = false;
        var preparsed = GetHidPreparsedData(device);
        if (preparsed is null || preparsed.Length == 0) return false;

        fixed (byte* preparsedPtr = preparsed)
        {
            Span<ushort> usages = stackalloc ushort[32];
            fixed (ushort* usagesPtr = usages)
            {
                var parsedAny = false;
                for (uint i = 0; i < reportCount; i++)
                {
                    var reportPtr = (nint)(reports + i * reportSize);
                    uint usageCount = (uint)usages.Length;
                    var usageStatus = HidP_GetUsages(0, HidUsagePageDigitizer, 0, (nint)usagesPtr, ref usageCount,
                        (nint)preparsedPtr, reportPtr, reportSize);
                    if (usageStatus == HidpStatusSuccess)
                    {
                        parsedAny = true;
                        for (uint u = 0; u < usageCount; u++)
                        {
                            if (usagesPtr[u] == HidUsageTipSwitch)
                            {
                                isTouching = true;
                                return true;
                            }
                        }
                    }

                    if (HidP_GetUsageValue(0, HidUsagePageDigitizer, 0, HidUsageContactCount, out var contactCount,
                        (nint)preparsedPtr, reportPtr, reportSize) == HidpStatusSuccess)
                    {
                        parsedAny = true;
                        if (contactCount > 0)
                        {
                            isTouching = true;
                            return true;
                        }
                    }
                }
                return parsedAny;
            }
        }
    }

    private byte[]? GetHidPreparsedData(nint device)
    {
        if (device == 0) return null;
        _hidPreparsedCache ??= new Dictionary<nint, byte[]>(2);
        if (_hidPreparsedCache.TryGetValue(device, out var cached)) return cached;

        uint size = 0;
        if (GetRawInputDeviceInfo(device, RidiPreparsedData, 0, ref size) != 0 || size == 0 || size > 65536)
            return null;
        var data = new byte[size];
        unsafe
        {
            fixed (byte* ptr = data)
            {
                if (GetRawInputDeviceInfo(device, RidiPreparsedData, (nint)ptr, ref size) == uint.MaxValue)
                    return null;
            }
        }
        _hidPreparsedCache[device] = data;
        return data;
    }

    private void ScheduleRawTouchDismissCheck(long tapTick)
    {
        if (_state != MenuState.Showing || _window is not { } window) return;
        if (_menuPointerDown) return;
        if (_lastMenuPointerTick != 0
            && Math.Abs(Stopwatch.GetElapsedTime(_lastMenuPointerTick, tapTick).TotalMilliseconds) <= MenuPointerMatchWindowMs)
            return;
        if (_pendingTouchDismissTimer is not null) return;

        var timer = window.DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(RawTouchVerifyDelayMs);
        timer.IsRepeating = false;
        timer.Tick += (sender, _) =>
        {
            if (ReferenceEquals(_pendingTouchDismissTimer, sender))
                _pendingTouchDismissTimer = null;
            if (_state != MenuState.Showing || _menuPointerDown) return;
            if (_lastMenuPointerTick != 0
                && Stopwatch.GetElapsedTime(tapTick, _lastMenuPointerTick).TotalMilliseconds >= -MenuPointerMatchWindowMs)
                return;
            Dismiss();
        };
        _pendingTouchDismissTimer = timer;
        timer.Start();
    }

    private void StopPendingTouchDismiss()
    {
        if (_pendingTouchDismissTimer is not { } timer) return;
        _pendingTouchDismissTimer = null;
        timer.Stop();
    }

    private void StopMotion()
    {
        if (_motionTimer is not { } timer) return;
        _motionTimer = null;
        timer.Stop();
    }

    private void StartMotion(bool opening)
    {
        StopMotion();
        if (_window is not { } window || _handle == 0) return;
        EnsureLayeredStyle();
        var startTick = Stopwatch.GetTimestamp();
        var durationMs = opening ? OpenDurationMs : CloseDurationMs;
        var travel = (int)Math.Round((opening ? OpenTravelDips : CloseTravelDips) * _scale);
        var signedTravel = _opensUpward ? travel : -travel;
        var fromAlpha = opening ? (byte)0 : _currentAlpha;
        var fromY = opening ? _targetBounds.Y + signedTravel : _currentY;

        var timer = window.DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(10);
        timer.IsRepeating = true;
        timer.Tick += (sender, _) =>
        {
            if (!ReferenceEquals(_motionTimer, sender) || _window is null || _handle == 0)
            {
                sender.Stop();
                return;
            }
            var t = Math.Clamp(Stopwatch.GetElapsedTime(startTick).TotalMilliseconds / durationMs, 0, 1);
            if (opening)
            {
                var eased = 1 - Math.Pow(1 - t, 3);
                var startY = _targetBounds.Y + signedTravel;
                SetWindowAlpha((byte)Math.Clamp(Math.Round(eased * 255), 0, 255));
                MoveWindowY((int)Math.Round(startY + (_targetBounds.Y - startY) * eased));
                if (t >= 1)
                {
                    StopMotion();
                    SetWindowAlpha(255);
                    MoveWindowY(_targetBounds.Y);
                }
            }
            else
            {
                var eased = t * t;
                var toY = _targetBounds.Y + signedTravel;
                SetWindowAlpha((byte)Math.Clamp(Math.Round(fromAlpha * (1 - eased)), 0, 255));
                MoveWindowY((int)Math.Round(fromY + (toY - fromY) * eased));
                if (t >= 1)
                {
                    StopMotion();
                    _state = MenuState.Hidden;
                    try
                    {
                        _window.AppWindow.Hide();
                        _window.Content = null;
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                    SetWindowAlpha(255);
                    ScheduleIdleRelease();
                }
            }
        };
        _motionTimer = timer;
        timer.Start();
    }

    private nint OnMouseInput(int code, nuint message, nint data)
    {
        try
        {
            if (code == 0 && message is LeftButtonDown or RightButtonDown or MiddleButtonDown or ExtraButtonDown
                && _window is { } window && _handle != 0 && GetWindowRect(_handle, out var bounds))
            {
                // The native hook structure begins with the screen point. Forward every click to Windows.
                var point = Marshal.PtrToStructure<CursorPoint>(data);
                if (point.X < bounds.Left || point.X >= bounds.Right || point.Y < bounds.Top || point.Y >= bounds.Bottom)
                {
                    var menu = window.Content;
                    window.DispatcherQueue.TryEnqueue(() =>
                    {
                        if (ReferenceEquals(window.Content, menu)) Dismiss();
                    });
                }
            }
        }
        catch (Exception error)
        {
            CrashGuard.Record(error, "TrayContextMenu.OnMouseInput");
        }
        return CallNextHookEx(0, code, message, data);
    }

    private Window CreateWindow()
    {
        var window = new Window();
        window.AppWindow.IsShownInSwitchers = false;
        var presenter = OverlappedPresenter.Create();
        presenter.SetBorderAndTitleBar(false, false);
        presenter.IsResizable = false;
        presenter.IsMinimizable = false;
        presenter.IsMaximizable = false;
        presenter.IsAlwaysOnTop = true;
        window.AppWindow.SetPresenter(presenter);

        // The menu region already rounds the corners. System rounding adds a shadow outside that region.
        var corner = DoNotRound;
        _handle = WinRT.Interop.WindowNative.GetWindowHandle(window);
        _ = DwmSetWindowAttribute(_handle,
            CornerPreferenceAttribute, in corner, sizeof(int));
        RemoveNativeFrame();
        window.AppWindow.Closing += (_, args) =>
        {
            if (_releasingWindow) return;
            // Intercept Alt+F4 / external WM_CLOSE so the menu dismisses cleanly instead of destroying _window.
            args.Cancel = true;
            Dismiss(immediate: true);
        };
        window.Closed += (_, _) =>
        {
            if (!ReferenceEquals(_window, window)) return;
            CancelIdleRelease();
            StopMotion();
            UnhookOutsideClicks();
            DetachMenuSubclass();
            _state = MenuState.Hidden;
            _window = null;
            _handle = 0;
            _material = null;
        };
        window.Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                if (_touchMode && Stopwatch.GetElapsedTime(_openedAtTick).TotalMilliseconds < TouchActivationGraceMs)
                    return;
                Dismiss();
            }
        };
        return window;
    }

    private void RemoveNativeFrame()
    {
        var style = GetWindowLong(_handle, WindowStyleIndex);
        if ((style & FrameStyles) != 0)
        {
            _ = SetWindowLong(_handle, WindowStyleIndex, style & ~FrameStyles);
            _ = SetWindowPos(_handle, 0, 0, 0, 0, 0, RefreshFrame);
        }
        var borderColor = NoBorderColor;
        _ = DwmSetWindowAttribute(_handle, BorderColorAttribute, in borderColor, sizeof(int));
        var nonClient = DisableNonClientRendering;
        _ = DwmSetWindowAttribute(_handle, NonClientRenderingPolicy, in nonClient, sizeof(int));
    }

    private void ClipWindowEdge()
    {
        CursorPoint clientOrigin = default;
        if (!GetWindowRect(_handle, out var bounds) || !GetClientRect(_handle, out var client)
            || !ClientToScreen(_handle, ref clientOrigin)) return;
        var scale = Math.Max(96u, GetDpiForWindow(_handle)) / 96.0;
        var inset = (int)Math.Ceiling(2 * scale);
        var diameter = (int)Math.Round(14 * scale);
        if (client.Right <= 2 * inset || client.Bottom <= 2 * inset) return;

        // The region uses window coordinates. Inset from the client edges, where WinUI draws the menu.
        var left = clientOrigin.X - bounds.Left;
        var top = clientOrigin.Y - bounds.Top;
        // The GDI rounded region omits one pixel at its right and bottom endpoints.
        var region = CreateRoundRectRgn(left + inset, top + inset, left + client.Right - inset + 1,
            top + client.Bottom - inset + 1, diameter, diameter);
        if (region != 0 && SetWindowRgn(_handle, region, true) == 0)
            _ = DeleteObject(region);
    }

    private static (RectInt32 Bounds, double Scale, bool OpensUpward) MeasurePlacement(
        Window window, FrameworkElement menu, PointInt32 cursor, bool moveToDisplay, bool applyPosition, bool touchInput = false)
    {
        var display = DisplayArea.GetFromPoint(cursor, DisplayAreaFallback.Nearest) ?? DisplayArea.Primary;
        var area = display is not null ? display.WorkArea : new RectInt32(0, 0, 1920, 1080);
        var appWindow = window.AppWindow;
        // Move the hidden window first so its DPI matches the cursor's monitor.
        if (moveToDisplay) appWindow.Move(cursor);
        var scale = menu.XamlRoot?.RasterizationScale is > 0 and var xamlScale
            ? xamlScale
            : Math.Max(96u, GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(window))) / 96.0;
        var availableWidth = Math.Min(MaximumWidth, area.Width / scale);
        menu.MinWidth = Math.Min(MinimumWidth, availableWidth);
        menu.Measure(new Windows.Foundation.Size(availableWidth, double.PositiveInfinity));
        var width = (int)Math.Ceiling(menu.DesiredSize.Width * scale);
        var height = (int)Math.Ceiling(menu.DesiredSize.Height * scale);
        var gap = (int)Math.Ceiling((touchInput ? TouchScreenGap : ScreenGap) * scale);
        var clientSize = new SizeInt32(Math.Min(width, area.Width), Math.Min(height, area.Height));
        var currentClient = appWindow.ClientSize;
        if (currentClient.Width != clientSize.Width || currentClient.Height != clientSize.Height)
            appWindow.ResizeClient(clientSize);
        var size = appWindow.Size;
        var placement = MenuBounds(area, cursor, size.Width, size.Height, gap);
        if (applyPosition)
        {
            if (placement.Width != size.Width || placement.Height != size.Height)
                appWindow.MoveAndResize(placement);
            else
                appWindow.Move(new PointInt32(placement.X, placement.Y));
        }
        else if (placement.Width != size.Width || placement.Height != size.Height)
        {
            appWindow.Resize(new SizeInt32(placement.Width, placement.Height));
        }
        return (placement, scale, placement.Y < cursor.Y);
    }

    internal static RectInt32 MenuBounds(RectInt32 area, PointInt32 cursor, int width, int height, int gap)
    {
        width = Math.Clamp(width, 1, area.Width);
        height = Math.Clamp(height, 1, area.Height);
        var right = area.X + area.Width;
        var bottom = area.Y + area.Height;
        var x = cursor.X < area.X ? area.X + gap : Math.Min(cursor.X + gap, right - gap) - width;
        var below = Math.Max(cursor.Y, area.Y) + gap;
        var y = below + height <= bottom ? below : Math.Min(cursor.Y, bottom) - height - gap;
        return new RectInt32(Math.Clamp(x, area.X, right - width), Math.Clamp(y, area.Y, bottom - height), width, height);
    }

    private static string? FormatShortcut(LockShortcut? shortcut) =>
        shortcut is null ? null : string.Join("+", shortcut.KeyParts);

    private Button Item(string title, string glyph, Action action, string? shortcut = null, bool dismissImmediately = false, bool touchInput = false) =>
        Item(title, WindowsIcons.Create(glyph), action, shortcut, dismissImmediately, touchInput);

    private Button Item(string title, UIElement icon, Action action, string? shortcut = null, bool dismissImmediately = false, bool touchInput = false)
    {
        var content = new Grid { ColumnSpacing = touchInput ? 12 : 10 };
        content.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        content.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        content.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        AutomationProperties.SetAccessibilityView(icon, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        content.Children.Add(icon);
        var label = new TextBlock
        {
            Text = title,
            FontSize = touchInput ? 15 : 14,
            TextWrapping = TextWrapping.NoWrap,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Grid.SetColumn(label, 1);
        content.Children.Add(label);
        if (!string.IsNullOrEmpty(shortcut))
        {
            var hint = new TextBlock
            {
                Text = shortcut,
                FontSize = 12,
                TextWrapping = TextWrapping.NoWrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(16, 0, 0, 0),
                Opacity = 0.65,
            };
            Grid.SetColumn(hint, 2);
            content.Children.Add(hint);
        }
        var item = new Button
        {
            Content = content,
            MinHeight = touchInput ? 44 : 36,
            Padding = touchInput ? new Thickness(12, 9, 12, 9) : new Thickness(10, 6, 10, 6),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            BorderThickness = new Thickness(0),
            CornerRadius = new CornerRadius(touchInput ? 6 : 4),
        };
        if (Application.Current.Resources.TryGetValue("SubtleButtonStyle", out var resource) && resource is Style style)
            item.Style = style;
        AutomationProperties.SetName(item, title);
        if (!string.IsNullOrEmpty(shortcut))
            AutomationProperties.SetAcceleratorKey(item, shortcut);
        item.Click += (_, _) =>
        {
            Dismiss(immediate: dismissImmediately);
            action();
        };
        return item;
    }

    private static void SetSolidBackground(Panel menu)
    {
        var color = new AccessibilitySettings().HighContrast
            ? SystemMotion.BackgroundColor
            : menu.ActualTheme == ElementTheme.Dark ? Microsoft.UI.ColorHelper.FromArgb(255, 38, 38, 38)
            : Microsoft.UI.ColorHelper.FromArgb(255, 250, 250, 250);
        menu.Background = new SolidColorBrush(color);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CursorPoint
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct InputMessageSource
    {
        public int DeviceType;
        public int OriginId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NotifyIconIdentifier
    {
        public uint Size;
        public nint Window;
        public uint IconId;
        public Guid GuidItem;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RawInputDevice
    {
        public ushort UsagePage;
        public ushort Usage;
        public uint Flags;
        public nint Target;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RawInputHeader
    {
        public uint Type;
        public uint Size;
        public nint Device;
        public nuint WParam;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint MouseHook(int code, nuint message, nint data);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint TraySubclassCallback(nint hwnd, uint message, nuint wparam, nint lparam, nuint id, nuint data);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void WinEventCallback(nint hook, uint eventType, nint hwnd, int idObject, int idChild, uint eventThread, uint eventTime);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out CursorPoint point);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint window);

    [LibraryImport("user32.dll", EntryPoint = "GetWindowLongW")]
    private static partial int GetWindowLong(nint window, int index);

    [LibraryImport("user32.dll", EntryPoint = "SetWindowLongW")]
    private static partial int SetWindowLong(nint window, int index, int value);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(nint window, nint insertAfter, int x, int y, int width, int height, uint flags);

    [LibraryImport("gdi32.dll")]
    private static partial nint CreateRoundRectRgn(int left, int top, int right, int bottom, int width, int height);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(nint handle);

    [LibraryImport("user32.dll")]
    private static partial int SetWindowRgn(nint window, nint region, [MarshalAs(UnmanagedType.Bool)] bool redraw);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint window, out WindowRect rectangle);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetClientRect(nint window, out WindowRect rectangle);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ClientToScreen(nint window, ref CursorPoint point);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);

    [LibraryImport("user32.dll", EntryPoint = "SetWindowsHookExW")]
    private static partial nint SetWindowsHookEx(int type, nint callback, nint module, uint thread);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWindowsHookEx(nint hook);

    [LibraryImport("user32.dll")]
    private static partial nint CallNextHookEx(nint hook, int code, nuint message, nint data);

    [LibraryImport("user32.dll")]
    private static partial nint GetMessageExtraInfo();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCurrentInputMessageSource(out InputMessageSource source);

    [LibraryImport("user32.dll")]
    private static partial short GetAsyncKeyState(int virtualKey);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint window);

    [LibraryImport("user32.dll", EntryPoint = "FindWindowW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint FindWindow(string? className, string? windowName);

    [LibraryImport("user32.dll", EntryPoint = "FindWindowExW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint FindWindowEx(nint parent, nint childAfter, string? className, string? windowName);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint window);

    [LibraryImport("user32.dll")]
    private static partial nint SetWinEventHook(uint eventMin, uint eventMax, nint module, nint callback,
        uint processId, uint threadId, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWinEvent(nint hook);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RegisterRawInputDevices(nint devices, uint numDevices, uint size);

    [LibraryImport("user32.dll")]
    private static partial uint GetRawInputData(nint rawInput, uint command, nint data, ref uint size, uint headerSize);

    [LibraryImport("user32.dll", EntryPoint = "GetRawInputDeviceInfoW")]
    private static partial uint GetRawInputDeviceInfo(nint device, uint command, nint data, ref uint size);

    [LibraryImport("hid.dll")]
    private static partial int HidP_GetUsages(int reportType, ushort usagePage, ushort linkCollection,
        nint usageList, ref uint usageLength, nint preparsedData, nint report, uint reportLength);

    [LibraryImport("hid.dll")]
    private static partial int HidP_GetUsageValue(int reportType, ushort usagePage, ushort linkCollection,
        ushort usage, out uint usageValue, nint preparsedData, nint report, uint reportLength);

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint window, out uint processId);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentProcessId();

    [LibraryImport("shell32.dll")]
    private static partial int Shell_NotifyIconGetRect(in NotifyIconIdentifier identifier, out WindowRect rect);

    [DllImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowSubclass(nint hwnd, TraySubclassCallback callback, nuint id, nuint data);

    [DllImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RemoveWindowSubclass(nint hwnd, TraySubclassCallback callback, nuint id);

    [LibraryImport("comctl32.dll")]
    private static partial nint DefSubclassProc(nint hwnd, uint message, nuint wparam, nint lparam);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW")]
    private static partial nint GetModuleHandle(nint moduleName);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetLayeredWindowAttributes(nint window, uint key, byte alpha, uint flags);

    [LibraryImport("dwmapi.dll")]
    private static partial int DwmSetWindowAttribute(nint window, int attribute, in int value, int size);
}
