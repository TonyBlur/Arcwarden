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
    private const uint PenOrTouchSignatureMask = 0xFFFFFF00;
    private const uint PenOrTouchSignature = 0xFF515700;
    private const int SystemMetricConvertibleSlateMode = 0x2003;
    private const int SystemMetricMaximumTouches = 95;
    private const int CornerPreferenceAttribute = 33;
    private const int BorderColorAttribute = 34;
    private const int NoBorderColor = unchecked((int)0xFFFFFFFE);
    private const int DoNotRound = 1;
    private const int NonClientRenderingPolicy = 2;
    private const int DisableNonClientRendering = 1;
    private const int WindowStyleIndex = -16;
    private const int ExtendedStyleIndex = -20;
    private const int LayeredStyle = 0x00080000;
    private const uint LayeredAlpha = 0x02;
    private const int FrameStyles = 0x00C40000; // WS_BORDER | WS_DLGFRAME | WS_THICKFRAME
    private const uint RefreshFrame = 0x0037; // FRAMECHANGED, NOACTIVATE, NOMOVE, NOSIZE, NOZORDER
    private const uint MoveNoActivate = 0x0015; // NOSIZE, NOZORDER, NOACTIVATE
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
    private nint _handle;
    private nint _outsideClickHook;
    private MouseHook? _mouseHook;
    private MenuState _state;
    private DispatcherQueueTimer? _motionTimer;
    private RectInt32 _targetBounds;
    private double _scale = 1;
    private bool _opensUpward = true;
    private bool _touchMode;
    private long _openedAtTick;
    private byte _currentAlpha = 255;
    private int _currentY;
    private Material? _material;

    public void Show(Preferences preferences, Action open, bool unlocked, Action vaultAction, Action exit,
        Action? openCommandPalette = null)
    {
        if (GetCursorPos(out var point))
            ShowAt(new PointInt32(point.X, point.Y), preferences, open, unlocked, vaultAction, exit, openCommandPalette,
                touchInput: IsTouchOrPenInput());
    }

    internal void ShowAt(PointInt32 cursor, Preferences preferences, Action open, bool unlocked, Action vaultAction, Action exit,
        Action? openCommandPalette = null, bool touchInput = false)
    {
        if (_state == MenuState.Showing) return;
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
        var commandList = new List<Button>(4);
        var openItem = Item(t.Get("Tray.OpenArcwarden"), "\uE8A7", open,
            FormatShortcut(preferences.EffectiveOpenWindowShortcut), touchInput: touchInput);
        commandList.Add(openItem);
        menu.Children.Add(openItem);
        if (preferences.CommandPaletteEnabled && openCommandPalette is not null)
        {
            var paletteItem = Item(t.Get("CommandPalette.Title"), "\uE945", openCommandPalette,
                FormatShortcut(preferences.EffectiveCommandPaletteShortcut), touchInput: touchInput);
            commandList.Add(paletteItem);
            menu.Children.Add(paletteItem);
        }
        var lockShortcut = FormatShortcut(preferences.EffectiveQuickLockShortcut);
        var vaultItem = Item(unlocked ? t.Get("Settings.LockVault") : t.Get("Unlock.UnlockVault"),
            unlocked ? "\uE72E" : "\uE785", vaultAction, lockShortcut, touchInput: touchInput);
        commandList.Add(vaultItem);
        menu.Children.Add(vaultItem);
        menu.Children.Add(new MenuFlyoutSeparator
        {
            IsHitTestVisible = false,
            IsTabStop = false,
            Margin = new Thickness(touchInput ? 8 : 6, touchInput ? 2 : 0, touchInput ? 8 : 6, touchInput ? 2 : 0),
        });
        var exitItem = Item(t.Get("Tray.ExitArcwarden"), WindowsIcons.CreateExit(), exit,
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
            // The menu separator and theme resources can change the desired size on first layout.
            menu.InvalidateMeasure();
            var layout = MeasurePlacement(window, menu, cursor, moveToDisplay: false, applyPosition: _motionTimer is null, touchInput: touchInput);
            _targetBounds = layout.Bounds;
            _scale = layout.Scale;
            _opensUpward = layout.OpensUpward;
            ClipWindowEdge();
            if (!touchInput) commands[0].Focus(FocusState.Pointer);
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
        UnhookOutsideClicks();
        // Keep light dismissal working when the shell cannot give this window foreground focus.
        _mouseHook ??= OnMouseInput;
        _outsideClickHook = SetWindowsHookEx(LowLevelMouse, Marshal.GetFunctionPointerForDelegate(_mouseHook),
            GetModuleHandle(0), 0);
        ForegroundWindowHelper.AllowForegroundActivation();
        window.Activate();
        _ = SetForegroundWindow(_handle);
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
            try { _window.AppWindow.Hide(); }
            catch (Exception error) when (error is InvalidOperationException or COMException) { }
            _window.Content = null;
            SetWindowAlpha(255);
            return;
        }
        if (_state == MenuState.Closing) return;
        _state = MenuState.Closing;
        StartMotion(opening: false);
    }

    public void Dispose()
    {
        Dismiss(immediate: true);
        var window = _window;
        _window = null;
        _handle = 0;
        window?.Close();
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
        if (_outsideClickHook == 0) return;
        _ = UnhookWindowsHookEx(_outsideClickHook);
        _outsideClickHook = 0;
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
                    try { _window.AppWindow.Hide(); }
                    catch (Exception error) when (error is InvalidOperationException or COMException) { }
                    _window.Content = null;
                    SetWindowAlpha(255);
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
        window.Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                if ((_touchMode || GetSystemMetrics(SystemMetricMaximumTouches) > 0)
                    && Stopwatch.GetElapsedTime(_openedAtTick).TotalMilliseconds < TouchActivationGraceMs)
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
        var area = DisplayArea.GetFromPoint(cursor, DisplayAreaFallback.Nearest).WorkArea;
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

    private static bool IsTouchOrPenInput()
    {
        var extra = (ulong)GetMessageExtraInfo();
        if ((extra & PenOrTouchSignatureMask) == PenOrTouchSignature) return true;
        return GetSystemMetrics(SystemMetricMaximumTouches) > 0
            && GetSystemMetrics(SystemMetricConvertibleSlateMode) == 0;
    }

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

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint MouseHook(int code, nuint message, nint data);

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
    private static partial int GetSystemMetrics(int index);

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW")]
    private static partial nint GetModuleHandle(nint moduleName);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetLayeredWindowAttributes(nint window, uint key, byte alpha, uint flags);

    [LibraryImport("dwmapi.dll")]
    private static partial int DwmSetWindowAttribute(nint window, int attribute, in int value, int size);
}
