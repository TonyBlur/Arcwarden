using System.Runtime.InteropServices;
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
    private const int MinimumWidth = 216;
    private const int MaximumWidth = 320;
    private const int ScreenGap = 4;
    private const int CornerPreferenceAttribute = 33;
    private const int BorderColorAttribute = 34;
    private const int NoBorderColor = unchecked((int)0xFFFFFFFE);
    private const int DoNotRound = 1;
    private const int NonClientRenderingPolicy = 2;
    private const int DisableNonClientRendering = 1;
    private const int WindowStyleIndex = -16;
    private const int FrameStyles = 0x00C40000; // WS_BORDER | WS_DLGFRAME | WS_THICKFRAME
    private const uint RefreshFrame = 0x0037; // FRAMECHANGED, NOACTIVATE, NOMOVE, NOSIZE, NOZORDER
    private const int LowLevelMouse = 14;
    private const nuint LeftButtonDown = 0x0201;
    private const nuint RightButtonDown = 0x0204;
    private const nuint MiddleButtonDown = 0x0207;
    private const nuint ExtraButtonDown = 0x020B;
    private Window? _window;
    private nint _handle;
    private nint _outsideClickHook;
    private MouseHook? _mouseHook;
    private bool _showing;
    private Material? _material;

    public void Show(Preferences preferences, Action open, bool unlocked, Action vaultAction, Action exit)
    {
        if (GetCursorPos(out var point))
            ShowAt(new PointInt32(point.X, point.Y), preferences, open, unlocked, vaultAction, exit);
    }

    internal void ShowAt(PointInt32 cursor, Preferences preferences, Action open, bool unlocked, Action vaultAction, Action exit)
    {
        if (_showing) return;
        var window = _window ??= CreateWindow();
        var appWindow = window.AppWindow;
        var t = new UiText(preferences.Language);
        var menu = new StackPanel
        {
            RequestedTheme = preferences.Theme,
            Padding = new Thickness(8),
            Spacing = 2,
            TabFocusNavigation = KeyboardNavigationMode.Cycle,
            KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden,
        };
        AutomationProperties.SetName(menu, t.Get("Tray.TrayMenu"));
        menu.AddHandler(UIElement.PointerWheelChangedEvent,
            new PointerEventHandler((_, args) => args.Handled = true), handledEventsToo: true);
        Button[] commands =
        [
            Item(t.Get("Tray.OpenArcwarden"), "\uE8A7", open),
            Item(unlocked ? t.Get("Settings.LockVault") : t.Get("Unlock.UnlockVault"),
                unlocked ? "\uE72E" : "\uE785", vaultAction),
            Item(t.Get("Tray.ExitArcwarden"), "\uF3B1", exit),
        ];
        menu.Children.Add(commands[0]);
        menu.Children.Add(commands[1]);
        menu.Children.Add(new MenuFlyoutSeparator { IsHitTestVisible = false, IsTabStop = false, Margin = new Thickness(6, 0, 6, 0) });
        menu.Children.Add(commands[2]);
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
            PositionAtCursor(window, menu, cursor, moveToDisplay: false);
            ClipWindowEdge();
            commands[0].Focus(FocusState.Pointer);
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

        window.Title = t.Get("Tray.ArcwardenTrayMenu");
        window.Content = menu;
        PositionAtCursor(window, menu, cursor, moveToDisplay: true);
        RemoveNativeFrame();
        ClipWindowEdge();
        _showing = true;
        // Keep light dismissal working when the shell cannot give this window foreground focus.
        _mouseHook ??= OnMouseInput;
        _outsideClickHook = SetWindowsHookEx(LowLevelMouse, Marshal.GetFunctionPointerForDelegate(_mouseHook),
            GetModuleHandle(0), 0);
        window.Activate();
        _ = SetForegroundWindow(_handle);
    }

    public void Dismiss()
    {
        if (!_showing || _window is null) return;
        _showing = false;
        if (_outsideClickHook != 0)
        {
            _ = UnhookWindowsHookEx(_outsideClickHook);
            _outsideClickHook = 0;
        }
        _window.AppWindow.Hide();
    }

    public void Dispose()
    {
        Dismiss();
        var window = _window;
        _window = null;
        _handle = 0;
        window?.Close();
    }

    private nint OnMouseInput(int code, nuint message, nint data)
    {
        if (code == 0 && message is LeftButtonDown or RightButtonDown or MiddleButtonDown or ExtraButtonDown
            && _window is { } window && GetWindowRect(_handle, out var bounds))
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
            if (args.WindowActivationState == WindowActivationState.Deactivated) Dismiss();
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

    private static void PositionAtCursor(Window window, FrameworkElement menu, PointInt32 cursor, bool moveToDisplay)
    {
        var area = DisplayArea.GetFromPoint(cursor, DisplayAreaFallback.Nearest).WorkArea;
        var appWindow = window.AppWindow;
        // Move the hidden window first so its DPI matches the cursor's monitor.
        if (moveToDisplay) appWindow.Move(cursor);
        var scale = Math.Max(96u, GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(window))) / 96.0;
        var availableWidth = Math.Min(MaximumWidth, area.Width / scale);
        menu.MinWidth = Math.Min(MinimumWidth, availableWidth);
        menu.Measure(new Windows.Foundation.Size(availableWidth, double.PositiveInfinity));
        var width = (int)Math.Ceiling(menu.DesiredSize.Width * scale);
        var height = (int)Math.Ceiling(menu.DesiredSize.Height * scale);
        var gap = (int)Math.Ceiling(ScreenGap * scale);
        var clientSize = new SizeInt32(Math.Min(width, area.Width), Math.Min(height, area.Height));
        var currentClient = appWindow.ClientSize;
        if (currentClient.Width != clientSize.Width || currentClient.Height != clientSize.Height)
            appWindow.ResizeClient(clientSize);
        var size = appWindow.Size;
        var placement = MenuBounds(area, cursor, size.Width, size.Height, gap);
        if (placement.Width != size.Width || placement.Height != size.Height)
            appWindow.MoveAndResize(placement);
        else
            appWindow.Move(new PointInt32(placement.X, placement.Y));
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

    private Button Item(string title, string glyph, Action action)
    {
        var content = new Grid { ColumnSpacing = 10 };
        content.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        content.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var icon = WindowsIcons.Create(glyph);
        AutomationProperties.SetAccessibilityView(icon, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        content.Children.Add(icon);
        var label = new TextBlock { Text = title, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
        Grid.SetColumn(label, 1);
        content.Children.Add(label);
        var item = new Button
        {
            Content = content,
            MinHeight = 34,
            Padding = new Thickness(10, 5, 10, 5),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Left,
            BorderThickness = new Thickness(0),
            CornerRadius = new CornerRadius(4),
        };
        if (Application.Current.Resources.TryGetValue("SubtleButtonStyle", out var resource) && resource is Style style)
            item.Style = style;
        AutomationProperties.SetName(item, title);
        item.Click += (_, _) =>
        {
            Dismiss();
            action();
        };
        return item;
    }

    private static void SetSolidBackground(Panel menu)
    {
        var color = new AccessibilitySettings().HighContrast
            ? new UISettings().GetColorValue(UIColorType.Background)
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

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW")]
    private static partial nint GetModuleHandle(nint moduleName);

    [LibraryImport("dwmapi.dll")]
    private static partial int DwmSetWindowAttribute(nint window, int attribute, in int value, int size);
}
