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

namespace Bytewarden;

internal sealed partial class TrayContextMenu : IDisposable
{
    private const int Width = 220;
    private const int Height = 124;
    private const int CornerPreferenceAttribute = 33;
    private const int BorderColorAttribute = 34;
    private const int NoBorderColor = unchecked((int)0xFFFFFFFE);
    private const int SmallRoundedCorners = 3;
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
        if (_showing || !GetCursorPos(out var point)) return;

        var window = _window ??= CreateWindow();
        var appWindow = window.AppWindow;
        var t = new UiText(preferences.Language);
        var menu = new StackPanel
        {
            RequestedTheme = preferences.Theme,
            Padding = new Thickness(4, 5, 4, 5),
            TabFocusNavigation = KeyboardNavigationMode.Cycle,
            KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden,
        };
        AutomationProperties.SetName(menu, t.Choose("托盘菜单", "Tray menu"));
        menu.AddHandler(UIElement.PointerWheelChangedEvent,
            new PointerEventHandler((_, args) => args.Handled = true), handledEventsToo: true);
        menu.Children.Add(Item(t.Choose("打开 Bytewarden", "Open Bytewarden"), "\uE8A7", open));
        menu.Children.Add(Item(unlocked ? t.Choose("锁定密码库", "Lock vault") : t.Choose("解锁密码库", "Unlock vault"),
            unlocked ? "\uE72E" : "\uE785", vaultAction));
        menu.Children.Add(Item(t.Choose("退出 Bytewarden", "Exit Bytewarden"), "\uF3B1", exit));
        menu.KeyDown += (_, args) =>
        {
            var count = menu.Children.Count;
            var focused = FocusManager.GetFocusedElement(menu.XamlRoot) as UIElement;
            var current = focused is null ? -1 : menu.Children.IndexOf(focused);
            var target = args.Key switch
            {
                VirtualKey.Up => current <= 0 ? count - 1 : current - 1,
                VirtualKey.Down => (current + 1) % count,
                VirtualKey.Home => 0,
                VirtualKey.End => count - 1,
                _ => -1,
            };
            if (target < 0) return;
            ((Button)menu.Children[target]).Focus(FocusState.Keyboard);
            args.Handled = true;
        };

        var escape = new KeyboardAccelerator { Key = VirtualKey.Escape };
        escape.Invoked += (_, args) =>
        {
            args.Handled = true;
            Dismiss();
        };
        menu.KeyboardAccelerators.Add(escape);
        menu.Loaded += (_, _) => ((Button)menu.Children[0]).Focus(FocusState.Programmatic);

        if (_material != preferences.Material)
        {
            window.SystemBackdrop = preferences.CreateBackdrop();
            _material = preferences.Material;
        }
        if (preferences.Material == Material.Solid)
        {
            menu.ActualThemeChanged += (_, _) => SetSolidBackground(menu);
            SetSolidBackground(menu);
        }

        window.Title = t.Choose("Bytewarden 托盘菜单", "Bytewarden tray menu");
        window.Content = menu;
        PositionAtCursor(window, new PointInt32(point.X, point.Y));
        _showing = true;
        // Keep light dismissal working when the shell cannot give this window foreground focus.
        _mouseHook ??= OnMouseInput;
        _outsideClickHook = SetWindowsHookEx(LowLevelMouse, Marshal.GetFunctionPointerForDelegate(_mouseHook),
            GetModuleHandle(0), 0);
        window.Activate();
        RemoveNativeFrame();
        ClipWindowEdge();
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
                window.DispatcherQueue.TryEnqueue(Dismiss);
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

        var corner = SmallRoundedCorners;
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
        if (!GetWindowRect(_handle, out var bounds)) return;
        var scale = Math.Max(96u, GetDpiForWindow(_handle)) / 96.0;
        var inset = (int)Math.Ceiling(2 * scale);
        var diameter = (int)Math.Round(14 * scale);
        // WinUI's compositor leaves a thin bright outline on some Windows builds.
        var region = CreateRoundRectRgn(inset, inset, bounds.Right - bounds.Left - inset,
            bounds.Bottom - bounds.Top - inset, diameter, diameter);
        if (region != 0 && SetWindowRgn(_handle, region, true) == 0)
            _ = DeleteObject(region);
    }

    private static void PositionAtCursor(Window window, PointInt32 cursor)
    {
        var area = DisplayArea.GetFromPoint(cursor, DisplayAreaFallback.Nearest).WorkArea;
        var appWindow = window.AppWindow;
        // Move the hidden window first so its DPI matches the cursor's monitor.
        appWindow.Move(cursor);
        var scale = Math.Max(96u, GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(window))) / 96.0;
        var width = Math.Min((int)Math.Ceiling(Width * scale), area.Width);
        var height = Math.Min((int)Math.Ceiling(Height * scale), area.Height);
        var x = Math.Clamp(cursor.X - width + 8, area.X, area.X + area.Width - width);
        var y = Math.Clamp(cursor.Y - height, area.Y, area.Y + area.Height - height);
        if (cursor.Y - height < area.Y)
            y = Math.Clamp(cursor.Y, area.Y, area.Y + area.Height - height);
        appWindow.MoveAndResize(new RectInt32(x, y, width, height));
    }

    private Button Item(string title, string glyph, Action action)
    {
        var content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        content.Children.Add(new FontIcon
        {
            Glyph = glyph, FontSize = 16, FontFamily = new FontFamily("Segoe Fluent Icons"),
            VerticalAlignment = VerticalAlignment.Center,
        });
        content.Children.Add(new TextBlock { Text = title, VerticalAlignment = VerticalAlignment.Center });
        var item = new Button
        {
            Content = content,
            Height = 38,
            Padding = new Thickness(10, 0, 10, 0),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Left,
            Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent),
            BorderThickness = new Thickness(0),
            CornerRadius = new CornerRadius(4),
        };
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
