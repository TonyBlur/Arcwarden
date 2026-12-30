using System.Runtime.InteropServices;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.System;

namespace Arcwarden;

internal static partial class LockShortcutDialog
{
    private const int ProbeHotkeyId = 0x4261;
    private const uint NoRepeat = 0x4000;

    public static async Task<(bool Accepted, LockShortcut? Shortcut)> PromptAsync(Window window, UiText text, LockShortcut? current,
        string? title = null, LockShortcut? defaultShortcut = null, LockShortcut?[]? otherShortcuts = null)
    {
        if (window.Content is not FrameworkElement root || root.XamlRoot is null) return (false, null);
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);

        var result = current;
        var keycapPanel = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var captureSurface = new Border
        {
            Child = keycapPanel,
            MinHeight = 92,
            Padding = new Thickness(20, 18, 20, 18),
            CornerRadius = new CornerRadius(UiStyle.Radius),
            BorderThickness = new Thickness(1),
            IsTabStop = true,
            UseSystemFocusVisuals = true,
        };
        if (Application.Current.Resources.TryGetValue("CardBackgroundFillColorSecondaryBrush", out var bg) && bg is Brush bgBrush)
            captureSurface.Background = bgBrush;
        if (Application.Current.Resources.TryGetValue("CardStrokeColorDefaultBrush", out var border) && border is Brush borderBrush)
            captureSurface.BorderBrush = borderBrush;
        AutomationProperties.SetName(captureSurface, title ?? text.Get("Settings.QuickLockVault"));

        var conflictBar = new InfoBar
        {
            IsOpen = false,
            IsClosable = false,
            Severity = InfoBarSeverity.Warning,
        };

        var dialog = new ContentDialog
        {
            XamlRoot = root.XamlRoot,
            RequestedTheme = root.RequestedTheme,
            PrimaryButtonText = text.Get("Common.Save"),
            CloseButtonText = text.Get("Common.Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };

        string? DetectConflict(LockShortcut? candidate)
        {
            if (candidate is null) return null;
            if (otherShortcuts is not null && otherShortcuts.Any(other => other is not null && candidate == other))
                return text.Get("Shortcuts.ConflictArcwarden");
            if (IsReservedSystemShortcut(candidate))
                return text.Get("Shortcuts.ConflictSystem");
            if (candidate != current && hwnd != 0)
            {
                if (RegisterHotKey(hwnd, ProbeHotkeyId, candidate.Modifiers | NoRepeat, candidate.Key))
                    _ = UnregisterHotKey(hwnd, ProbeHotkeyId);
                else
                    return text.Get("Shortcuts.ConflictInUse");
            }
            return null;
        }

        void RefreshKeycaps()
        {
            keycapPanel.Children.Clear();
            if (result is null)
            {
                var placeholder = new TextBlock
                {
                    Text = text.Get("Shortcuts.PressAKeyCombination"),
                    VerticalAlignment = VerticalAlignment.Center,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    Opacity = 0.65,
                };
                keycapPanel.Children.Add(placeholder);
            }
            else
            {
                foreach (var part in result.KeyParts)
                    keycapPanel.Children.Add(BuildNativeKeycap(part, large: true));
            }

            var conflict = DetectConflict(result);
            conflictBar.Message = conflict ?? "";
            conflictBar.Severity = InfoBarSeverity.Error;
            conflictBar.IsOpen = conflict is not null;
            dialog.IsPrimaryButtonEnabled = conflict is null;
        }

        RefreshKeycaps();

        Button MakeUtilityButton(string glyph, string label, Action onClick)
        {
            var stack = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            stack.Children.Add(WindowsIcons.Create(glyph, 13));
            stack.Children.Add(new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center });
            var btn = new Button
            {
                Content = stack,
                CornerRadius = new CornerRadius(UiStyle.Radius),
                Padding = new Thickness(10, 5, 10, 5),
            };
            if (Application.Current.Resources.TryGetValue("SubtleButtonStyle", out var styleObj) && styleObj is Style subtle)
                btn.Style = subtle;
            AutomationProperties.SetName(btn, label);
            btn.Click += (_, _) =>
            {
                onClick();
                captureSurface.Focus(FocusState.Programmatic);
            };
            return btn;
        }

        var utilityRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            HorizontalAlignment = HorizontalAlignment.Center,
        };
        if (defaultShortcut is not null)
            utilityRow.Children.Add(MakeUtilityButton(AppIcons.Refresh, text.Get("Shortcuts.ResetShortcut"), () =>
            {
                result = defaultShortcut;
                RefreshKeycaps();
            }));
        utilityRow.Children.Add(MakeUtilityButton(AppIcons.Dismiss, text.Get("Shortcuts.ClearShortcut"), () =>
        {
            result = null;
            RefreshKeycaps();
        }));

        var hint = new TextBlock
        {
            Text = text.Get("Shortcuts.PowerToysHint"),
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.8,
        };

        var body = new StackPanel { Spacing = 14 };
        body.Children.Add(hint);
        body.Children.Add(captureSurface);
        body.Children.Add(conflictBar);
        body.Children.Add(utilityRow);

        DialogChrome.SetContent(dialog, text, title ?? text.Get("Settings.QuickLockVault"), body, preferredWidth: 380);
        dialog.Opened += (_, _) => captureSurface.Focus(FocusState.Programmatic);

        void Capture(object sender, KeyRoutedEventArgs args)
        {
            if (args.Key is VirtualKey.Escape or VirtualKey.Tab) return;
            var modifiers = (GetKeyState(0x12) < 0 ? 1u : 0)
                | (GetKeyState(0x11) < 0 ? 2u : 0)
                | (GetKeyState(0x10) < 0 ? 4u : 0)
                | ((GetKeyState(0x5B) < 0 || GetKeyState(0x5C) < 0) ? 8u : 0);
            var candidate = new LockShortcut(modifiers, (uint)args.Key);
            if (!candidate.IsValid()) return;
            args.Handled = true;
            result = candidate;
            RefreshKeycaps();
        }

        captureSurface.PreviewKeyDown += Capture;
        WindowSignals.BeginSuppressHooks();
        try
        {
#pragma warning disable REACTOR_DIALOG_001 // The native dialog captures a key chord.
            var outcome = await dialog.ShowAsync();
            return outcome == ContentDialogResult.Primary ? (true, result) : (false, null);
#pragma warning restore REACTOR_DIALOG_001
        }
        catch (Exception error) when (error is InvalidOperationException or COMException)
        {
            return (false, null);
        }
        finally
        {
            WindowSignals.EndSuppressHooks();
            captureSurface.PreviewKeyDown -= Capture;
        }
    }

    internal static bool IsReservedSystemShortcut(LockShortcut shortcut)
    {
        // Modifiers: 1 = Alt, 2 = Ctrl, 4 = Shift, 8 = Win
        return shortcut switch
        {
            // Common Windows shell shortcuts (Win + key)
            { Modifiers: 8, Key: 0x20 or 'A' or 'C' or 'D' or 'E' or 'G' or 'H' or 'I' or 'K'
                or 'L' or 'M' or 'N' or 'P' or 'R' or 'S' or 'U' or 'V' or 'W' or 'X' or 'Z' } => true,
            // Win + Shift + S (Snipping Tool)
            { Modifiers: 8 | 4, Key: 'S' } => true,
            // Alt + F4 (Close Window)
            { Modifiers: 1, Key: 0x73 } => true,
            // Single-modifier common text-editing / browser shortcuts (Ctrl + A/C/V/X/Z/Y/S/F/W/T/N/P/R)
            { Modifiers: 2, Key: 'A' or 'C' or 'F' or 'N' or 'P' or 'R' or 'S' or 'T' or 'V' or 'W' or 'X' or 'Y' or 'Z' } => true,
            // Alt + Space (Window System Menu)
            { Modifiers: 1, Key: 0x20 } => true,
            _ => false,
        };
    }

    internal static Border BuildNativeKeycap(string part, bool large)
    {
        var size = large ? 44d : 30d;
        var fontSize = large ? 15d : 12d;
        var fgBrush = Application.Current.Resources.TryGetValue("TextOnAccentFillColorPrimaryBrush", out var fg) && fg is Brush f ? f : null;
        var bgBrush = Application.Current.Resources.TryGetValue("AccentFillColorDefaultBrush", out var bg) && bg is Brush b ? b : null;

        UIElement content = part switch
        {
            "Win" => CreateWindowsLogo(large ? 15 : 11, fgBrush),
            "Shift" => CreateKeycapGlyph(AppIcons.KeyShift, large ? 16 : 13, fgBrush),
            "Return" or "Enter" => CreateKeycapGlyph(AppIcons.KeyReturn, large ? 16 : 13, fgBrush),
            _ => new TextBlock
            {
                Text = part,
                FontSize = fontSize,
                FontWeight = FontWeights.SemiBold,
                Foreground = fgBrush,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            },
        };

        return new Border
        {
            Child = content,
            MinWidth = size,
            Height = size,
            Padding = new Thickness(large ? 12 : 8, 0, large ? 12 : 8, 0),
            CornerRadius = new CornerRadius(6),
            Background = bgBrush,
            VerticalAlignment = VerticalAlignment.Center,
        };
    }

    private static FontIcon CreateKeycapGlyph(string glyph, double size, Brush? foreground)
    {
        var icon = WindowsIcons.Create(glyph, size);
        if (foreground is not null) icon.Foreground = foreground;
        icon.HorizontalAlignment = HorizontalAlignment.Center;
        icon.VerticalAlignment = VerticalAlignment.Center;
        return icon;
    }

    private static Grid CreateWindowsLogo(double size, Brush? fill)
    {
        var cell = Math.Max(3, (size - 2) / 2);
        var grid = new Grid
        {
            Width = size,
            Height = size,
            ColumnSpacing = 1.5,
            RowSpacing = 1.5,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.RowDefinitions.Add(new RowDefinition());
        grid.RowDefinitions.Add(new RowDefinition());
        for (var r = 0; r < 2; r++)
        {
            for (var c = 0; c < 2; c++)
            {
                var rect = new Rectangle { Fill = fill, Width = cell, Height = cell, RadiusX = 0.5, RadiusY = 0.5 };
                Grid.SetRow(rect, r);
                Grid.SetColumn(rect, c);
                grid.Children.Add(rect);
            }
        }
        return grid;
    }

    [LibraryImport("user32.dll")]
    private static partial short GetKeyState(int key);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RegisterHotKey(nint hwnd, int id, uint modifiers, uint key);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnregisterHotKey(nint hwnd, int id);
}
