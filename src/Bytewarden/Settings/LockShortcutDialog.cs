using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Bytewarden;

internal static partial class LockShortcutDialog
{
    public static async Task<(bool Accepted, LockShortcut? Shortcut)> PromptAsync(Window window, UiText text, LockShortcut? current)
    {
        if (window.Content is not FrameworkElement root || root.XamlRoot is null) return (false, null);
        var value = new TextBox
        {
            IsReadOnly = true,
            Text = current?.Label ?? "",
            PlaceholderText = text.Get("Shortcuts.PressAKeyCombination"),
            Header = text.Get("Shortcuts.ShortcutInputHint"),
        };
        var result = current;
        var dialog = new ContentDialog
        {
            XamlRoot = root.XamlRoot,
            RequestedTheme = root.RequestedTheme,
            PrimaryButtonText = text.Get("Common.Save"),
            SecondaryButtonText = text.Get("Shortcuts.RemoveShortcut"),
            IsPrimaryButtonEnabled = current is not null,
        };
        DialogChrome.SetContent(dialog, text, text.Get("Settings.QuickLockVault"), value);
        dialog.Opened += (_, _) => value.Focus(FocusState.Programmatic);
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

    [LibraryImport("user32.dll")]
    private static partial short GetKeyState(int key);
}
