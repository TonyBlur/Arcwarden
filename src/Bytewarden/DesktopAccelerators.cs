using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;

namespace Bytewarden;

internal sealed record DesktopShortcut(VirtualKey Key, Action Invoke, bool Enabled = true, bool Shift = false, bool Control = true);

internal static class DesktopAccelerators
{
    // Windows virtual-key code VK_OEM_COMMA is not named in Windows.System.VirtualKey.
    internal const VirtualKey Comma = (VirtualKey)0xBC;
    internal const VirtualKey Plus = (VirtualKey)0xBB;
    internal const VirtualKey Minus = (VirtualKey)0xBD;
    private static readonly ConditionalWeakTable<FrameworkElement, Binding> Bindings = new();

    internal static void Update(FrameworkElement owner, DesktopShortcut[] shortcuts)
    {
        var binding = Bindings.GetValue(owner, static element => new Binding(element));
        binding.Update(shortcuts);
    }

    private sealed class Binding(FrameworkElement owner)
    {
        private DesktopShortcut[] _shortcuts = [];
        private KeyboardAccelerator[] _accelerators = [];

        internal void Update(DesktopShortcut[] shortcuts)
        {
            if (_accelerators.Length == 0)
            {
                _accelerators = shortcuts.Select((shortcut, index) =>
                {
                    var accelerator = new KeyboardAccelerator
                    {
                        Key = shortcut.Key,
                        Modifiers = (shortcut.Control ? VirtualKeyModifiers.Control : VirtualKeyModifiers.None)
                            | (shortcut.Shift ? VirtualKeyModifiers.Shift : VirtualKeyModifiers.None),
                    };
                    accelerator.Invoked += (_, args) =>
                    {
                        if (owner.XamlRoot is not { } root || !owner.IsLoaded || VisualTreeHelper.GetOpenPopupsForXamlRoot(root)
                            .Any(popup => popup.IsOpen)) return;
                        args.Handled = true;
                        _shortcuts[index].Invoke();
                    };
                    owner.KeyboardAccelerators.Add(accelerator);
                    return accelerator;
                }).ToArray();
                owner.KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
            }
            _shortcuts = shortcuts;
            for (var index = 0; index < _accelerators.Length; index++)
                _accelerators[index].IsEnabled = shortcuts[index].Enabled;
        }
    }
}
