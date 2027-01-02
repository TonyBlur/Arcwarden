using System.Runtime.CompilerServices;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using Windows.UI.Core;

namespace Arcwarden;

internal static class VaultListKeyboard
{
    internal enum Target { Open, Check }

    private static readonly ConditionalWeakTable<Border, Binding> Bindings = new();

    internal static bool IsDown(VirtualKey key) =>
        (InputKeyboardSource.GetKeyStateForCurrentThread(key) & CoreVirtualKeyStates.Down) != 0;

    internal static void Attach(Border host, int rowCount, Func<bool> selectAll, Func<bool> clear)
    {
        var binding = Bindings.GetValue(host, static host => new Binding(host));
        binding.RowCount = rowCount;
        binding.SelectAll = selectAll;
        binding.Clear = clear;
    }

    private sealed class Binding
    {
        private readonly Border _host;

        internal int RowCount { get; set; }
        internal Func<bool>? SelectAll { private get; set; }
        internal Func<bool>? Clear { private get; set; }

        internal Binding(Border host)
        {
            _host = host;
            host.PreviewKeyDown += OnKey;
            host.Unloaded += OnUnloaded;
        }

        private void OnUnloaded(object sender, RoutedEventArgs args)
        {
            _host.PreviewKeyDown -= OnKey;
            _host.Unloaded -= OnUnloaded;
            Bindings.Remove(_host);
        }

        private void OnKey(object sender, KeyRoutedEventArgs args)
        {
            if (args.Handled || IsDown(VirtualKey.Menu)) return;
            args.Handled = Handle(args.Key, IsDown(VirtualKey.Control), IsDown(VirtualKey.Shift));
        }

        private bool Handle(VirtualKey key, bool control, bool shift)
        {
            if (_host.Child is not ScrollViewer { Content: ItemsRepeater repeater }
                || _host.XamlRoot is not { } root
                || FocusManager.GetFocusedElement(root) is not Control focused) return false;

            var count = Math.Min(RowCount, repeater.ItemsSourceView?.Count ?? 0);
            var index = FindRowIndex(repeater, focused);
            if (count <= 0 || index < 0 || index >= count) return false;

            if (control) return !shift && key == VirtualKey.A && SelectAll?.Invoke() == true;
            if (shift) return false;
            if (key == VirtualKey.Escape) return Clear?.Invoke() == true;
            if (focused.Tag is not Target target) return false;

            var next = key switch
            {
                VirtualKey.Up => Math.Max(0, index - 1),
                VirtualKey.Down => Math.Min(count - 1, index + 1),
                VirtualKey.Home => 0,
                VirtualKey.End => count - 1,
                _ => -1,
            };
            if (next < 0) return false;
            if (next == index) return true;

            UIElement? row;
            try
            {
                row = repeater.TryGetElement(next);
                if (row is null)
                {
                    row = repeater.GetOrCreateElement(next);
                    repeater.UpdateLayout();
                }
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException
                or System.Runtime.InteropServices.COMException)
            {
                return false;
            }
            if (row is null) return false;

            var destination = FindTarget(row, target) ?? FindTarget(row, Target.Open);
            return destination?.Focus(FocusState.Keyboard) == true;
        }

        private static int FindRowIndex(ItemsRepeater repeater, DependencyObject focused)
        {
            for (var element = focused; element is UIElement row; element = VisualTreeHelper.GetParent(element))
                if (VisualTreeHelper.GetParent(element) == repeater) return repeater.GetElementIndex(row);
            return -1;
        }

        private static Control? FindTarget(DependencyObject element, Target target)
        {
            if (element is Control { IsEnabled: true, IsTabStop: true, Tag: Target role } control && role == target)
                return control;
            for (var index = 0; index < VisualTreeHelper.GetChildrenCount(element); index++)
                if (FindTarget(VisualTreeHelper.GetChild(element, index), target) is { } match) return match;
            return null;
        }
    }
}
