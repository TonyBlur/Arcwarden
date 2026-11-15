using System.Runtime.CompilerServices;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;
using Windows.UI.Core;

namespace Bytewarden;

internal static class EnterToSubmit
{
    private static readonly ConditionalWeakTable<FrameworkElement, Binding> Bindings = new();

    public static void Bind(FrameworkElement field, Action submit) =>
        Bindings.GetValue(field, element => new Binding(element)).Submit = submit;

    private sealed class Binding
    {
        private readonly FrameworkElement _element;
        private readonly KeyEventHandler _keyDown;
        public Action? Submit { private get; set; }

        public Binding(FrameworkElement element)
        {
            _element = element;
            _keyDown = OnKeyDown;
            element.AddHandler(UIElement.KeyDownEvent, _keyDown, handledEventsToo: true);
            element.Unloaded += OnUnloaded;
        }

        private void OnKeyDown(object sender, KeyRoutedEventArgs args)
        {
            if (args.Key != VirtualKey.Enter) return;
            if (_element is TextBox { AcceptsReturn: true } &&
                (InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control) & CoreVirtualKeyStates.Down) == 0) return;
            args.Handled = true;
            if (!args.KeyStatus.WasKeyDown) Submit?.Invoke();
        }

        private void OnUnloaded(object sender, RoutedEventArgs args)
        {
            _element.Unloaded -= OnUnloaded;
            _element.RemoveHandler(UIElement.KeyDownEvent, _keyDown);
            Bindings.Remove(_element);
            Submit = null;
        }
    }
}
