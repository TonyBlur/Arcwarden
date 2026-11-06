using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Bytewarden;

internal sealed record VaultAction(string Text, string Glyph, Action Invoke);

internal sealed class VaultActionMenu
{
    private static readonly ConditionalWeakTable<Button, VaultActionMenu> Menus = new();
    private static readonly FontFamily Icons = new("Segoe Fluent Icons");
    private readonly MenuFlyout _menu = new();
    private IReadOnlyList<VaultAction?> _actions = [];

    public static void Bind(Button button, IReadOnlyList<VaultAction?> actions) =>
        Menus.GetValue(button, static target => new VaultActionMenu(target))._actions = actions;

    private VaultActionMenu(Button button)
    {
        button.Flyout = _menu;
        _menu.Opening += (_, _) => Populate(button);
        button.Unloaded += OnUnloaded;
    }

    private void Populate(Button button)
    {
        _menu.Items.Clear();
        foreach (var action in _actions)
        {
            if (action is null)
            {
                _menu.Items.Add(new MenuFlyoutSeparator());
                continue;
            }
            var item = new MenuFlyoutItem
            {
                Text = action.Text,
                FontFamily = button.FontFamily,
                FontSize = button.FontSize,
                FontWeight = button.FontWeight,
                Icon = new FontIcon { Glyph = action.Glyph, FontFamily = Icons, FontSize = 16 },
            };
            item.Click += (_, _) => action.Invoke();
            _menu.Items.Add(item);
        }
    }

    private void OnUnloaded(object sender, RoutedEventArgs args)
    {
        var button = (Button)sender;
        button.Unloaded -= OnUnloaded;
        if (ReferenceEquals(button.Flyout, _menu)) button.Flyout = null;
        Menus.Remove(button);
    }
}
