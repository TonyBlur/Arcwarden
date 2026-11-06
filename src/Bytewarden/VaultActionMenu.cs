using System.Runtime.CompilerServices;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Windows.UI.ViewManagement;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record VaultAction(string Text, string Glyph, Action Invoke, bool Destructive = false);
    private static readonly FontFamily ActionFont = new("Segoe UI Variable");
    private const double ActionFontSize = 14;

    private static ButtonElement ActionMenu(ButtonElement trigger, IReadOnlyList<VaultAction> actions,
        ElementRef<Button>? anchor = null)
    {
        var button = trigger.Set(control => VaultActionMenu.Bind(control, actions));
        return anchor is null ? button : button.Ref(anchor);
    }

    private sealed class VaultActionMenu
    {
        private static readonly ConditionalWeakTable<Button, VaultActionMenu> Menus = new();
        private static readonly FontFamily Icons = new("Segoe Fluent Icons");
        private readonly MenuFlyout _menu = new() { Placement = FlyoutPlacementMode.BottomEdgeAlignedRight };
        private IReadOnlyList<VaultAction> _actions = [];

        public static void Bind(Button button, IReadOnlyList<VaultAction> actions)
        {
            var menu = Menus.GetValue(button, static target => new VaultActionMenu(target));
            menu._actions = actions;
            if (!ReferenceEquals(button.Flyout, menu._menu)) button.Flyout = menu._menu;
        }

        private VaultActionMenu(Button button) => _menu.Opening += (_, _) => Populate(button);

        private void Populate(Button button)
        {
            _menu.Items.Clear();
            foreach (var action in _actions)
            {
                var item = new VaultMenuItem
                {
                    Text = action.Text,
                    Icon = new FontIcon { Glyph = action.Glyph, FontFamily = Icons, FontSize = 16 },
                };
                if (action.Destructive && !new AccessibilitySettings().HighContrast)
                {
                    var red = button.ActualTheme == ElementTheme.Dark
                        ? Color.FromArgb(255, 255, 153, 164) : Color.FromArgb(255, 196, 43, 28);
                    var brush = new SolidColorBrush(red);
                    item.Foreground = brush;
                    item.Resources["MenuFlyoutItemForegroundPointerOver"] = brush;
                    item.Resources["MenuFlyoutItemForegroundPressed"] = brush;
                }
                item.Click += (_, _) => action.Invoke();
                _menu.Items.Add(item);
            }
        }
    }

    private sealed class VaultMenuItem : MenuFlyoutItem
    {
        protected override void OnApplyTemplate()
        {
            base.OnApplyTemplate();
            if (GetTemplateChild("TextBlock") is not TextBlock label) return;
            label.FontFamily = ActionFont;
            label.FontSize = ActionFontSize;
            label.FontWeight = FontWeights.Normal;
            label.CharacterSpacing = 0;
        }
    }
}
