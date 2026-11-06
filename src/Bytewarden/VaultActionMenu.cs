using System.Runtime.CompilerServices;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Windows.UI.ViewManagement;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record VaultAction(string Text, string Glyph, Action Invoke, bool Destructive = false);
    private static readonly FontFamily ActionFont = new("Segoe UI Variable");
    private const double ActionFontSize = 14;

    private static void ApplyAccountMenuMaterial(Flyout flyout, Preferences preferences)
    {
        // WinUI fixes the popup's window mode the first time it opens.
        if (flyout.ShouldConstrainToRootBounds) flyout.ShouldConstrainToRootBounds = false;
        flyout.SystemBackdrop = preferences.CreateBackdrop();
        var background = preferences.Material == Material.Solid
            ? "SolidBackgroundFillColorBaseBrush" : "DesktopAcrylicTransparentBrush";
        flyout.FlyoutPresenterStyle = (Style)XamlReader.Load($$"""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="FlyoutPresenter">
                <Setter Property="Background" Value="{ThemeResource {{background}}}" />
                <Setter Property="BorderBrush" Value="{ThemeResource SurfaceStrokeColorFlyoutBrush}" />
                <Setter Property="BorderThickness" Value="1" />
                <Setter Property="CornerRadius" Value="8" />
            </Style>
            """);
    }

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
        private static readonly Lazy<Style> PresenterStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                   xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" TargetType="MenuFlyoutPresenter">
                <Setter Property="SystemBackdrop" Value="{x:Null}" />
                <Setter Property="Background" Value="{ThemeResource AcrylicInAppFillColorDefaultBrush}" />
            </Style>
            """));
        private readonly MenuFlyout _menu = new()
        {
            Placement = FlyoutPlacementMode.BottomEdgeAlignedRight,
            // Use the window's text rendering surface with in-app acrylic.
            ShouldConstrainToRootBounds = true,
            MenuFlyoutPresenterStyle = PresenterStyle.Value,
        };
        private IReadOnlyList<VaultAction> _actions = [];
        private MenuFlyout? _contextMenu;

        public static void Bind(Button button, IReadOnlyList<VaultAction> actions)
        {
            var menu = Menus.GetValue(button, static target => new VaultActionMenu(target));
            menu._actions = actions;
            if (!ReferenceEquals(button.Flyout, menu._menu)) button.Flyout = menu._menu;
        }

        public static bool ShowContext(Button button, UIElement target, Windows.Foundation.Point position)
        {
            if (!Menus.TryGetValue(button, out var binding)) return false;
            // Positional native menus can lock the flyout into a separate window on first open.
            var context = binding._contextMenu ??= binding.CreateContextMenu(button);
            context.ShowAt(target, position);
            return true;
        }

        private VaultActionMenu(Button button) => _menu.Opening += (_, _) => Populate(_menu, button);

        private MenuFlyout CreateContextMenu(Button button)
        {
            var menu = new MenuFlyout();
            menu.Opening += (_, _) => Populate(menu, button);
            return menu;
        }

        private void Populate(MenuFlyout menu, Button button)
        {
            menu.Items.Clear();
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
                menu.Items.Add(item);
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
