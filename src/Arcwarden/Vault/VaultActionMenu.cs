using System.Runtime.CompilerServices;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Windows.UI.ViewManagement;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record VaultAction(string Text, string Glyph, Action Invoke, bool Destructive = false,
        bool Selected = false, string? TrailingGlyph = null, string? AccessibleName = null, bool KeepOpen = false,
        string? SectionHeader = null);
    private static readonly FontFamily ActionFont = new("Segoe UI Variable");
    private const double ActionSpacing = 7;

    private static TextBlockElement ActionLabel(string text) => TextBlock(text).Set(ApplyActionTypography);

    private static void ApplyActionTypography(TextBlock label)
    {
        label.FontFamily = ActionFont;
        label.FontSize = 14;
        label.FontWeight = FontWeights.Normal;
        label.CharacterSpacing = 0;
    }

    private static readonly ConditionalWeakTable<Flyout, StrongBox<Material>> AppliedAccountMenuMaterial = new();
    private static readonly Lazy<Style> AccountMenuSolidPresenterStyle = new(() => CreateAccountMenuPresenterStyle("SolidBackgroundFillColorBaseBrush"));
    private static readonly Lazy<Style> AccountMenuBackdropPresenterStyle = new(() => CreateAccountMenuPresenterStyle("DesktopAcrylicTransparentBrush"));
    private static readonly SolidColorBrush DestructiveDarkBrush = new(Color.FromArgb(255, 255, 153, 164));
    private static readonly SolidColorBrush DestructiveLightBrush = new(Color.FromArgb(255, 196, 43, 28));

    private static Style CreateAccountMenuPresenterStyle(string background) => (Style)XamlReader.Load($$"""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
               TargetType="FlyoutPresenter">
            <Setter Property="Background" Value="{ThemeResource {{background}}}" />
            <Setter Property="BorderBrush" Value="{ThemeResource SurfaceStrokeColorFlyoutBrush}" />
            <Setter Property="BorderThickness" Value="1" />
            <Setter Property="CornerRadius" Value="8" />
        </Style>
        """);

    private static void ApplyAccountMenuMaterial(Flyout flyout, Preferences preferences)
    {
        if (AppliedAccountMenuMaterial.TryGetValue(flyout, out var applied) && applied.Value == preferences.Material)
            return;
        // WinUI fixes the popup's window mode the first time it opens.
        // Keep ShouldConstrainToRootBounds = false so Mica / Desktop Acrylic backdrops render natively.
        if (flyout.ShouldConstrainToRootBounds)
        {
            try { flyout.ShouldConstrainToRootBounds = false; }
            catch (System.Runtime.InteropServices.COMException) { }
        }
        var useBackdrop = !flyout.ShouldConstrainToRootBounds && preferences.Material != Material.Solid;
        try { flyout.SystemBackdrop = useBackdrop ? preferences.CreateBackdrop() : null; }
        catch (System.Runtime.InteropServices.COMException) { }
        flyout.FlyoutPresenterStyle = useBackdrop
            ? AccountMenuBackdropPresenterStyle.Value
            : AccountMenuSolidPresenterStyle.Value;
        FlyoutMotion.Attach(flyout);
        AppliedAccountMenuMaterial.AddOrUpdate(flyout, new StrongBox<Material>(preferences.Material));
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
        private static readonly ConditionalWeakTable<XamlRoot, MenuHost> Hosts = new();

        private static readonly Lazy<Style> PresenterStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                   TargetType="FlyoutPresenter"
                   BasedOn="{StaticResource DefaultFlyoutPresenterStyle}">
                <Setter Property="Background" Value="{ThemeResource AcrylicInAppFillColorDefaultBrush}" />
                <Setter Property="BorderBrush" Value="{ThemeResource SurfaceStrokeColorFlyoutBrush}" />
                <Setter Property="BorderThickness" Value="1" />
                <Setter Property="CornerRadius" Value="8" />
                <Setter Property="Padding" Value="4" />
                <Setter Property="MinWidth" Value="112" />
                <Setter Property="MaxWidth" Value="320" />
                <Setter Property="TabNavigation" Value="Cycle" />
            </Style>
            """));
        private static readonly Lazy<Style> ItemStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button">
                <Setter Property="Background" Value="Transparent" />
                <Setter Property="BorderThickness" Value="0" />
                <Setter Property="CornerRadius" Value="4" />
                <Setter Property="Padding" Value="10,6" />
                <Setter Property="MinHeight" Value="34" />
                <Setter Property="HorizontalAlignment" Value="Stretch" />
                <Setter Property="HorizontalContentAlignment" Value="Stretch" />
            </Style>
            """));
        private static readonly Lazy<Style> SelectedItemStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button">
                <Setter Property="Background" Value="{ThemeResource SubtleFillColorSecondaryBrush}" />
                <Setter Property="Foreground" Value="{ThemeResource TextFillColorPrimaryBrush}" />
                <Setter Property="BorderThickness" Value="0" />
                <Setter Property="CornerRadius" Value="4" />
                <Setter Property="Padding" Value="10,6" />
                <Setter Property="MinHeight" Value="34" />
                <Setter Property="HorizontalAlignment" Value="Stretch" />
                <Setter Property="HorizontalContentAlignment" Value="Stretch" />
            </Style>
            """));
        private static readonly Lazy<Style> SelectionIndicatorStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Border">
                <Setter Property="Width" Value="3" />
                <Setter Property="Height" Value="16" />
                <Setter Property="CornerRadius" Value="1.5" />
                <Setter Property="VerticalAlignment" Value="Center" />
                <Setter Property="Margin" Value="-4,0,8,0" />
                <Setter Property="Background" Value="{ThemeResource AccentFillColorDefaultBrush}" />
            </Style>
            """));

        private sealed class MenuHost
        {
            public readonly StackPanel Content = new() { Spacing = 2, XYFocusKeyboardNavigation = XYFocusKeyboardNavigationMode.Enabled };
            public readonly Flyout Flyout;
            public VaultActionMenu? ActiveOwner;
            public Button? ActiveButton;

            public MenuHost()
            {
                var scroller = new ScrollViewer
                {
                    Content = Content,
                    MaxHeight = 460,
                    HorizontalScrollMode = ScrollMode.Disabled,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                };
                Flyout = new Flyout
                {
                    Placement = FlyoutPlacementMode.BottomEdgeAlignedRight,
                    ShouldConstrainToRootBounds = true,
                    ShowMode = FlyoutShowMode.Standard,
                    FlyoutPresenterStyle = PresenterStyle.Value,
                    Content = scroller,
                };
                FlyoutMotion.Attach(Flyout);
                Flyout.Opening += (_, _) =>
                {
                    if (ActiveOwner is { } owner && ActiveButton is { } anchor)
                    {
                        owner._lastInvokedIndex = -1;
                        owner.Populate(Flyout, Content, anchor, focusIndex: -1);
                    }
                };
                Flyout.Opened += (_, _) =>
                {
                    if (ActiveOwner is { } owner && !owner.IsTouchActive()
                        && Content.Children.OfType<Button>().FirstOrDefault() is { } first)
                        first.Focus(FocusState.Programmatic);
                };
                Flyout.Closed += (_, _) =>
                {
                    if (ActiveOwner is { } owner)
                    {
                        owner._lastInvokedIndex = -1;
                        owner._lastTouchPressTick = 0;
                        if (ReferenceEquals(owner._activeHost, this)) owner._activeHost = null;
                    }
                    ActiveOwner = null;
                    ActiveButton = null;
                    Content.Children.Clear();
                };
            }
        }

        private readonly Button _button;
        private IReadOnlyList<VaultAction> _actions = [];
        private MenuHost? _activeHost;
        private int _lastInvokedIndex = -1;
        private long _lastTouchPressTick;

        private bool IsTouchActive() =>
            _lastTouchPressTick != 0 && System.Diagnostics.Stopwatch.GetElapsedTime(_lastTouchPressTick).TotalMilliseconds < 800;

        public static void ReleaseIdleHost(XamlRoot? root)
        {
            if (root is null || !Hosts.TryGetValue(root, out var host)) return;
            if (host.Flyout.IsOpen) FlyoutMotion.HideImmediate(host.Flyout);
            host.Content.Children.Clear();
            if (host.ActiveOwner is { } owner && ReferenceEquals(owner._activeHost, host))
                owner._activeHost = null;
            host.ActiveOwner = null;
            host.ActiveButton = null;
            Hosts.Remove(root);
        }

        public static void Bind(Button button, IReadOnlyList<VaultAction> actions)
        {
            var menu = Menus.GetValue(button, static target => new VaultActionMenu(target));
            menu._actions = actions;
            if (button.XamlRoot is { } root && Hosts.TryGetValue(root, out var host)
                && host.Flyout.IsOpen && ReferenceEquals(host.ActiveOwner, menu))
            {
                menu.Populate(host.Flyout, host.Content, button, menu._lastInvokedIndex);
            }
        }

        public static bool ShowContext(Button button, UIElement target, Windows.Foundation.Point position, bool touchInput = false)
        {
            if (!Menus.TryGetValue(button, out var binding) || binding._actions.Count == 0 || !button.IsLoaded) return false;
            if (target is FrameworkElement { IsLoaded: false }) return false;
            var root = target.XamlRoot ?? button.XamlRoot;
            if (root is null) return false;
            binding._lastTouchPressTick = touchInput ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
            var host = Hosts.GetValue(root, static _ => new MenuHost());
            if (host.Flyout.IsOpen) FlyoutMotion.HideImmediate(host.Flyout);
            if (host.ActiveOwner is { } previousOwner && ReferenceEquals(previousOwner._activeHost, host))
                previousOwner._activeHost = null;
            host.ActiveOwner = binding;
            host.ActiveButton = button;
            binding._activeHost = host;
            try
            {
                host.Flyout.ShowAt(target, new FlyoutShowOptions
                {
                    Position = position,
                    Placement = FlyoutPlacementMode.Bottom,
                });
                return true;
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException
                or ObjectDisposedException or System.Runtime.InteropServices.COMException)
            {
                if (ReferenceEquals(host.ActiveOwner, binding))
                {
                    host.ActiveOwner = null;
                    host.ActiveButton = null;
                }
                if (ReferenceEquals(binding._activeHost, host)) binding._activeHost = null;
                return false;
            }
        }

        private VaultActionMenu(Button button)
        {
            _button = button;
            button.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, args) =>
                _lastTouchPressTick = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch
                    ? System.Diagnostics.Stopwatch.GetTimestamp() : 0), handledEventsToo: true);
            button.AddHandler(UIElement.PointerEnteredEvent, new PointerEventHandler((_, args) =>
            {
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse)
                    _lastTouchPressTick = 0;
            }), handledEventsToo: true);
            button.AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler((_, args) =>
            {
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse)
                    _lastTouchPressTick = 0;
            }), handledEventsToo: true);
            button.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((_, _) => _lastTouchPressTick = 0), handledEventsToo: true);
            button.Click += OnTriggerClick;
            button.Unloaded += (_, _) =>
            {
                if (_activeHost is { } activeHost)
                {
                    _activeHost = null;
                    if (ReferenceEquals(activeHost.ActiveOwner, this))
                    {
                        FlyoutMotion.HideImmediate(activeHost.Flyout);
                        activeHost.Content.Children.Clear();
                        activeHost.ActiveOwner = null;
                        activeHost.ActiveButton = null;
                    }
                }
                _actions = [];
                _lastInvokedIndex = -1;
                _lastTouchPressTick = 0;
            };
        }

        private void OnTriggerClick(object sender, RoutedEventArgs args)
        {
            if (_actions.Count == 0 || !_button.IsLoaded || _button.XamlRoot is not { } root) return;
            var host = Hosts.GetValue(root, static _ => new MenuHost());
            if (host.Flyout.IsOpen && ReferenceEquals(host.ActiveOwner, this))
            {
                host.Flyout.Hide();
                return;
            }
            if (host.Flyout.IsOpen) FlyoutMotion.HideImmediate(host.Flyout);
            if (host.ActiveOwner is { } previousOwner && ReferenceEquals(previousOwner._activeHost, host))
                previousOwner._activeHost = null;
            host.ActiveOwner = this;
            host.ActiveButton = _button;
            _activeHost = host;
            host.Flyout.Placement = FlyoutPlacementMode.BottomEdgeAlignedRight;
            try
            {
                host.Flyout.ShowAt(_button);
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException
                or ObjectDisposedException or System.Runtime.InteropServices.COMException)
            {
                if (ReferenceEquals(host.ActiveOwner, this))
                {
                    host.ActiveOwner = null;
                    host.ActiveButton = null;
                }
                if (ReferenceEquals(_activeHost, host)) _activeHost = null;
            }
        }

        private void Populate(Flyout menu, StackPanel content, Button button, int focusIndex = -1)
        {
            content.Children.Clear();
            var touchMode = IsTouchActive();
            var highContrast = new AccessibilitySettings().HighContrast;
            var anySelectable = _actions.Any(action => action.Selected);
            Button? focusedButton = null;
            for (var i = 0; i < _actions.Count; i++)
            {
                var action = _actions[i];
                if (action.SectionHeader is { Length: > 0 } section)
                {
                    if (i > 0)
                    {
                        var divider = new Border
                        {
                            Height = 1,
                            Margin = new Thickness(6, 4, 6, 4),
                            IsHitTestVisible = false,
                        };
                        if (Application.Current.Resources.TryGetValue("DividerStrokeColorDefaultBrush", out var divBrush) && divBrush is Brush stroke)
                            divider.Background = stroke;
                        content.Children.Add(divider);
                    }
                    var heading = new TextBlock
                    {
                        Text = section,
                        FontFamily = ActionFont,
                        FontSize = 12,
                        Margin = new Thickness(10, i > 0 ? 1 : 3, 10, 2),
                        IsHitTestVisible = false,
                    };
                    if (Application.Current.Resources.TryGetValue("TextFillColorSecondaryBrush", out var textBrush) && textBrush is Brush secondary)
                        heading.Foreground = secondary;
                    content.Children.Add(heading);
                }
                var label = new TextBlock
                {
                    Text = action.Text,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(ActionSpacing, 0, 0, 0),
                };
                ApplyActionTypography(label);
                var icon = WindowsIcons.Create(action.Glyph);
                if (action.Destructive && !action.Selected && !highContrast)
                {
                    var brush = button.ActualTheme == ElementTheme.Dark ? DestructiveDarkBrush : DestructiveLightBrush;
                    label.Foreground = icon.Foreground = brush;
                }
                var row = new Microsoft.UI.Xaml.Controls.Grid { VerticalAlignment = VerticalAlignment.Center };
                var col = 0;
                if (anySelectable)
                {
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    var indicator = new Border
                    {
                        Style = SelectionIndicatorStyle.Value,
                        Opacity = action.Selected ? 1 : 0,
                    };
                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(indicator, col++);
                    row.Children.Add(indicator);
                }
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                Microsoft.UI.Xaml.Controls.Grid.SetColumn(icon, col++);
                Microsoft.UI.Xaml.Controls.Grid.SetColumn(label, col++);
                row.Children.Add(icon);
                row.Children.Add(label);
                if (action.TrailingGlyph is { } trailing)
                {
                    var trailingIcon = WindowsIcons.Create(trailing);
                    trailingIcon.FontSize = 12;
                    trailingIcon.Margin = new Thickness(12, 0, 0, 0);
                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(trailingIcon, col);
                    row.Children.Add(trailingIcon);
                }
                var item = new Button { Content = row, Style = action.Selected ? SelectedItemStyle.Value : ItemStyle.Value };
                if (touchMode)
                {
                    item.MinHeight = 44;
                    item.Padding = new Thickness(12, 9, 12, 9);
                }
                AutomationProperties.SetName(item, action.AccessibleName ?? action.Text);
                var index = i;
                item.Click += (_, _) =>
                {
                    if (action.KeepOpen) _lastInvokedIndex = index;
                    else FlyoutMotion.HideImmediate(menu);
                    action.Invoke();
                };
                if (i == focusIndex) focusedButton = item;
                content.Children.Add(item);
            }
            focusedButton?.Focus(FocusState.Programmatic);
        }
    }
}
