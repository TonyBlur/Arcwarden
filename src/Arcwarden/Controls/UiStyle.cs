using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Layout;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal static class UiStyle
{
    internal const double Radius = 8;
    internal const double ActionGlyphSize = 32;
    internal const double ActionGlyphIconSize = 16;

    internal static void AnnounceLive(FrameworkElement element, string message, bool assertive = false)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        AutomationProperties.SetLiveSetting(element, assertive ? AutomationLiveSetting.Assertive : AutomationLiveSetting.Polite);
        if (AutomationProperties.GetName(element) == message) return;
        AutomationProperties.SetName(element, message);
        if (element.IsLoaded)
            FrameworkElementAutomationPeer.FromElement(element)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    internal static Element Glyph(string glyph, double size = 16) => Icon(FontIcon(glyph, WindowsIcons.Family, size));

    internal static Element ExitGlyph(double size = 16) =>
        Border(null)
            .Width(size).Height(size)
            .VAlign(VerticalAlignment.Center)
            .AccessibilityHidden()
            .Set(host =>
            {
                if (host.Child is null) host.Child = WindowsIcons.CreateExit(size);
            });

    internal static Element WindowsKeyLogo(double size, string brushKey)
    {
        var cell = Math.Max(3d, (size - 1.5) / 2);
        var fill = Theme.Ref(brushKey);
        return Grid(columns: [GridSize.Px(cell), GridSize.Px(cell)], rows: [GridSize.Px(cell), GridSize.Px(cell)],
            Border(null).Background(fill).CornerRadius(0.5).Grid(row: 0, column: 0),
            Border(null).Background(fill).CornerRadius(0.5).Grid(row: 0, column: 1),
            Border(null).Background(fill).CornerRadius(0.5).Grid(row: 1, column: 0),
            Border(null).Background(fill).CornerRadius(0.5).Grid(row: 1, column: 1))
            .Width(size).Height(size)
            .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center)
            with { ColumnSpacing = 1.5, RowSpacing = 1.5 };
    }

    internal static ButtonElement ActionGlyph(string label, string glyph, Action? action = null) =>
        Button(Glyph(glyph, ActionGlyphIconSize), action).Width(ActionGlyphSize).Height(ActionGlyphSize).Padding(4).SubtleButton()
            .CornerRadius(Radius).AutomationName(label).ToolTip(label);

    internal const double PagePadding = 24;
    private const double ToolPageWidth = 960;

    internal static ScrollViewerElement ToolPage(StackElement content) =>
        (ScrollViewer(
            Grid(columns: [GridSize.Star()], rows: [GridSize.Auto],
                content.Padding(PagePadding).MaxWidth(ToolPageWidth).HAlign(HorizontalAlignment.Stretch)
                    .Grid(row: 0, column: 0))
                .HAlign(HorizontalAlignment.Stretch)) with
        {
            HorizontalScrollMode = ScrollMode.Disabled,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        }).HorizontalContentAlignment(HorizontalAlignment.Stretch);

    internal static FlexElement WrapActions(params Element?[] actions) =>
        FlexRow(actions) with { Wrap = FlexWrap.Wrap, AlignItems = FlexAlign.Center, RowGap = 8, ColumnGap = 8 };

    internal static Element TabStrip((string Label, string Glyph)[] items, int selectedIndex, Action<int> onSelected, bool enabled = true)
    {
        var bar = SelectorBar(
            items.Select(item => SelectorBarItem(item.Label)).ToArray(),
            selectedIndex: selectedIndex,
            onSelectedIndexChanged: index =>
            {
                if (index >= 0 && index < items.Length) onSelected(index);
            })
            .IsEnabled(enabled)
            .Set(native =>
            {
                for (var i = 0; i < native.Items.Count && i < items.Length; i++)
                {
                    if (native.Items[i].Icon is not FontIcon icon || icon.Glyph != items[i].Glyph)
                        native.Items[i].Icon = WindowsIcons.Create(items[i].Glyph, 14);
                }
            });

        var scroller = (ScrollViewer(bar) with
        {
            HorizontalScrollMode = ScrollMode.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollMode = ScrollMode.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
        }).Margin(-12, 0, 0, 0);

        return Border(scroller)
            .BorderBrush(Theme.Ref("CardStrokeColorDefaultBrush"))
            .BorderThickness(0, 0, 0, 1)
            .Padding(0, 0, 0, 2);
    }

    internal static GridElement TrailingActionRow(Element? leading, Element content, Element action, double stackBelow)
    {
        var textColumn = leading is null ? 0 : 1;
        var actionColumn = textColumn + 1;
        var columns = leading is null ? new[] { GridSize.Star(), GridSize.Auto }
            : [GridSize.Auto, GridSize.Star(), GridSize.Auto];
        var row = Grid(columns: columns, rows: [GridSize.Auto, GridSize.Auto],
            leading?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            content.VAlign(VerticalAlignment.Center).Grid(row: 0, column: textColumn),
            Border(action).HAlign(HorizontalAlignment.Right).VAlign(VerticalAlignment.Center).Grid(row: 0, column: actionColumn))
            with { ColumnSpacing = 12 };
        return row.Set(native => Arrange(native, native.ActualWidth))
            .OnSizeChanged((native, args) => Arrange((Grid)native, args.NewSize.Width));

        void Arrange(Grid native, double width)
        {
            if (width <= 0 || native.Children.Count != columns.Length
                || native.Children[textColumn] is not FrameworkElement text
                || native.Children[actionColumn] is not FrameworkElement trailing) return;
            var wasCompact = Microsoft.UI.Xaml.Controls.Grid.GetRow(trailing) == 1;
            var compact = wasCompact ? width < stackBelow + 4 : width < stackBelow;
            var textSpan = compact ? 2 : 1;
            var trailingRow = compact ? 1 : 0;
            var trailingCol = compact ? 0 : actionColumn;
            var trailingSpan = compact ? columns.Length : 1;
            var spacing = compact ? 8d : 0d;
            if (Microsoft.UI.Xaml.Controls.Grid.GetColumnSpan(text) != textSpan)
                Microsoft.UI.Xaml.Controls.Grid.SetColumnSpan(text, textSpan);
            if (Microsoft.UI.Xaml.Controls.Grid.GetRow(trailing) != trailingRow)
                Microsoft.UI.Xaml.Controls.Grid.SetRow(trailing, trailingRow);
            if (Microsoft.UI.Xaml.Controls.Grid.GetColumn(trailing) != trailingCol)
                Microsoft.UI.Xaml.Controls.Grid.SetColumn(trailing, trailingCol);
            if (Microsoft.UI.Xaml.Controls.Grid.GetColumnSpan(trailing) != trailingSpan)
                Microsoft.UI.Xaml.Controls.Grid.SetColumnSpan(trailing, trailingSpan);
            if (Math.Abs(native.RowSpacing - spacing) > 0.1)
                native.RowSpacing = spacing;
        }
    }

    internal static GridElement FadeScrollList(Element content, double? maxHeight = null)
    {
        var scroller = (ScrollViewer(content) with
        {
            HorizontalScrollMode = ScrollMode.Disabled,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        }).HorizontalContentAlignment(HorizontalAlignment.Stretch);
        if (maxHeight is { } limit) scroller = scroller.MaxHeight(limit);
        return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
            Border(scroller).Grid(row: 0, column: 0),
            Border(null).Set(ScrollEdgeFade.AttachList).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0));
    }

    internal static readonly Lazy<Style> CriticalActionStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button"
               BasedOn="{StaticResource DefaultButtonStyle}">
            <Setter Property="CornerRadius" Value="8" />
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCriticalBrush}" />
        </Style>
        """));

    internal static ExpanderElement WholeCardHover(this ExpanderElement element) =>
        element.Set(ExpanderCardHover.Attach);
}

internal static class ExpanderCardHover
{
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<Expander, State> Attached = new();
    private static SolidColorBrush? _transparent;
    private static SolidColorBrush Transparent => _transparent ??= new(Microsoft.UI.Colors.Transparent);

    public static void Attach(Expander expander)
    {
        if (Attached.TryGetValue(expander, out _)) return;
        var state = new State();
        Attached.Add(expander, state);

        // Suppress the separate right-side chevron box highlight so the entire header card highlights cleanly.
        ApplyTransparentChevronResources(expander.Resources);

        void TryBind()
        {
            if (state.Header is not null) return;
            var header = FindHeaderButton(expander);
            if (header is null) return;
            state.Header = header;
            ApplyTransparentChevronResources(header.Resources);
            if (FindNamedElement<Microsoft.UI.Xaml.Controls.Border>(header, "ExpandCollapseChevronBorder") is { } chevronBorder)
            {
                chevronBorder.Background = Transparent;
                chevronBorder.BorderBrush = Transparent;
                chevronBorder.Width = 24;
                chevronBorder.Height = 24;
                chevronBorder.Margin = new Thickness(9, 0, 14, 0);
                if (FindNamedElement<AnimatedIcon>(chevronBorder, "ExpandCollapseChevron") is { } chevronAnimated)
                {
                    chevronAnimated.Width = 16;
                    chevronAnimated.Height = 16;
                }
                else if (FindFirstChild<FontIcon>(chevronBorder) is { } fallbackIcon)
                    fallbackIcon.FontSize = 14;
                else if (FindFirstChild<TextBlock>(chevronBorder) is { } fallbackText)
                    fallbackText.FontSize = 14;
                chevronBorder.RegisterPropertyChangedCallback(Microsoft.UI.Xaml.Controls.Border.BackgroundProperty, (sender, _) =>
                {
                    if (sender is Microsoft.UI.Xaml.Controls.Border b && !ReferenceEquals(b.Background, Transparent))
                        b.Background = Transparent;
                });
                chevronBorder.RegisterPropertyChangedCallback(Microsoft.UI.Xaml.Controls.Border.BorderBrushProperty, (sender, _) =>
                {
                    if (sender is Microsoft.UI.Xaml.Controls.Border b && !ReferenceEquals(b.BorderBrush, Transparent))
                        b.BorderBrush = Transparent;
                });
            }

            void Apply()
            {
                if (state.Pressed)
                    header.Background = ResolveBrush(header, "ControlFillColorTertiaryBrush");
                else if (state.Hovered)
                    header.Background = ResolveBrush(header, "ControlFillColorSecondaryBrush");
                else
                    header.ClearValue(Control.BackgroundProperty);
            }

            header.PointerEntered += (_, args) =>
            {
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch) return;
                state.Hovered = true;
                Apply();
            };
            header.PointerExited += (_, _) =>
            {
                state.Hovered = false;
                state.Pressed = false;
                Apply();
            };
            header.PointerPressed += (_, args) =>
            {
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch)
                    state.Hovered = false;
                state.Pressed = true;
                Apply();
            };
            header.PointerReleased += (_, _) =>
            {
                state.Pressed = false;
                Apply();
            };
            header.PointerCaptureLost += (_, _) =>
            {
                state.Pressed = false;
                Apply();
            };
            header.ActualThemeChanged += (_, _) =>
            {
                if (state.Hovered || state.Pressed) Apply();
            };
        }

        expander.Loaded += (_, _) => TryBind();
        if (expander.IsLoaded) TryBind();
    }

    private static void ApplyTransparentChevronResources(ResourceDictionary target)
    {
        static void SetKeys(ResourceDictionary dict)
        {
            dict["ExpanderChevronBackground"] = Transparent;
            dict["ExpanderChevronPointerOverBackground"] = Transparent;
            dict["ExpanderChevronPressedBackground"] = Transparent;
            dict["ExpanderChevronBorderBrush"] = Transparent;
            dict["ExpanderChevronBorderPointerOverBrush"] = Transparent;
            dict["ExpanderChevronBorderPressedBrush"] = Transparent;
            dict["ExpanderChevronButtonSize"] = 24d;
            dict["ExpanderChevronMargin"] = new Thickness(9, 0, 14, 0);
        }

        SetKeys(target);
        foreach (var theme in new[] { "Default", "Dark", "Light" })
        {
            if (!target.ThemeDictionaries.TryGetValue(theme, out var existing) || existing is not ResourceDictionary dict)
            {
                dict = new ResourceDictionary();
                target.ThemeDictionaries[theme] = dict;
            }
            SetKeys(dict);
        }
    }

    private static T? FindFirstChild<T>(DependencyObject root) where T : DependencyObject
    {
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) return match;
            var nested = FindFirstChild<T>(child);
            if (nested is not null) return nested;
        }
        return null;
    }

    private static T? FindNamedElement<T>(DependencyObject root, string name) where T : FrameworkElement
    {
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match && match.Name == name) return match;
            var nested = FindNamedElement<T>(child, name);
            if (nested is not null) return nested;
        }
        return null;
    }

    private static Microsoft.UI.Xaml.Controls.Primitives.ToggleButton? FindHeaderButton(DependencyObject root) =>
        FindNamedElement<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>(root, "ExpanderHeader");

    private static Brush? ResolveBrush(FrameworkElement element, string key)
    {
        if (Application.Current?.Resources is { } resources)
        {
            var themeKey = element.ActualTheme == ElementTheme.Light ? "Light" : "Dark";
            if (resources.ThemeDictionaries.TryGetValue(themeKey, out var dictObj)
                && dictObj is ResourceDictionary dict
                && dict.TryGetValue(key, out var themed) && themed is Brush themedBrush)
                return themedBrush;
            if (resources.TryGetValue(key, out var fallback) && fallback is Brush fallbackBrush)
                return fallbackBrush;
        }
        return null;
    }

    private sealed class State
    {
        public Microsoft.UI.Xaml.Controls.Primitives.ToggleButton? Header;
        public bool Hovered;
        public bool Pressed;
    }
}
