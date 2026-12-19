using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Layout;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal static class UiStyle
{
    internal const double Radius = 8;
    internal const double ActionGlyphSize = 32;
    internal const double ActionGlyphIconSize = 16;

    internal static Element Glyph(string glyph, double size = 16) => Icon(FontIcon(glyph, WindowsIcons.Family, size));

    internal static ButtonElement ActionGlyph(string label, string glyph, Action? action = null) =>
        Button(Glyph(glyph, ActionGlyphIconSize), action).Width(ActionGlyphSize).Height(ActionGlyphSize).Padding(4).SubtleButton()
            .CornerRadius(Radius).AutomationName(label).ToolTip(label);

    internal const double PagePadding = 24;
    private const double ToolPageWidth = 960;

    internal static ScrollViewerElement ToolPage(StackElement content) =>
        (ScrollViewer(content.Padding(PagePadding).MaxWidth(ToolPageWidth).HAlign(HorizontalAlignment.Stretch)) with
        {
            HorizontalScrollMode = ScrollMode.Disabled,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        }).HorizontalContentAlignment(HorizontalAlignment.Stretch);

    internal static FlexElement WrapActions(params Element?[] actions) =>
        FlexRow(actions) with { Wrap = FlexWrap.Wrap, AlignItems = FlexAlign.Center, RowGap = 8, ColumnGap = 8 };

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
            if (native.Children.Count != columns.Length
                || native.Children[textColumn] is not FrameworkElement text
                || native.Children[actionColumn] is not FrameworkElement trailing) return;
            var compact = width > 0 && width < stackBelow;
            Microsoft.UI.Xaml.Controls.Grid.SetColumnSpan(text, compact ? 2 : 1);
            Microsoft.UI.Xaml.Controls.Grid.SetRow(trailing, compact ? 1 : 0);
            Microsoft.UI.Xaml.Controls.Grid.SetColumn(trailing, compact ? 0 : actionColumn);
            Microsoft.UI.Xaml.Controls.Grid.SetColumnSpan(trailing, compact ? columns.Length : 1);
            native.RowSpacing = compact ? 8 : 0;
        }
    }

    internal static readonly Lazy<Style> CriticalActionStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button"
               BasedOn="{StaticResource DefaultButtonStyle}">
            <Setter Property="CornerRadius" Value="8" />
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCriticalBrush}" />
        </Style>
        """));
}
