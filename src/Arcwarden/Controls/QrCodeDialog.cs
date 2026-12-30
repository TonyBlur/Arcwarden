using Arcwarden.Core;
using Microsoft.UI;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal static class QrCodeDialog
{
    public static ContentDialogElement Create(UiText t, string title, string? subtitle, string hint,
        string payload, string copyLabel, Action<string> copy, ElementTheme theme, Action onClosed,
        Func<bool>? canShow = null)
    {
        var matrix = QrCodeMatrix.TryEncode(payload);
        var content = VStack(12,
            string.IsNullOrWhiteSpace(subtitle) ? null : BodyStrong(subtitle).TextWrapping(),
            matrix is null
                ? Body(t.Get("QrCode.PayloadTooLong")).Foreground(Theme.SecondaryText).TextWrapping()
                : new XamlHostElement(() => BuildVectorQr(matrix))
                    .WithKey($"qr:{matrix.Version}:{payload.GetHashCode()}")
                    .AutomationName(title)
                    .HAlign(HorizontalAlignment.Center),
            Body(hint).Foreground(Theme.SecondaryText).TextWrapping(),
            Button(HStack(8, Glyph(AppIcons.Copy), Body(copyLabel)), () => copy(payload))
                .AutomationName(copyLabel).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch)
                .HorizontalContentAlignment(HorizontalAlignment.Center));

        return DialogChrome.Create(t, title, content, theme, canShow: canShow)
            .Closed(_ => onClosed());
    }

    private static FrameworkElement BuildVectorQr(QrCodeMatrix matrix)
    {
        var size = matrix.Size;
        var geometry = new PathGeometry { FillRule = FillRule.Nonzero };
        for (var r = 0; r < size; r++)
        {
            var c = 0;
            while (c < size)
            {
                if (!matrix[r, c]) { c++; continue; }
                // Merge contiguous horizontal dark modules into one rectangle figure to keep vector geometry compact.
                var start = c;
                while (c < size && matrix[r, c]) c++;
                var figure = new PathFigure
                {
                    StartPoint = new Point(start, r),
                    IsClosed = true,
                    IsFilled = true,
                };
                figure.Segments.Add(new LineSegment { Point = new Point(c, r) });
                figure.Segments.Add(new LineSegment { Point = new Point(c, r + 1) });
                figure.Segments.Add(new LineSegment { Point = new Point(start, r + 1) });
                geometry.Figures.Add(figure);
            }
        }

        var path = new Microsoft.UI.Xaml.Shapes.Path
        {
            Data = geometry,
            Fill = new SolidColorBrush(Colors.Black),
            Width = size,
            Height = size,
            Stretch = Stretch.Uniform,
        };
        var viewbox = new Viewbox
        {
            Child = path,
            Stretch = Stretch.Uniform,
            Width = 212,
            Height = 212,
        };
        return new Border
        {
            Child = viewbox,
            Width = 244,
            Height = 244,
            Padding = new Thickness(16),
            CornerRadius = new CornerRadius(10),
            Background = new SolidColorBrush(Colors.White),
        };
    }
}
