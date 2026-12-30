using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Arcwarden;

internal static class WindowsIcons
{
    public const string Family = AppIcons.Family;
    private static readonly FontFamily Font = new(Family);

    public static FontIcon Create(string glyph, double size = 16) => new()
    {
        Glyph = glyph,
        FontFamily = Font,
        FontSize = size,
        VerticalAlignment = VerticalAlignment.Center,
    };
}
