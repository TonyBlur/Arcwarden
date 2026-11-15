using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.AnimatedVisuals;
using Microsoft.UI.Xaml.Media;

namespace Bytewarden;

internal static class WindowsIcons
{
    public const string Family = "Segoe Fluent Icons";
    private static readonly FontFamily Font = new(Family);

    public static FontIcon Create(string glyph) => new()
    {
        Glyph = glyph, FontFamily = Font, FontSize = 16, VerticalAlignment = VerticalAlignment.Center,
    };

    public static AnimatedIcon CreateSettings() => new()
    {
        Source = new AnimatedSettingsVisualSource(),
        FallbackIconSource = new FontIconSource { Glyph = "\uE713", FontFamily = Font, FontSize = 16 },
    };
}
