using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.AnimatedVisuals;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;

namespace Arcwarden;

internal static class WindowsIcons
{
    public const string Family = "Segoe Fluent Icons";
    private static readonly FontFamily Font = new(Family);

    // Official Microsoft Fluent UI System Icon (ic_fluent_arrow_exit_20_regular), normalized to a tight 14x14 box
    // so it matches Segoe Fluent Icons optical size and stroke weight at 16px.
    private const string ExitIconPath =
        "M0.25 2.5C0.25 1.11929 1.36929 0 2.75 0H7.25V1H2.75C1.92157 1 1.25 1.67157 1.25 2.5V11.5C1.25 12.3284 1.92157 13 2.75 13H7.25V14H2.75C1.36929 14 0.25 12.8807 0.25 11.5V2.5Z" +
        "M9.3964 3.14645C9.5917 2.95118 9.9083 2.95118 10.1036 3.14645L13.6036 6.64645C13.7988 6.84171 13.7988 7.1583 13.6036 7.3536L10.1036 10.8536C9.9083 11.0488 9.5917 11.0488 9.3964 10.8536C9.2012 10.6583 9.2012 10.3417 9.3964 10.1464L12.0429 7.5H4.75C4.47386 7.5 4.25 7.2761 4.25 7C4.25 6.72386 4.47386 6.5 4.75 6.5H12.0429L9.3964 3.85355C9.2012 3.65829 9.2012 3.34171 9.3964 3.14645Z";

    public static FontIcon Create(string glyph, double size = 16) => new()
    {
        Glyph = glyph, FontFamily = Font, FontSize = size, VerticalAlignment = VerticalAlignment.Center,
    };

    public static UIElement CreateExit(double size = 16)
    {
        var box = size.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var visual = (size * 15.0 / 16.0).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return (UIElement)XamlReader.Load($$"""
            <Grid xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Width="{{box}}" Height="{{box}}" VerticalAlignment="Center">
                <Viewbox Width="{{visual}}" Height="{{visual}}" HorizontalAlignment="Center" VerticalAlignment="Center">
                    <PathIcon Width="14" Height="14" Data="{{ExitIconPath}}" />
                </Viewbox>
            </Grid>
            """);
    }

    public static AnimatedIcon CreateSettings() => new()
    {
        Source = new AnimatedSettingsVisualSource(),
        FallbackIconSource = new FontIconSource { Glyph = "\uE713", FontFamily = Font, FontSize = 16 },
    };
}
