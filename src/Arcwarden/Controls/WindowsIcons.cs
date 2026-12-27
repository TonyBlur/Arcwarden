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

    // Official Microsoft Fluent UI System Icon: ic_fluent_arrow_exit_20_regular.
    private const string ExitIconPath =
        "M3 5.5C3 4.11929 4.11929 3 5.5 3H10V4H5.5C4.67157 4 4 4.67157 4 5.5V14.5C4 15.3284 4.67157 16 5.5 16H10V17H5.5C4.11929 17 3 15.8807 3 14.5V5.5Z" +
        "M12.1464 6.14645C12.3417 5.95118 12.6583 5.95118 12.8536 6.14645L16.3536 9.64645C16.5488 9.84171 16.5488 10.1583 16.3536 10.3536L12.8536 13.8536C12.6583 14.0488 12.3417 14.0488 12.1464 13.8536C11.9512 13.6583 11.9512 13.3417 12.1464 13.1464L14.7929 10.5H7.5C7.22386 10.5 7 10.2761 7 10C7 9.72386 7.22386 9.5 7.5 9.5H14.7929L12.1464 6.85355C11.9512 6.65829 11.9512 6.34171 12.1464 6.14645Z";

    public static FontIcon Create(string glyph, double size = 16) => new()
    {
        Glyph = glyph, FontFamily = Font, FontSize = size, VerticalAlignment = VerticalAlignment.Center,
    };

    public static UIElement CreateExit(double size = 16)
    {
        var px = size.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return (UIElement)XamlReader.Load($$"""
            <Viewbox xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Width="{{px}}" Height="{{px}}" VerticalAlignment="Center">
                <PathIcon Width="20" Height="20" Data="{{ExitIconPath}}" />
            </Viewbox>
            """);
    }

    public static AnimatedIcon CreateSettings() => new()
    {
        Source = new AnimatedSettingsVisualSource(),
        FallbackIconSource = new FontIconSource { Glyph = "\uE713", FontFamily = Font, FontSize = 16 },
    };
}
