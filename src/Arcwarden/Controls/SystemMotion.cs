using Windows.UI;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal static class SystemMotion
{
    private static readonly UISettings Settings = new();

    internal static bool AnimationsEnabled => Settings.AnimationsEnabled;

    internal static Color BackgroundColor => Settings.GetColorValue(UIColorType.Background);

    internal static Color AccentColor => Settings.GetColorValue(UIColorType.Accent);
}
