using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private static Element KeycapBadge(string part, bool accent, bool compact = false)
    {
        var large = accent && !compact;
        var winFill = accent ? "TextOnAccentFillColorPrimaryBrush" : "TextFillColorPrimaryBrush";
        Element content = part switch
        {
            "Win" => WindowsKeyLogo(large ? 11 : 10, winFill),
            "Shift" => Glyph(AppIcons.KeyShift, large ? 13 : 11)
                .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
            "Return" or "Enter" => Glyph(AppIcons.KeyReturn, large ? 13 : 11)
                .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
            _ => Caption(part)
                .FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
        };
        var pill = Button(content, null)
            .MinWidth(large ? 30 : 24).Height(large ? 30 : 24)
            .Padding(large ? 9 : 8, 0)
            .CornerRadius(6)
            .AutomationName(part)
            .IsHitTestVisible(false)
            .IsTabStop(false);
        return accent ? pill.AccentButton() : pill;
    }

    private static ContentDialogElement ShortcutsDialog(UiText t, bool commandPaletteEnabled,
        string[]? globalOpenKeyParts, string[]? globalPaletteKeyParts, string[]? globalLockKeyParts, string[]? globalExitKeyParts,
        ElementTheme theme, Action close)
    {
        var items = new List<(string Label, string[][] Combos)>(15);
        if (globalOpenKeyParts is { Length: > 0 })
            items.Add((t.Get("Tray.OpenArcwarden"), [globalOpenKeyParts]));
        if (commandPaletteEnabled)
        {
            string[][] paletteCombos = globalPaletteKeyParts is { Length: > 0 }
                ? [["Ctrl", "K"], globalPaletteKeyParts]
                : [["Ctrl", "K"]];
            items.Add((t.Get("Shortcuts.CommandPalette"), paletteCombos));
        }
        string[][] lockCombos = globalLockKeyParts is { Length: > 0 }
            ? [["Ctrl", "L"], globalLockKeyParts]
            : [["Ctrl", "L"]];
        string[][] exitCombos = globalExitKeyParts is { Length: > 0 }
            ? [["Ctrl", "Q"], globalExitKeyParts]
            : [["Ctrl", "Q"]];
        (string Label, string[][] Combos)[] coreItems =
        [
            (t.Get("Shortcuts.SearchVault"), [["Ctrl", "F"]]),
            (t.Get("Shortcuts.NewLogin"), [["Ctrl", "N"]]),
            (t.Get("Shortcuts.SyncVault"), [["F5"], ["Ctrl", "Shift", "S"]]),
            (t.Get("Shortcuts.LockVault"), lockCombos),
            (t.Get("Shortcuts.OpenGenerator"), [["Ctrl", "G"]]),
            (t.Get("Shortcuts.OpenSettings"), [["Ctrl", ","]]),
            (t.Get("Shortcuts.CopyCredentials"), [["Ctrl", "U"], ["Ctrl", "P"], ["Ctrl", "T"]]),
            (t.Get("Shortcuts.DisplayZoom"), [["Ctrl", "+"], ["Ctrl", "-"], ["Ctrl", "0"]]),
            (t.Get("Shortcuts.AlwaysOnTop"), [["Ctrl", "Shift", "T"]]),
            (t.Get("Shortcuts.CompactMode"), [["Ctrl", "Shift", "C"]]),
            (t.Get("Shortcuts.FullScreen"), [["F11"]]),
            (t.Get("Shortcuts.MinimizeOrHide"), [["Ctrl", "M"], ["Ctrl", "Shift", "M"]]),
            (t.Get("Shortcuts.QuitApp"), exitCombos),
        ];
        items.AddRange(coreItems);

        Element RenderCombos(string[][] combos)
        {
            var children = new List<Element>();
            for (var i = 0; i < combos.Length; i++)
            {
                if (i > 0)
                    children.Add(Caption("/").Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center).Margin(2, 0).WithKey($"sep-{i}"));
                children.Add(HStack(3, combos[i].Select((part, idx) =>
                    KeycapBadge(part, accent: false).WithKey($"k-{i}-{idx}")).ToArray())
                    .VAlign(VerticalAlignment.Center).WithKey($"combo-{i}"));
            }
            return HStack(4, children.ToArray()).VAlign(VerticalAlignment.Center);
        }

        Element ShortcutRow(string label, string[][] combos) =>
            Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Body(label).TextWrapping().VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                RenderCombos(combos).Grid(row: 0, column: 1)) with { ColumnSpacing = 12 })
                .Padding(12, 9).CornerRadius(Radius)
                .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));

        return DialogChrome.Create(t, t.Get("Settings.DesktopShortcuts"),
            FadeScrollList(VStack(4, items.Select(item => ShortcutRow(item.Label, item.Combos).WithKey(item.Label)).ToArray())
                .Padding(0, 0, 8, 0), maxHeight: 420).WithKey("shortcuts-dialog-scroll"),
            theme).Closed(_ => close());
    }
}
