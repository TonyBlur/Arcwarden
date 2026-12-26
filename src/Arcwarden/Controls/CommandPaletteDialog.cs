using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record PaletteCommand(string Id, string Title, string? Subtitle, string Glyph, string? Shortcut, Action Invoke);

    private sealed record CommandPaletteProps(
        UiText Text,
        VaultItems? Vault,
        VaultSession Session,
        PaletteCommand[] Commands,
        Action<Guid> OpenItem,
        Action<string> CopyField,
        Action<VaultItem> CopyPassword,
        Action<string, InfoBarSeverity> Notify,
        ElementTheme Theme,
        Func<bool> CanShow,
        Action Close);

    private sealed class CommandPaletteDialog : Component<CommandPaletteProps>
    {
        private sealed record PaletteRow(
            string Key,
            string Title,
            string? Subtitle,
            string Glyph,
            string? Shortcut,
            VaultItem? Item,
            Action Invoke);

        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var (query, setQuery) = UseState("");
            var (selectedIndex, setSelectedIndex) = UseState(0);
            var inputRef = this.UseElementRef<TextBox>();
            var keyHandlerAttached = UseRef(false);
            var dialogFocusAttached = UseRef(false);
            var activeRowsRef = UseRef<PaletteRow[]>([]);
            var selectedRef = UseRef(0);
            var rowElementsRef = UseRef<Dictionary<string, FrameworkElement>>(new());

            void FocusSearchBox()
            {
                if (inputRef.Current is { } box)
                    box.DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low,
                        () => box.Focus(FocusState.Programmatic));
            }

            UseEffect(FocusSearchBox, []);

            var trimmed = query.Trim();
            var rows = new List<PaletteRow>(18);

            var matchedCommands = p.Commands
                .Select(cmd => (Command: cmd, Score: CommandPaletteMatcher.MatchScore(trimmed, cmd.Title, cmd.Subtitle, cmd.Shortcut)))
                .Where(entry => entry.Score > 0)
                .OrderByDescending(entry => entry.Score)
                .Take(trimmed.Length == 0 ? 8 : 6)
                .ToArray();

            var matchedItems = p.Vault is null
                ? []
                : CommandPaletteMatcher.RankVaultItems(p.Vault.Items, trimmed, maxResults: trimmed.Length == 0 ? 6 : 10);

            void ExecuteAndClose(Action action)
            {
                p.Close();
                action();
            }

            void CopyTotp(VaultItem item)
            {
                try
                {
                    if (p.Session.ReadTotp(item.Id, DateTimeOffset.UtcNow) is { } code)
                        p.CopyField(code.Value);
                    else
                        p.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                {
                    p.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                }
            }

            if (trimmed.Length > 0)
            {
                foreach (var item in matchedItems)
                {
                    var subtitle = item.UserName ?? item.OrganizationName ?? ItemType(t, item.Type);
                    rows.Add(new($"item:{item.Id:N}", item.Name, subtitle, ItemGlyph(item.Type), null, item,
                        () => ExecuteAndClose(() => p.OpenItem(item.Id))));
                }
                foreach (var entry in matchedCommands)
                {
                    var cmd = entry.Command;
                    rows.Add(new($"cmd:{cmd.Id}", cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null,
                        () => ExecuteAndClose(cmd.Invoke)));
                }
            }
            else
            {
                foreach (var entry in matchedCommands)
                {
                    var cmd = entry.Command;
                    rows.Add(new($"cmd:{cmd.Id}", cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null,
                        () => ExecuteAndClose(cmd.Invoke)));
                }
                foreach (var item in matchedItems)
                {
                    var subtitle = item.UserName ?? item.OrganizationName ?? ItemType(t, item.Type);
                    rows.Add(new($"item:{item.Id:N}", item.Name, subtitle, ItemGlyph(item.Type), null, item,
                        () => ExecuteAndClose(() => p.OpenItem(item.Id))));
                }
            }

            var safeIndex = rows.Count == 0 ? 0 : Math.Clamp(selectedIndex, 0, rows.Count - 1);
            activeRowsRef.Current = rows.ToArray();
            selectedRef.Current = safeIndex;
            var activeKey = rows.Count > 0 ? rows[safeIndex].Key : "";

            UseEffect(() =>
            {
                if (activeKey.Length > 0 && rowElementsRef.Current.TryGetValue(activeKey, out var selectedElement))
                    selectedElement.StartBringIntoView();
            }, activeKey);

            void OnSearchPreviewKeyDown(object sender, KeyRoutedEventArgs args)
            {
                var list = activeRowsRef.Current;
                if (list.Length == 0) return;
                if (args.Key == VirtualKey.Down)
                {
                    args.Handled = true;
                    setSelectedIndex((selectedRef.Current + 1) % list.Length);
                }
                else if (args.Key == VirtualKey.Up)
                {
                    args.Handled = true;
                    setSelectedIndex((selectedRef.Current - 1 + list.Length) % list.Length);
                }
                else if (args.Key == VirtualKey.Enter)
                {
                    args.Handled = true;
                    var idx = Math.Clamp(selectedRef.Current, 0, list.Length - 1);
                    list[idx].Invoke();
                }
            }

            var searchBox = TextBox(query, next =>
            {
                setQuery(next);
                setSelectedIndex(0);
            })
                .PlaceholderText(t.Get("CommandPalette.Placeholder"))
                .AutomationName(t.Get("CommandPalette.Title"))
                .CornerRadius(Radius)
                .Ref(inputRef)
                .Set(control =>
                {
                    control.MaxLength = 128;
                    if (!keyHandlerAttached.Current)
                    {
                        keyHandlerAttached.Current = true;
                        control.PreviewKeyDown += OnSearchPreviewKeyDown;
                    }
                });

            Element RenderRow(PaletteRow row, int index)
            {
                var active = index == safeIndex;
                Element indicator = Border(null)
                    .Width(3).Height(18).CornerRadius(1.5)
                    .Opacity(active ? 1 : 0)
                    .VAlign(VerticalAlignment.Center).Margin(0, 0, 8, 0).Grid(row: 0, column: 0);
                if (active) indicator = ((BorderElement)indicator).Background(Theme.Ref("AccentFillColorDefaultBrush"));

                Element? trailingButtons = null;
                Element? shortcutBadge = null;
                if (row.Item is { } vaultItem && !vaultItem.RequiresMasterPassword)
                {
                    trailingButtons = HStack(2,
                        vaultItem.UserName is { Length: > 0 } user
                            ? ActionGlyph(t.Get("Vault.CopyUsername"), "\uE77B", () => ExecuteAndClose(() => p.CopyField(user)))
                            : null,
                        vaultItem.CanCopyPassword
                            ? ActionGlyph(t.Get("Vault.CopyPassword"), "\uE192", () => ExecuteAndClose(() => p.CopyPassword(vaultItem)))
                            : null,
                        vaultItem.HasTotp
                            ? ActionGlyph(t.Get("Vault.CopyVerificationCode"), "\uE916", () => ExecuteAndClose(() => CopyTotp(vaultItem)))
                            : null).VAlign(VerticalAlignment.Center);
                }
                else if (!string.IsNullOrEmpty(row.Shortcut))
                {
                    shortcutBadge = Border(Caption(row.Shortcut).Foreground(Theme.SecondaryText))
                        .Padding(7, 2).CornerRadius(4)
                        .Background(Theme.Ref("SubtleFillColorSecondaryBrush"))
                        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"))
                        .VAlign(VerticalAlignment.Center);
                }

                var labelStack = VStack(2,
                    BodyStrong(row.Title).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis),
                    string.IsNullOrEmpty(row.Subtitle) ? null
                        : Caption(row.Subtitle).Foreground(Theme.SecondaryText)
                            .TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis));

                var mainButton = Button(
                    Grid(columns: [GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        indicator,
                        Glyph(row.Glyph, 16).VAlign(VerticalAlignment.Center).Margin(0, 0, 10, 0).Grid(row: 0, column: 1),
                        labelStack.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2),
                        shortcutBadge?.Margin(10, 0, 0, 0).Grid(row: 0, column: 3)),
                    row.Invoke)
                    .SubtleButton().CornerRadius(Radius).Padding(8, 7).BorderThickness(0)
                    .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                    .AutomationName(string.IsNullOrEmpty(row.Subtitle) ? row.Title : $"{row.Title} · {row.Subtitle}")
                    .Grid(row: 0, column: 0);

                var rowGrid = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    mainButton,
                    trailingButtons?.Margin(4, 0, 6, 0).Grid(row: 0, column: 1));

                var container = Border(rowGrid)
                    .CornerRadius(Radius)
                    .Set(border => rowElementsRef.Current[row.Key] = border)
                    .WithKey(row.Key);
                if (active)
                    container = container.Background(Theme.Ref("SubtleFillColorSecondaryBrush"))
                        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));
                return container;
            }

            Element listArea = rows.Count == 0
                ? Surface(Description(t.Get("CommandPalette.NoResults")).HAlign(HorizontalAlignment.Center), 16)
                : ScrollView(VStack(3, rows.Select(RenderRow).ToArray()).Padding(0, 0, 10, 0)).MaxHeight(340);

            var content = VStack(10,
                searchBox,
                listArea,
                Caption(t.Get("CommandPalette.FooterHint")).Foreground(Theme.SecondaryText))
                .MinWidth(340);

            return DialogChrome.Create(t, t.Get("CommandPalette.Title"), content, p.Theme,
                    configure: dialog =>
                    {
                        if (dialogFocusAttached.Current) return;
                        dialogFocusAttached.Current = true;
                        dialog.Opened += (_, _) => FocusSearchBox();
                    },
                    canShow: p.CanShow)
                .Closed(_ => p.Close())
                .WithKey("command-palette");
        }
    }
}
