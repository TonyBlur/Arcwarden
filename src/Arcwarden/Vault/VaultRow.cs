using System.Runtime.CompilerServices;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private const double VaultRowActionGap = 2;
    private const double VaultRowPadding = 10;
    private const double VaultRowEndMargin = 2;
    private const double VaultRowNamePadding = 8;
    private const double VaultRowNameBorder = 1;
    private const double VaultRowIconSize = 32;
    private const double VaultRowIconGap = 10;
    private const double VaultRowActionsMargin = 6;
    private const double VaultRowActionsWidth = 3 * ActionGlyphSize + 2 * VaultRowActionGap;
    private const double VaultRowQuickCopyActionsWidth = 6 * ActionGlyphSize + 5 * VaultRowActionGap;
    private const double VaultRowDateColumnWidth = 144;
    private const double VaultRowDateColumnGap = 12;

    private static GridElement VaultListViewport(Element list, PageScrollPosition scrollPosition,
        Action<Border>? configure = null) =>
        Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
            Border(list).Set(control =>
            {
                scrollPosition.Attach(control);
                configure?.Invoke(control);
            }).Grid(row: 0, column: 0),
            Border(null).Set(ScrollEdgeFade.AttachList).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0));

    private static CheckBoxElement VaultSelectionBox(CheckBoxElement box, string label, bool enabled) =>
        box.MinWidth(30).Width(30).VAlign(VerticalAlignment.Center).Margin(0, 0, 4, 0)
            .AutomationName(label).IsEnabled(enabled);

    private sealed record VaultRowProps(VaultProps Vault, VaultItem Item, bool Selected, bool Editing, bool Checked, bool ShowQuickCopy,
        bool ShowModifiedColumn, bool ShowCreatedColumn, bool CanAddToAnyCollection, double MiddleViewportWidth, bool CanScrollMiddleColumns,
        VaultColumnScroll ColumnScroll,
        Action View, Action Edit, Action CloneItem, Action Delete, Action Attachments, Action ChangeOwnership, Action Share, Action<bool, bool> Check,
        Action<VaultMutation> Mutate, Action CopyPassword, Action CopyTotp, Action<string> CopyField, Action<string> CopyItemField);

    private sealed class VaultRow : Component<VaultRowProps>
    {
        public override Element Render()
        {
            var p = Props;
            var vault = p.Vault;
            var t = vault.Text;
            var item = p.Item;
            var more = this.UseElementRef<Button>();
            var website = WebsiteUri(item.Website);
            var subtitle = item.UserName ?? ItemType(t, item.Type);
            var accessibleLabel = item.RequiresMasterPassword
                ? $"{item.Name}, {subtitle}, {t.Get("Editor.MasterPasswordRePrompt")}"
                : $"{item.Name}, {subtitle}";
            var name = RowLabel(Button(Grid(columns: [GridSize.Px(VaultRowIconSize), GridSize.Star()], rows: [GridSize.Auto],
                    IconFor(vault.Account, item, VaultRowIconSize).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    VStack(3, Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        BodyStrong(item.Name).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis).Grid(row: 0, column: 0),
                        item.RequiresMasterPassword ? Glyph(AppIcons.Lock, 12).Margin(6, 0, 0, 0).VAlign(VerticalAlignment.Center)
                            .ToolTip(t.Get("Editor.MasterPasswordRePrompt")).Grid(row: 0, column: 1) : null)
                        .HAlign(HorizontalAlignment.Left),
                        Caption(subtitle).Foreground(Theme.SecondaryText)
                            .TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis),
                        item.OrganizationName is null ? null : Caption(item.OrganizationName).Foreground(Theme.SecondaryText)
                            .TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis)).Margin(VaultRowIconGap, 0, 0, 0).Grid(row: 0, column: 1)), p.View)
                .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                .AutomationName(accessibleLabel).CornerRadius(Radius).Padding(VaultRowNamePadding)
                .BorderThickness(VaultRowNameBorder).IsEnabled(!p.Editing)
                .Set(button => button.Tag = VaultListKeyboard.Target.Open));

            var actions = new List<VaultAction>
            {
                new(t.Format("Vault.ViewItem", t.InSentence(ItemKind(t, item.Type))), AppIcons.Info, p.View),
            };
            if (item.CanShare && !vault.Busy)
                actions.Add(new(t.Get("Sharing.ShareViaLink"), AppIcons.Share, p.Share));
            var archive = !vault.Busy && !item.IsDeleted && item.CanArchive
                ? new VaultAction(item.IsArchived ? t.Get("Vault.Unarchive") : t.Get("Settings.Archive"), AppIcons.Archive,
                    () => p.Mutate(item.IsArchived ? VaultMutation.Unarchive : VaultMutation.Archive))
                : null;
            if (item.CanModify && !vault.Busy)
            {
                if (item.IsDeleted)
                {
                    if (item.Editable) actions.Add(new(t.Get("Common.Edit"), AppIcons.Edit, p.Edit));
                    if (item.CanReadSensitive) actions.Add(new(t.Get("Common.Attachments"), AppIcons.Attach, p.Attachments));
                    if (item.CanRestore) actions.Add(new(t.Get("Vault.Restore"), AppIcons.Restore, () => p.Mutate(VaultMutation.Restore)));
                    if (item.CanDelete) actions.Add(new(DeleteLabel(t, permanent: true), AppIcons.Delete, p.Delete, Destructive: true));
                }
                else
                {
                    if (item.CanFavorite) actions.Add(new(item.Favorite ? t.Get("Vault.RemoveFromFavorites") : t.Get("Editor.Favorite"),
                        item.Favorite ? AppIcons.StarOff : AppIcons.Star, () => p.Mutate(VaultMutation.Favorite)));
                    if (item.Editable) actions.Add(new(t.Get("Common.Edit"), AppIcons.Edit, p.Edit));
                    if (item.CanReadSensitive) actions.Add(new(t.Get("Common.Attachments"), AppIcons.Attach, p.Attachments));
                    if (item.CanClone) actions.Add(new(t.Get("Vault.Clone"), AppIcons.Copy, p.CloneItem));
                    if (item is { Editable: true, IsArchived: false, CanReadSensitive: true, OrganizationId: not null })
                        actions.Add(new(t.Get("Ownership.EditCollections"), AppIcons.Folder, p.ChangeOwnership));
                    else if (item is { Editable: true, IsArchived: false, CanReadSensitive: true, OrganizationId: null }
                        && p.CanAddToAnyCollection)
                        actions.Add(new(t.Get("Ownership.MoveToOrganization"), AppIcons.MoveFolder, p.ChangeOwnership));
                    if (archive is not null) actions.Add(archive);
                    if (item.CanDelete) actions.Add(new(t.Get("Common.Delete"), AppIcons.Delete, p.Delete, Destructive: true));
                }
            }
            else
            {
                if (item.CanReadSensitive) actions.Add(new(t.Get("Common.Attachments"), AppIcons.Attach, p.Attachments));
                if (archive is not null) actions.Add(archive);
            }

            var username = item.UserName is { Length: > 0 } user
                ? new VaultAction(t.Get("Vault.CopyUsername"), AppIcons.Person, () => p.CopyField(user)) : null;
            var password = item.CanCopyPassword
                ? new VaultAction(t.Get("Vault.CopyPassword"), AppIcons.Key, p.CopyPassword) : null;
            var code = item.HasTotp
                ? new VaultAction(t.Get("Vault.CopyVerificationCode"), AppIcons.Timer, p.CopyTotp) : null;
            var quickCopyActive = p.ShowQuickCopy && !p.Editing;
            var hasQuickCopy = quickCopyActive && (username is not null || password is not null || code is not null);

            var copy = new List<VaultAction>();
            if (!quickCopyActive && username is not null) copy.Add(username);
            if (!quickCopyActive && password is not null) copy.Add(password);
            if (item.Website is { Length: > 0 } address)
                copy.Add(new(t.Get("Vault.CopyWebsite"), AppIcons.Globe, () => p.CopyField(address)));
            if (!quickCopyActive && code is not null) copy.Add(code);
            foreach (var field in item.CopyFields ?? [])
            {
                var label = VaultEditor.FieldLabel(t, field);
                copy.Add(new(t.Format("Vault.CopyField", label), AppIcons.Copy, () => p.CopyItemField(field)));
            }

            static ButtonElement? QuickButton(VaultAction? action, string key) =>
                action is null ? null : ActionGlyph(action.Text, action.Glyph, action.Invoke).WithKey(key);

            Element? copyControl;
            if (quickCopyActive && copy.Count == 1)
            {
                var single = copy[0];
                copyControl = ActionGlyph(single.Text, single.Glyph, single.Invoke)
                    .WithKey("copy-single")
                    .Set(control => control.Flyout = null);
            }
            else if (hasQuickCopy && copy.Count == 0)
            {
                copyControl = null;
            }
            else
            {
                copyControl = ActionMenu(ActionGlyph(t.Get("Common.Copy"), AppIcons.Copy)
                    .IsEnabled(!p.Editing && copy.Count > 0), copy).WithKey("copy-menu");
            }

            static Element DateCell(UiText text, DateTimeOffset? value, int column)
            {
                if (value is not { } timestamp)
                {
                    return Caption("—").Foreground(Theme.SecondaryText)
                        .TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis)
                        .Margin(VaultRowDateColumnGap, 0, 0, 0)
                        .VAlign(VerticalAlignment.Center).HAlign(HorizontalAlignment.Left)
                        .Grid(row: 0, column: column);
                }
                var (shortLabel, fullLabel) = FormatCachedDate(text, timestamp);
                return Caption(shortLabel).Foreground(Theme.SecondaryText)
                    .TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis)
                    .Margin(VaultRowDateColumnGap, 0, 0, 0)
                    .VAlign(VerticalAlignment.Center).HAlign(HorizontalAlignment.Left)
                    .Grid(row: 0, column: column)
                    .ToolTip(fullLabel);
            }

            var wantsDateColumns = p.ShowModifiedColumn || p.ShowCreatedColumn;
            var hasDateColumns = wantsDateColumns && p.MiddleViewportWidth > 0.5;
            Element? middleColumns = null;
            if (wantsDateColumns)
            {
                var dateCols = new List<GridSize>(2);
                var dateCells = new List<Element?>(2);
                var colIdx = 0;
                if (p.ShowModifiedColumn)
                {
                    dateCols.Add(GridSize.Px(VaultRowDateColumnWidth));
                    dateCells.Add(DateCell(t, item.Modified, colIdx++));
                }
                if (p.ShowCreatedColumn)
                {
                    dateCols.Add(GridSize.Px(VaultRowDateColumnWidth));
                    dateCells.Add(DateCell(t, item.Created, colIdx++));
                }
                var stripWidth = dateCols.Count * VaultRowDateColumnWidth;
                var strip = Grid(columns: dateCols.ToArray(), rows: [GridSize.Star()], dateCells.ToArray())
                    .Width(stripWidth).HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Stretch);
                middleColumns = p.CanScrollMiddleColumns
                    ? Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                            Border(Border(strip).HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Stretch))
                                .HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Stretch).Grid(row: 0, column: 0),
                            Border(null).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0))
                        .WithKey("middle-scroll")
                        .Width(p.MiddleViewportWidth)
                        .IsVisible(hasDateColumns)
                        .VAlign(VerticalAlignment.Stretch)
                        .Set(host => p.ColumnScroll.AttachViewport(host))
                        .Grid(row: 0, column: 2)
                    : strip.WithKey("middle-static")
                        .Width(p.MiddleViewportWidth)
                        .IsVisible(hasDateColumns)
                        .VAlign(VerticalAlignment.Stretch)
                        .Grid(row: 0, column: 2);
            }

            GridSize[] rowColumns = wantsDateColumns
                ? [GridSize.Auto, GridSize.Star(), GridSize.Px(p.MiddleViewportWidth),
                    hasDateColumns
                        ? GridSize.Px((p.ShowQuickCopy ? VaultRowQuickCopyActionsWidth : VaultRowActionsWidth) + VaultRowActionsMargin)
                        : GridSize.Auto]
                : [GridSize.Auto, GridSize.Star(), GridSize.Auto];

            var actionColumn = wantsDateColumns ? 3 : 2;
            var row = Grid(columns: rowColumns, rows: [GridSize.Auto],
                VaultSelectionBox(CheckBox(p.Checked, check => p.Check(check, VaultListKeyboard.IsDown(Windows.System.VirtualKey.Shift))),
                    t.Format("Vault.SelectItem", item.Name), !p.Editing && !vault.Busy && CanSelectForBatch(item))
                    .Set(box => box.Tag = VaultListKeyboard.Target.Check).Grid(row: 0, column: 0),
                name.Grid(row: 0, column: 1),
                middleColumns,
                HStack(VaultRowActionGap,
                    ActionGlyph(t.Get("Vault.OpenWebsite"), AppIcons.OpenExternal, () => OpenWebsite(website))
                        .IsEnabled(!p.Editing && website is not null),
                    hasQuickCopy ? QuickButton(username, "quick-username") : null,
                    hasQuickCopy ? QuickButton(password, "quick-password") : null,
                    hasQuickCopy ? QuickButton(code, "quick-code") : null,
                    copyControl,
                    ActionMenu(ActionGlyph(t.Get("Vault.MoreActions"), AppIcons.MoreHorizontal).IsEnabled(!p.Editing), actions, more))
                .Margin(VaultRowActionsMargin, 0, 0, 0)
                .HAlign(HorizontalAlignment.Right).VAlign(VerticalAlignment.Center)
                .Set(panel =>
                {
                    panel.Tag = VaultRowActionsTag;
                    panel.Background ??= TransparentHitBrush;
                })
                .Grid(row: 0, column: actionColumn));
            return HighlightVaultRow(Border(row).Padding(VaultRowPadding, 0).CornerRadius(Radius)
                .Margin(0, 0, VaultRowEndMargin, 4), p.Selected)
                .Set(control =>
                {
                    p.ColumnScroll.AttachWheelHost(control);
                    VaultRowTapHandler.For(control).Update(p.View, p.Editing);
                })
                .OnRightTapped((sender, args) =>
                {
                    if (!p.Editing && more.Current is { IsEnabled: true } button && sender is UIElement target)
                        args.Handled = VaultActionMenu.ShowContext(button, target, args.GetPosition(target),
                            touchInput: args.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch);
                });
        }
    }

    private static BorderElement HighlightVaultRow(BorderElement row, bool selected = false) =>
        row.Set(control => VaultRowHighlight.For(control).SetSelected(selected));

    private sealed class VaultRowHighlight
    {
        private static readonly ConditionalWeakTable<Border, VaultRowHighlight> Rows = new();
        private static readonly Style Normal = RowStyle("SubtleFillColorTransparentBrush");
        private static readonly Style Highlighted = RowStyle("SubtleFillColorSecondaryBrush");
        private readonly Border _row;
        private bool _selected;
        private bool _hovered;

        private VaultRowHighlight(Border row)
        {
            _row = row;
            row.PointerEntered += (_, args) =>
            {
                if (args.Pointer.PointerDeviceType != Microsoft.UI.Input.PointerDeviceType.Touch)
                    SetHovered(true);
            };
            row.PointerExited += (_, _) => SetHovered(false);
            row.Unloaded += (_, _) => SetHovered(false);
        }

        internal static VaultRowHighlight For(Border row) => Rows.GetValue(row, static control => new(control));

        internal void SetSelected(bool selected)
        {
            _selected = selected;
            Apply();
        }

        private void SetHovered(bool hovered)
        {
            _hovered = hovered;
            Apply();
        }

        private void Apply()
        {
            var style = _selected || _hovered ? Highlighted : Normal;
            if (_row.Style != style) _row.Style = style;
        }

        private static Style RowStyle(string brush) => (Style)XamlReader.Load($$"""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Border">
                <Setter Property="Background" Value="{ThemeResource {{brush}}}"/>
            </Style>
            """);
    }

    private static readonly object VaultRowActionsTag = new();
    private static readonly SolidColorBrush TransparentHitBrush = new(Microsoft.UI.Colors.Transparent);
    private static readonly Dictionary<(long LocalMinute, string Culture), (string Short, string Full)> DateFormatCache = new();

    private static void ClearDateFormatCache() => DateFormatCache.Clear();

    private static (string Short, string Full) FormatCachedDate(UiText text, DateTimeOffset value)
    {
        var local = value.ToLocalTime();
        var key = (local.Ticks / TimeSpan.TicksPerMinute, text.Culture.Name);
        if (DateFormatCache.TryGetValue(key, out var cached)) return cached;
        if (DateFormatCache.Count >= 512) DateFormatCache.Clear();
        cached = (local.ToString("g", text.Culture), local.ToString("f", text.Culture));
        DateFormatCache[key] = cached;
        return cached;
    }

    private sealed class VaultRowTapHandler
    {
        private static readonly ConditionalWeakTable<Border, VaultRowTapHandler> Rows = new();
        private readonly Border _row;
        private Action? _view;
        private bool _editing;

        private VaultRowTapHandler(Border row)
        {
            _row = row;
            row.Tapped += OnTapped;
        }

        internal static VaultRowTapHandler For(Border row) => Rows.GetValue(row, static control => new(control));

        internal void Update(Action view, bool editing)
        {
            _view = view;
            _editing = editing;
        }

        private void OnTapped(object sender, Microsoft.UI.Xaml.Input.TappedRoutedEventArgs args)
        {
            if (args.Handled || _editing || _view is null) return;
            for (var current = args.OriginalSource as DependencyObject; current is not null && !ReferenceEquals(current, _row);
                 current = VisualTreeHelper.GetParent(current))
            {
                if (current is Microsoft.UI.Xaml.Controls.Primitives.ButtonBase
                    || (current is FrameworkElement element && ReferenceEquals(element.Tag, VaultRowActionsTag)))
                    return;
            }
            args.Handled = true;
            _view();
        }
    }

    private static ButtonElement RowLabel(ButtonElement button) => button.SubtleButton().Set(control =>
    {
        if (control.Resources.ContainsKey("SubtleButtonBackgroundPointerOver")) return;
        control.Resources["SubtleButtonBackgroundPointerOver"] = TransparentHitBrush;
        control.Resources["SubtleButtonBorderBrushPointerOver"] = TransparentHitBrush;
        control.Resources["SubtleButtonBackgroundPressed"] = TransparentHitBrush;
        control.Resources["SubtleButtonBorderBrushPressed"] = TransparentHitBrush;
    });
}
