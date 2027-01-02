using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private const int FolderCardHeight = 54;

    private sealed record PersonalFoldersProps(UiText Text, VaultItems Vault, PageScrollPosition ScrollPosition,
        Action<string> Navigate, Action Create, bool CanCreate);

    private sealed class PersonalFoldersPage : Component<PersonalFoldersProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var roots = UseMemo(() => VaultFolderHierarchy.Build(p.Vault.Folders, StringComparer.Create(t.Culture, ignoreCase: true)),
                p.Vault.Folders, t.Culture);
            var totals = UseMemo(() => VaultFolderHierarchy.CountActiveItems(roots, p.Vault.Items), roots, p.Vault.Items);
            var title = TrailingActionRow(null, Title(t.Get("Vault.FilterMyFolders")),
                IconButton(t.Get("Vault.NewFolder"), AppIcons.Add, p.Create).AccentButton().IsEnabled(p.CanCreate), stackBelow: 340);
            var list = roots.Count == 0 ? EmptyState(AppIcons.Folder, null, t.Get("Vault.NoPersonalFolders")).VAlign(VerticalAlignment.Top)
                : VaultListViewport(LazyVStack(roots, node => node.Folder.Id.ToString("N"), (node, _) =>
                    FolderButton(t, node, id => p.Navigate(FolderRoute(id)), enabled: true, total: totals[node.Folder.Id]).Margin(0, 0, 0, 6)), p.ScrollPosition);
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                title.Grid(row: 0, column: 0), list.Margin(0, 16, 0, 0).Grid(row: 1, column: 0)).Padding(PagePadding);
        }
    }

    private sealed record SharedFoldersProps(UiText Text, VaultItems Vault, IReadOnlyList<VaultSharedFolderTree> Trees,
        PageScrollPosition ScrollPosition, Action<Guid> OpenFolder, IReadOnlyList<Guid> Pins, Action<Guid, bool> SetPin, Action? Create,
        Action<Guid[]> DeleteFolders, Action<Guid[]> ManageAccess, Material Material, bool Busy);

    private sealed class SharedFoldersPage : Component<SharedFoldersProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var comparer = StringComparer.Create(t.Culture, ignoreCase: true);
            var rows = UseMemo(() => p.Trees.SelectMany(tree => tree.Roots.Select(folder => (Folder: folder, Owner: tree.Organization.Name)))
                .OrderBy(entry => entry.Folder.Label, comparer).ThenBy(entry => entry.Owner, comparer)
                .ThenBy(entry => entry.Folder.Folder.Id).ToArray(), p.Trees, t.Culture);
            var totals = UseMemo(() => VaultSharedFolders.CountActiveItems(p.Trees, p.Vault.Items), p.Trees, p.Vault.Items);
            var canSelect = UseMemo(() => p.Vault.Collections.Any(CanSelectSharedFolder), p.Vault.Collections);
            var (selecting, setSelecting) = UseState(false);
            UseEffect(() =>
            {
                if (selecting && !canSelect) setSelecting(false);
            }, selecting, canSelect);
            if (selecting && canSelect)
                return new ComponentElement(typeof(SharedFolderSelection), new SharedFolderSelectionProps(p, () => setSelecting(false)))
                    .WithKey("select-shared-folders");

            var list = rows.Length == 0 ? EmptyState(AppIcons.Vault, null, t.Get("Vault.NoSharedFolders")).VAlign(VerticalAlignment.Top)
                : VaultListViewport(LazyVStack(rows, entry => entry.Folder.Folder.Id.ToString("N"), (entry, _) =>
                {
                    var id = entry.Folder.Folder.Id;
                    return Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        FolderButton(t, entry.Folder, p.OpenFolder, enabled: true, total: totals[id], owner: entry.Owner)
                            .Grid(row: 0, column: 0),
                        PinFolderButton(t, id, p.Pins, p.SetPin).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1))
                        .Margin(0, 0, 0, 6) with { ColumnSpacing = 8 };
                }), p.ScrollPosition);
            var title = Title(t.Get("Vault.FilterSharedFolders"));
            Element header = p.Create is null && !canSelect ? title : TrailingActionRow(null, title, WrapActions(
                !canSelect ? null : IconButton(t.Get("Vault.SelectSharedFolders"), AppIcons.SelectAll, () => setSelecting(true)).IsEnabled(!p.Busy),
                p.Create is null ? null : IconButton(t.Get("Vault.NewSharedFolder"), AppIcons.Add, p.Create).AccentButton().IsEnabled(!p.Busy)),
                stackBelow: 340);
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                header.Grid(row: 0, column: 0),
                list.Margin(0, 16, 0, 0).Grid(row: 1, column: 0)).Padding(PagePadding);
        }
    }

    private static bool CanSelectSharedFolder(VaultCollection folder) =>
        !folder.IsDefault && (folder.CanEdit || folder.CanDelete);

    private static ButtonElement PinFolderButton(UiText t, Guid id, IReadOnlyList<Guid> pins, Action<Guid, bool> set)
    {
        var pinned = pins.Contains(id);
        return ActionGlyph(t.Get(pinned ? "Vault.UnpinFolder" : "Vault.PinFolder"), pinned ? AppIcons.PinOff : AppIcons.Pin, () => set(id, !pinned));
    }

    private sealed record FolderChildrenProps(UiText Text, string ParentLabel, IReadOnlyList<VaultFolderNode> Children,
        Action<Guid> OpenFolder, bool Enabled, int PreviewRows);

    private sealed class FolderChildren : Component<FolderChildrenProps>
    {
        private const int Gap = 8;

        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var (columns, setColumns) = UseState(1);
            var (expanded, setExpanded) = UseState(false);
            var active = UseRef(true);
            UseEffect(() => () => active.Current = false, []);
            var rows = UseMemo(() => p.Children.Chunk(columns).ToArray(), p.Children, columns);
            var visibleColumns = Enumerable.Repeat(GridSize.Star(), columns).ToArray();
            Element Row(VaultFolderNode[] children) => Grid(columns: visibleColumns, rows: [GridSize.Auto],
                children.Select((child, index) => FolderButton(t, child, p.OpenFolder, p.Enabled)
                    .Grid(row: 0, column: index).WithKey(child.Folder.Id.ToString("N"))).ToArray()) with { ColumnSpacing = Gap };

            var hasMore = rows.Length > p.PreviewRows;
            var useScroll = expanded && hasMore;
            Element cards = useScroll
                ? LazyVStack(rows, row => row[0].Folder.Id.ToString("N"), (row, _) => Row(row).Margin(0, 0, Gap, Gap))
                    .Height(p.PreviewRows * (FolderCardHeight + Gap))
                : VStack(Gap, rows.Take(p.PreviewRows).Select(row => Row(row).WithKey(row[0].Folder.Id.ToString("N"))).ToArray());
            var title = t.Format("Vault.FoldersIn", p.ParentLabel, p.Children.Count);
            return VStack(Gap,
                Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    BodyStrong(title).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis)
                        .ToolTip(title).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    !hasMore ? null : Button(t.Get(useScroll ? "Vault.ShowFewerFolders" : "Vault.ShowAllFolders"),
                        () => setExpanded(!useScroll)).SubtleButton().CornerRadius(Radius).Grid(row: 0, column: 1))
                    with { ColumnSpacing = Gap },
                cards).OnSizeChanged((sender, args) =>
                {
                    var nextColumns = Math.Clamp((int)((args.NewSize.Width + Gap) / 200), 1, 3);
                    if (nextColumns != columns && sender is FrameworkElement element)
                        element.DispatcherQueue?.TryEnqueue(() => { if (active.Current) setColumns(nextColumns); });
                });
        }
    }

    private static ButtonElement FolderButton(UiText t, VaultFolderNode node, Action<Guid> openFolder, bool enabled,
        int? total = null, string? owner = null)
    {
        var count = node.Children.Count;
        var nested = count == 0 ? null : t.Format(count == 1 ? "Vault.NestedFolderOne" : "Vault.NestedFolderCount", count);
        var items = total is null ? null : t.Format(total == 1 ? "Vault.FolderItemOne" : "Vault.FolderItemCount", total);
        var subtitle = string.Join(" · ", new[] { owner, nested }.OfType<string>());
        var label = VStack(2,
            Body(node.Label).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis),
            subtitle.Length == 0 ? null : Caption(subtitle).TextWrapping(TextWrapping.NoWrap)
                .TextTrimming(TextTrimming.CharacterEllipsis).Foreground(Theme.SecondaryText))
            .VAlign(VerticalAlignment.Center);
        return Button(Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Glyph(AppIcons.Folder, 20).Grid(row: 0, column: 0), label.Grid(row: 0, column: 1),
                items is null ? null : Caption(items).Foreground(Theme.SecondaryText)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2)) with { ColumnSpacing = 10 },
                () => openFolder(node.Folder.Id)).Height(FolderCardHeight).Padding(12, 4).CornerRadius(Radius)
            .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
            .AutomationName(node.Label).ToolTip(node.Folder.Name).ItemStatus(string.Join(", ", new[] { owner, nested, items }.OfType<string>()))
            .IsEnabled(enabled);
    }

    private static Element FolderPathBar(UiText t, string rootLabel, Action openRoot, IReadOnlyList<VaultFolderNode> path,
        Action<Guid> openFolder, bool enabled, (string Label, Action Open)? owner = null)
    {
        Element Link(string label, string tooltip, Action invoke) =>
            Button(Caption(label).TextTrimming(TextTrimming.CharacterEllipsis), invoke)
                .AutomationName(label).ToolTip(tooltip).SubtleButton().CornerRadius(Radius).IsEnabled(enabled)
                .MaxWidth(160).Padding(6, 2);
        var links = new List<Element> { Link(rootLabel, rootLabel, openRoot) };
        if (owner is { } organization)
        {
            links.Add(Glyph(AppIcons.ChevronRight, 10));
            links.Add(Link(organization.Label, organization.Label, organization.Open));
        }
        var firstVisible = Math.Max(0, path.Count - 3);
        if (firstVisible > 0)
        {
            links.Add(Glyph(AppIcons.ChevronRight, 10));
            links.Add(ActionMenu(ActionGlyph(t.Get("Vault.FolderAncestors"), AppIcons.MoreHorizontal).IsEnabled(enabled),
                path.Take(firstVisible).Select(node => new VaultAction(node.Label, AppIcons.Folder,
                    () => openFolder(node.Folder.Id))).ToArray()));
        }
        for (var index = firstVisible; index < path.Count - 1; index++)
        {
            var node = path[index];
            links.Add(Glyph(AppIcons.ChevronRight, 10));
            links.Add(Link(node.Label, node.Folder.Name, () => openFolder(node.Folder.Id)));
        }
        return WrapActions(links.ToArray());
    }

    private static string FolderRoute(Guid id) => FolderPrefix + id.ToString("N");
}
