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
    private sealed record SharedFolderSelectionProps(SharedFoldersProps FolderPage, Action Exit);

    private sealed class SharedFolderSelection : Component<SharedFolderSelectionProps>
    {
        public override Element Render()
        {
            var page = Props.FolderPage;
            var t = page.Text;
            var (organization, setOrganization) = UseState<Guid?>(null);
            var emptySelection = UseMemo(() => new HashSet<Guid>(), []);
            var (selected, setSelected) = UseState(emptySelection);
            var choices = UseMemo(() =>
            {
                var eligible = page.Vault.Collections.Where(CanSelectSharedFolder)
                    .Select(folder => folder.OrganizationId).ToHashSet();
                return page.Vault.Organizations.Where(owner => eligible.Contains(owner.Id)).ToArray();
            }, page.Vault.Organizations, page.Vault.Collections);
            var current = choices.FirstOrDefault(owner => owner.Id == organization) ?? choices.FirstOrDefault();
            var scroll = UseMemo(() => new PageScrollPosition(), current?.Id);
            var folders = UseMemo(() => page.Vault.Collections.Where(folder => CanSelectSharedFolder(folder)
                && folder.OrganizationId == current?.Id).ToArray(), page.Vault.Collections, current?.Id);
            var rows = UseMemo(() => folders.Select(folder =>
                (VaultFolderNode?)new VaultFolderNode(new VaultFolder(folder.Id, folder.Name), folder.Name, [])).ToArray(), folders);
            var visibleIds = UseMemo(() => folders.Select(folder => folder.Id).ToHashSet(), folders);
            var active = UseMemo(() => selected.Where(visibleIds.Contains).ToHashSet(), visibleIds, selected);
            UseEffect(() =>
            {
                if (active.Count != selected.Count) setSelected(active);
            }, active, selected);

            void SetChecked(Guid id, bool check)
            {
                if (page.Busy || !visibleIds.Contains(id) || active.Contains(id) == check) return;
                var next = new HashSet<Guid>(active);
                if (check) next.Add(id);
                else next.Remove(id);
                setSelected(next);
            }

            var available = !page.Busy && folders.Length > 0;
            var chosen = folders.Where(folder => active.Contains(folder.Id)).ToArray();
            var ids = chosen.Select(folder => folder.Id).ToArray();
            var count = chosen.Length;
            VaultBatchCommand[] actions =
            [
                new(t.Get("Vault.SelectAll"), AppIcons.SelectAll, () => setSelected(visibleIds), available && count != folders.Length),
                new(t.Get("Vault.InvertSelection"), AppIcons.InvertSelection, () => setSelected(visibleIds.Where(id => !active.Contains(id)).ToHashSet()), available),
                new(t.Get("CollectionAccess.Title"), AppIcons.Lock, () => page.ManageAccess(ids),
                    available && count > 0 && chosen.All(folder => folder.CanEdit)),
                new(t.Get("Common.Delete"), AppIcons.Delete, () => page.DeleteFolders(ids),
                    available && count > 0 && chosen.All(folder => folder.CanDelete), Destructive: true),
                new(t.Get("Common.Cancel"), AppIcons.Dismiss, Props.Exit, !page.Busy),
            ];
            var batch = new ComponentElement(typeof(VaultBatchActionBar), new VaultBatchProps(t, page.Material, count, actions))
                .WithKey("shared-folder-batch-actions");
            var title = TrailingActionRow(null, Title(t.Get("Vault.SelectSharedFolders")),
                Button(t.Get("Common.Done"), Props.Exit).SubtleButton().CornerRadius(Radius).IsEnabled(!page.Busy), stackBelow: 340);
            var header = VStack(8, title,
                Choice(t.Get("Ownership.Organization"), choices.Select(owner => owner.Name).ToArray(),
                    Array.FindIndex(choices, owner => owner.Id == current?.Id), index =>
                    {
                        if (page.Busy || index < 0 || index >= choices.Length || choices[index].Id == current?.Id) return;
                        setSelected([]);
                        setOrganization(choices[index].Id);
                    }).Header(t.Get("Ownership.Organization")).IsEnabled(!page.Busy && choices.Length > 1),
                HStack(6, VaultSelectionBox(ThreeStateCheckBox(count == 0 ? false : count == folders.Length ? true : null,
                    _ => setSelected(count == folders.Length ? emptySelection : visibleIds)), t.Get("Vault.SelectAll"), available),
                    Caption(t.Get("Vault.FolderName")).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center)));
            var listRows = UseMemo(() => count == 0 ? rows : [.. rows, null], rows, count > 0);
            var viewport = VaultListViewport(
                LazyVStack(listRows, row => row?.Folder.Id.ToString("N") ?? "batch-clearance", (row, _) =>
                {
                    if (row is null) return Border(null).Height(BatchBarHeight + 2 * BatchBarBottomInset)
                        .IsHitTestVisible(false).AccessibilityHidden();
                    var id = row.Folder.Id;
                    return Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                        VaultSelectionBox(CheckBox(active.Contains(id), check => SetChecked(id, check)),
                            t.Format("Vault.SelectItem", row.Label), available).Grid(row: 0, column: 0),
                        FolderButton(t, row, _ => SetChecked(id, !active.Contains(id)), enabled: available)
                            .Grid(row: 0, column: 1)).Margin(0, 0, 0, 6);
                }), scroll).WithKey(current?.Id.ToString("N") ?? "no-owner");
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                header.Grid(row: 0, column: 0),
                viewport.Margin(0, 12, 0, 0).Grid(row: 1, column: 0), batch.Grid(row: 1, column: 0)).Padding(PagePadding);
        }
    }
}
