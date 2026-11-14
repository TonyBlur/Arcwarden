using Bytewarden.Core;
using System.Security.Cryptography;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Foundation;
using Windows.System;
using Windows.UI.ViewManagement;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private const string Favorites = "vault:favorites";
    private const string Archive = "vault:archive";
    private const string Trash = "vault:trash";
    private const string FolderGroup = "vault:folders";
    private const string NoFolder = "vault:no-folder";
    private const string FolderPrefix = "vault:folder:";
    private const string TypePrefix = "vault:type:";
    private const string Personal = "vault:personal";
    private const string OrganizationPrefix = "vault:organization:";
    private const string CollectionPrefix = "vault:collection:";
    private enum VaultSort { Name, Modified, Created }
    private static readonly int[] VaultTypes = [1, 3, 6, 4, 7, 8, 2, 5];

    private const string TypeGroup = "sidebar:types";
    private const string VaultGroup = "sidebar:vault";
    private const string ToolsGroup = "sidebar:tools";
    private const string OwnershipGroup = "sidebar:vaults";

    private static NavigationViewItemData SidebarItem(string label, string glyph, string tag) =>
        NavItem(label, null, tag) with { IconElement = FontIcon(glyph, WindowsIcons.Family, 16) };

    private static bool IsSidebarHeading(string tag) => tag is VaultGroup or TypeGroup or ToolsGroup or OwnershipGroup or FolderGroup;
    private static bool ShowSidebarItem(Preferences preferences, string tag) => !preferences.HiddenSidebarItems.Contains(tag);

    private static NavigationViewItemData[] VaultNavigation(UiText t, VaultItems vault, bool hasCodes, Preferences preferences)
    {
        var items = new List<NavigationViewItemData>
        {
            SidebarItem(t.Get("Vault.AllItems"), "\uE8FD", Vault),
        };
        if (ShowSidebarItem(preferences, Favorites))
            items.Add(SidebarItem(t.Get("Settings.Favorites"), "\uE734", Favorites));
        if (hasCodes && ShowSidebarItem(preferences, VerificationCodes))
            items.Add(SidebarItem(t.Get("Settings.VerificationCodes"), "\uE916", VerificationCodes));
        var types = VaultTypes.Where(type => ShowSidebarItem(preferences, TypePrefix + type))
            .Select(type => SidebarItem(ItemType(t, type), ItemGlyph(type), TypePrefix + type)).ToArray();
        if (types.Length > 0)
            items.Add(SidebarItem(t.Get("Vault.ItemTypes"), "\uE80A", TypeGroup) with { Children = types });
        if (vault.Organizations.Count > 0)
        {
            var owners = new List<NavigationViewItemData> { SidebarItem(t.Get("Vault.MyVault"), "\uE77B", Personal) };
            foreach (var organization in vault.Organizations)
            {
                var collections = vault.Collections.Where(collection => collection.OrganizationId == organization.Id)
                    .Select(collection => SidebarItem(collection.Name, "\uE8F1", CollectionPrefix + collection.Id.ToString("N"))).ToArray();
                owners.Add(SidebarItem(organization.Name, "\uE902", OrganizationPrefix + organization.Id.ToString("N")) with
                {
                    Children = collections,
                });
            }
            items.Add(SidebarItem(t.Get("Vault.Ownership"), "\uE902", OwnershipGroup) with { Children = owners.ToArray() });
        }
        static NavigationViewItemData FolderItem(VaultFolderNode node) =>
            SidebarItem(node.Label, "\uE8B7", FolderPrefix + node.Folder.Id.ToString("N")) with
            {
                Children = node.Children.Select(FolderItem).ToArray(),
            };

        var folders = VaultFolderHierarchy.Build(vault.Folders, StringComparer.Create(t.Culture, ignoreCase: true));
        items.Add(SidebarItem(t.Get("Vault.Folders"), "\uE8B7", FolderGroup) with
        {
            Children = [.. folders.Select(FolderItem), SidebarItem(t.Get("Common.NoFolder"), "\uE8B7", NoFolder)],
        });
        if (ShowSidebarItem(preferences, Archive)) items.Add(SidebarItem(t.Get("Settings.Archive"), "\uE7B8", Archive));
        if (ShowSidebarItem(preferences, Trash)) items.Add(SidebarItem(t.Get("Settings.Trash"), "\uE74D", Trash));
        var groups = new List<NavigationViewItemData>
        {
            SidebarItem(t.Get("Common.Vault"), "\uE8F1", VaultGroup) with { Children = items.ToArray() },
        };
        AddToolsNavigation(groups, t, preferences, unlocked: true);
        return groups.ToArray();
    }

    private static NavigationViewItemData[] LockedNavigation(UiText t, Preferences preferences)
    {
        var items = new List<NavigationViewItemData> { SidebarItem(t.Get("Common.Vault"), "\uE72E", Vault) };
        AddToolsNavigation(items, t, preferences, unlocked: false);
        return items.ToArray();
    }

    private static void AddToolsNavigation(List<NavigationViewItemData> items, UiText t, Preferences preferences, bool unlocked)
    {
        var tools = new[] { SidebarItem(t.Get("Common.Send"), "\uE724", Send), GeneratorNavigation(t),
            SidebarItem(t.Get("Settings.Import"), "\uE898", Import), SidebarItem(t.Get("Settings.Export"), "\uE896", Export) }
            .Where(item => ShowSidebarItem(preferences, item.Tag!) && (unlocked || item.Tag == Generator)).ToArray();
        if (tools.Length > 0)
            items.Add(SidebarItem(t.Get("Settings.Tools"), "\uE90F", ToolsGroup) with { Children = tools });
    }

    private static void RestoreSidebarExpansion(IEnumerable<object> items, Preferences preferences)
    {
        foreach (var item in items.OfType<Microsoft.UI.Xaml.Controls.NavigationViewItem>())
        {
            if (item.MenuItems.Count == 0 || item.Tag is not string tag) continue;
            if (IsSidebarHeading(tag)) item.SelectsOnInvoked = false;
            var expanded = !preferences.CollapsedSidebarGroups.Contains(tag);
            if (item.IsExpanded != expanded) item.IsExpanded = expanded;
            SidebarGroupMotion.Attach(item);
            RestoreSidebarExpansion(item.MenuItems, preferences);
        }
    }

    private static NavigationViewItemData GeneratorNavigation(UiText t) =>
        SidebarItem(t.Get("Generator.Generator"), "\uE72C", Generator);

    private sealed record VaultProps(UiText Text, VaultSession Session, VaultItems Vault, AccountProfile Account, string Filter,
        bool Busy, bool Syncing, Action Lock, Action Sync, Action<Guid> CopyPassword, Action<string> Copy,
        Action<Guid, VaultMutation, Action?> Mutate, Action<Guid[], VaultMutation, Action?> MutateMany,
        Action<Guid[], Guid?, string?, Action, Action> MoveToFolder,
        Func<Func<Task>, CancellationToken, Task> RunEditorSave,
        Action<Guid, string> SaveFolder, Action<Guid> DeleteFolder, Action<OwnershipChange, Action, Action> ChangeOwnership,
        Action<string, InfoBarSeverity> Notify, Guid? OpenItem, VaultSort Sort, Action<VaultSort> SetSort, GeneratorProps Generator,
        Material Material, double? PaneWidth, Action<double> SavePaneWidth);

    private sealed class UnlockedVault : Component<VaultProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var (search, setSearch) = UseState("");
            var (compactWorkspace, setCompactWorkspace) = UseState(false);
            var searchBox = this.UseElementRef<AutoSuggestBox>();
            var (selectedId, select) = UseState<Guid?>(null);
            var (draft, edit) = UseState<VaultEditDraft?>(null);
            var committedDraft = UseRef<VaultEditDraft?>(null);
            UseEffect(() => { committedDraft.Current = null; }, draft);
            var emptySelection = UseMemo(() => new HashSet<Guid>(), []);
            var (marked, mark) = UseState(emptySelection);
            var (attachments, showAttachments) = UseState<VaultItem?>(null);
            var (ownership, setOwnership) = UseState<VaultItem?>(null);
            var (share, setShare) = UseState<VaultItem?>(null);
            var (authorization, setAuthorization) = UseState<ItemAuthorizationRequest?>(null);
            var paneAccess = UseRef<VaultItemAccess?>(null);
            var attachmentAccess = UseRef<VaultItemAccess?>(null);
            var historyAccess = UseRef<VaultItemAccess?>(null);
            var ownershipAccess = UseRef<VaultItemAccess?>(null);
            var shareAccess = UseRef<VaultItemAccess?>(null);
            var active = UseRef(true);
            var handledOpenItem = UseRef<Guid?>(null);
            UseEffect(() => () =>
            {
                active.Current = false;
                paneAccess.Current?.Dispose();
                attachmentAccess.Current?.Dispose();
                historyAccess.Current?.Dispose();
                ownershipAccess.Current?.Dispose();
                shareAccess.Current?.Dispose();
            }, []);
            var (confirmDelete, setConfirmDelete) = UseState<VaultItem[]?>(null);
            var (confirmArchive, setConfirmArchive) = UseState<VaultItem[]?>(null);
            var (folderSelection, setFolderSelection) = UseState<VaultItem[]?>(null);
            var (destinationFolder, setDestinationFolder) = UseState<Guid?>(null);
            var (newDestinationName, setNewDestinationName) = UseState("");
            var (history, showHistory) = UseState<IReadOnlyList<VaultPasswordHistoryEntry>?>(null);
            var (folderEdit, setFolderEdit) = UseState<VaultFolder?>(null);
            var (folderName, setFolderName) = UseState("");
            var (folderDelete, setFolderDelete) = UseState<VaultFolder?>(null);
            var paneRef = this.UseElementRef<Border>();
            var batchBarRef = this.UseElementRef<Border>();
            var lastBatchCount = UseRef(0);
            var batchLayout = UseMemo(() => new BatchActionLayout(), []);
            UseEffect(() => batchLayout.Stop, batchLayout);
            var motion = UseRef<Microsoft.UI.Xaml.Media.Animation.Storyboard?>(null);
            var isClosing = UseRef(false);
            var vault = Props.Vault;
            var filter = Props.Filter;
            void WithAccess(Guid[] ids, string label, Action<VaultItemAccess> action)
            {
                if (Props.Busy || !active.Current) return;
                void Authorized(VaultItemAccess access)
                {
                    if (!active.Current || !Props.Session.IsUnlocked) { access.Dispose(); return; }
                    try { action(access); }
                    catch { access.Dispose(); throw; }
                }
                try
                {
                    if (Props.Session.RequiresItemAuthorization(ids))
                        setAuthorization(new(ids, label, Authorized));
                    else Authorized(Props.Session.AcquireItemAccess(ids));
                }
                catch (Exception error) when (error is VaultInputException or BitwardenException)
                {
                    Props.Notify(t.Get("Vault.ThisItemIsUnavailableSyncAndTryAgain"), InfoBarSeverity.Error);
                }
            }

            void ReleasePane()
            {
                paneAccess.Current?.Dispose();
                paneAccess.Current = null;
            }

            void View(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                ReleasePane();
                paneAccess.Current = access;
                select(item.Id);
            });

            void Attachments(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                attachmentAccess.Current?.Dispose();
                attachmentAccess.Current = access;
                showAttachments(item);
            });

            void ChangeOwnership(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                ownershipAccess.Current?.Dispose(); ownershipAccess.Current = access;
                setOwnership(item);
            });

            void CloseOwnership()
            {
                setOwnership(null);
                ownershipAccess.Current?.Dispose(); ownershipAccess.Current = null;
            }

            void Share(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                shareAccess.Current?.Dispose(); shareAccess.Current = access;
                setShare(item);
            });

            void CloseShare()
            {
                shareAccess.Current?.Dispose(); shareAccess.Current = null;
                setShare(null);
            }

            void Mutate(Guid[] ids, VaultMutation change) => WithAccess(ids,
                ids.Length == 1 ? vault.Items.FirstOrDefault(item => item.Id == ids[0])?.Name ?? ""
                    : t.Format("Vault.SelectedItems", ids.Length), access =>
                {
                    if (ids.Length == 1) Props.Mutate(ids[0], change, access.Dispose);
                    else Props.MutateMany(ids, change, access.Dispose);
                });

            void RequestMutation(VaultItem[] items, VaultMutation change)
            {
                if (Props.Busy || items.Length == 0) return;
                if (items.Length > 500)
                {
                    Props.Notify(t.Get("Vault.SelectUpTo500ItemsAtATime"), InfoBarSeverity.Error);
                    return;
                }
                if (change == VaultMutation.Archive) setConfirmArchive(items);
                else Mutate(items.Select(item => item.Id).ToArray(), change);
            }

            void CopySecret(VaultItem item, bool totp) => WithAccess([item.Id], item.Name, access =>
            {
                using (access)
                {
                    if (!totp) { Props.CopyPassword(item.Id); return; }
                    try
                    {
                        if (Props.Session.ReadTotp(item.Id, DateTimeOffset.UtcNow) is { } code) { Props.Copy(code.Value); return; }
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                    Props.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                }
            });

            void CopyField(VaultItem item, string value) => WithAccess([item.Id], item.Name,
                access => { using (access) Props.Copy(value); });

            void CopyItemField(VaultItem item, string field) => WithAccess([item.Id], item.Name, access =>
            {
                using (access)
                {
                    try
                    {
                        if (Props.Session.ReadItemCopyValue(item.Id, item.Modified, field) is { Length: > 0 } value)
                        { Props.Copy(value); return; }
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                    Props.Notify(t.Get("Vault.CouldNotCopyThisFieldSyncAndTryAgain"), InfoBarSeverity.Error);
                }
            });

            UseEffect(() =>
            {
                if (Props.OpenItem is { } id && handledOpenItem.Current != id
                    && vault.Items.FirstOrDefault(item => item.Id == id) is { } item)
                {
                    handledOpenItem.Current = id;
                    View(item);
                }
                return () => { };
            }, Props.OpenItem);
            var currentFolder = filter.StartsWith(FolderPrefix, StringComparison.Ordinal)
                && Guid.TryParse(filter[FolderPrefix.Length..], out var currentFolderId)
                ? vault.Folders.FirstOrDefault(folder => folder.Id == currentFolderId) : null;
            void EditFolder(VaultFolder folder)
            {
                setFolderName(folder.Name);
                setFolderEdit(folder);
            }
            var term = search.Trim();
            var filtered = UseMemo(() =>
            {
                var matches = vault.Items.Where(item => MatchesFilter(item, filter) &&
                    (item.Name.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                    || item.UserName?.Contains(term, StringComparison.OrdinalIgnoreCase) == true
                    || item.Website?.Contains(term, StringComparison.OrdinalIgnoreCase) == true));
                return (Props.Sort switch
                {
                    VaultSort.Modified => matches.OrderByDescending(item => item.Modified),
                    VaultSort.Created => matches.OrderByDescending(item => item.Created),
                    _ => matches.OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase),
                }).ToArray();
            }, vault, filter, term, Props.Sort);
            var selected = filtered.FirstOrDefault(item => item.Id == selectedId);
            var attachmentTarget = draft is { Id: var draftId } && draftId != Guid.Empty
                ? vault.Items.FirstOrDefault(item => item.Id == draftId && item.CanRead && item.CanEditAttachments) : null;
            var checkedItems = marked.Count == 0 ? [] : filtered.Where(item => marked.Contains(item.Id) && item.CanModify).ToArray();
            var hasSelection = checkedItems.Length > 0;
            var canSelect = !Props.Busy && draft is null;
            var batchEnabled = hasSelection && canSelect;
            var selectableIds = UseMemo(() => filtered.Where(item => item.CanModify).Select(item => item.Id).ToArray(), filtered);
            bool? allSelected = !hasSelection ? false : checkedItems.Length == selectableIds.Length ? true : null;
            void SelectAll() => mark(selectableIds.ToHashSet());
            // Add the clearance to the scroll content so the overlay never shrinks the viewport.
            var listRows = UseMemo(() => hasSelection ? (VaultItem?[])[.. filtered, null] : filtered, filtered, hasSelection);
            if (hasSelection) lastBatchCount.Current = checkedItems.Length;
            UseEffect(() =>
            {
                if (batchBarRef.Current is not { } bar) return () => { };
                if (!hasSelection && bar.Visibility == Visibility.Collapsed) return () => { };

                if (hasSelection) bar.Visibility = Visibility.Visible;
                var animation = PanelMotion.Play(bar, showing: hasSelection, horizontal: false, completed: () =>
                {
                    if (!hasSelection) bar.Visibility = Visibility.Collapsed;
                });
                return () => animation?.Stop();
            }, hasSelection);
            var paneKey = draft is not null ? $"edit:{draft.Id:N}:{draft.Type}" : selected is null ? null : $"view:{selected.Id:N}";
            UseEffect(() =>
            {
                if (paneKey is null) ReleasePane();
                return () => { motion.Current?.Stop(); isClosing.Current = false; };
            }, paneKey);

            UseEffect(() =>
            {
                var source = draft?.Id == Guid.Empty && ReferenceEquals(committedDraft.Current, draft)
                    ? null : draft?.CloneSource ?? draft?.Id;
                if (source is { } id && id != Guid.Empty && !vault.Items.Any(item => item.Id == id
                    && (item.Editable || Props.Session.IsOffline && Props.Session.ReadEditDraft(id) is not null)))
                {
                    edit(null); ReleasePane();
                    Props.Notify(t.Get("Vault.ItemNoLongerEditable"), InfoBarSeverity.Warning);
                }
                return () => { };
            }, Props.Session.Revision, draft?.Id, draft?.CloneSource);

            void ClosePane(Action finish)
            {
                if (isClosing.Current) return;
                if (paneRef.Current is not { } panel) { finish(); return; }
                isClosing.Current = true;
                motion.Current?.Stop();
                motion.Current = PanelMotion.Play(panel, showing: false, horizontal: true, () =>
                {
                    isClosing.Current = false;
                    finish();
                });
            }

            void Delete(VaultItem[] items)
            {
                if (Props.Busy || items.Length == 0) return;
                if (items.Length > 500)
                {
                    Props.Notify(t.Get("Vault.DeleteUpTo500ItemsAtATime"), InfoBarSeverity.Error);
                    return;
                }
                setConfirmDelete(items);
            }

            void ToggleCheck(Guid id, bool check)
            {
                var next = new HashSet<Guid>(marked);
                if (check) next.Add(id);
                else next.Remove(id);
                mark(next);
            }

            Element? pane = draft is not null
                ? new ComponentElement(typeof(VaultEditor), new EditorProps(t, draft, vault.Folders, Props.Busy,
                    Props.RunEditorSave, () => ClosePane(() => edit(null)), Props.Generator,
                    attachmentTarget is null ? null : () => Attachments(attachmentTarget), Props.Session.HasMasterPassword,
                    Props.Session.AccountSecurityVersion == 0 ? vault : vault with { Organizations = [], Collections = [] },
                    Props.Session.AllowsPersonalOwnership, Props.Session.IsOffline, Props.Sync, Props.Session, Props.Notify,
                    () => committedDraft.Current = draft))
                    .WithKey(paneKey!)
                : selected is null ? null : Details(t, selected, vault,
                    () => ClosePane(() => { select(null); ReleasePane(); }),
                    () => OpenEditor(selected), () => Delete([selected]), () => OpenHistory(selected.Id),
                    () => View(selected), () => Share(selected), change => RequestMutation([selected], change));

            var syncLabel = Props.Syncing ? t.Get("Vault.Syncing") : t.Get("Common.Sync");
            var lastSync = Props.Session.LastSynced.ToLocalTime().ToString("HH:mm");
            var canCreateBlob = Props.Session.CanCreatePersonalBlobItems
                && !filter.StartsWith(CollectionPrefix, StringComparison.Ordinal)
                && !filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal);
            var canCreateItem = Props.Session.CanWriteLegacyActions || canCreateBlob;
            void CreateItem(int type)
            {
                if (!canCreateItem || Props.Busy || draft is not null || !Props.Session.IsUnlocked) return;
                ReleasePane(); select(null);
                var collection = filter.StartsWith(CollectionPrefix, StringComparison.Ordinal)
                    && Guid.TryParse(filter[CollectionPrefix.Length..], out var collectionId)
                        ? vault.Collections.FirstOrDefault(value => value.Id == collectionId) : null;
                var owner = collection?.OrganizationId ?? (filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal)
                    && Guid.TryParse(filter[OrganizationPrefix.Length..], out var organizationId) ? organizationId : (Guid?)null);
                edit(VaultSession.NewDraft(type, currentFolder?.Id, owner, collection?.CanAddItems == true ? (Guid[])[collection.Id] : null));
            }

            List<VaultAction> newActions = canCreateItem
                ? VaultTypes.Select(type => new VaultAction(ItemKind(t, type), ItemGlyph(type), () => CreateItem(type))).ToList()
                : [];
            if (Props.Session.CanWriteFolders)
                newActions.Add(new VaultAction(t.Get("Vault.Folder"), "\uE8B7",
                    () => EditFolder(new VaultFolder(Guid.Empty, ""))));
            var title = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                VStack(3, Title(FilterTitle(t, vault, filter)).TextTrimming(TextTrimming.CharacterEllipsis),
                    Props.Syncing || Props.Session.CanWriteLegacyActions ? null : Caption(Props.Session.IsOffline
                        ? t.Get("Vault.OfflineReadOnly")
                        : t.Get("Vault.V2Encryption")).Foreground(Theme.SecondaryText))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                HStack(8,
                    currentFolder is null ? null : ActionGlyph(t.Get("Vault.EditFolder"), "\uE70F",
                        () => EditFolder(currentFolder)).IsEnabled(!Props.Busy && Props.Session.CanWriteFolders && draft is null),
                    ActionMenu(IconButton(t.Get("Vault.New"), "\uE710").AccentButton()
                        .IsEnabled(!Props.Busy && newActions.Count != 0 && draft is null), newActions),
                    Button(HStack(7, Props.Syncing ? BusyRing() : Glyph("\uE895"), Body(syncLabel)), Props.Sync)
                        .AutomationName(syncLabel).CornerRadius(Radius).IsEnabled(!Props.Busy && draft is null)
                        .ToolTip(t.Format("Vault.LastSynced", lastSync)),
                    IconButton(t.Get("Vault.Lock"), "\uE72E", Props.Lock)).Grid(row: 0, column: 1));
            var itemList = filtered.Length == 0
                ? Surface(Description(t.Get("Vault.NoMatchingItems"))).VAlign(VerticalAlignment.Top)
                : Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                    Border(LazyVStack(listRows, item => item?.Id.ToString() ?? "batch-clearance",
                    (item, _) => item is null ? Border(null).Height(BatchBarHeight + 2 * BatchBarBottomInset).IsHitTestVisible(false).AccessibilityHidden()
                        : new ComponentElement(typeof(VaultRow), new VaultRowProps(Props, item,
                        item.Id == selectedId, draft is not null, marked.Contains(item.Id), () => View(item),
                        () => OpenEditor(item), () => OpenEditor(item, clone: true), () => Delete([item]),
                        () => Attachments(item), () => ChangeOwnership(item), () => Share(item),
                        check => ToggleCheck(item.Id, check), change => RequestMutation([item], change),
                        () => CopySecret(item, false), () => CopySecret(item, true), value => CopyField(item, value), field => CopyItemField(item, field)))))
                        .Grid(row: 0, column: 0),
                    Border(null).Set(ScrollEdgeFade.AttachList).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0));
            ButtonElement BatchAction(string label, string icon, Action action, bool enabled, bool destructive = false)
            {
                var caption = Caption(label).TextTrimming(TextTrimming.Clip)
                    .AccessibilityHidden().VAlign(VerticalAlignment.Center);
                var button = Button(HStack(BatchLabelGap, Glyph(icon, BatchIconSize), caption), action)
                    .AutomationName(label).ToolTip(label).HorizontalContentAlignment(HorizontalAlignment.Center)
                    .Height(BatchButtonHeight).Padding(BatchIconButtonPadding, 0).CornerRadius(Radius)
                    .MinWidth(BatchIconButtonWidth).IsEnabled(enabled);
                return destructive ? button.Set(ApplyBatchDeleteStyle).Foreground(Theme.Ref("SystemFillColorCriticalBrush")) : button;
            }

            var archiveAction = filter == Archive ? VaultMutation.Unarchive : VaultMutation.Archive;
            var actions = new List<ButtonElement>
            {
                BatchAction(t.Get("Vault.SelectAll"), "\uE73A", SelectAll,
                    canSelect && allSelected != true && selectableIds.Length > 0),
                BatchAction(t.Get("Vault.InvertSelection"), "\uE8AB",
                    () => mark(selectableIds.Where(id => !marked.Contains(id)).ToHashSet()), batchEnabled),
            };
            if (filter != Trash)
                actions.Add(BatchAction(t.Get("Vault.MoveToFolder"), "\uE8B7", () =>
                {
                    if (checkedItems.Length > 500)
                    {
                        Props.Notify(t.Get("Vault.SelectUpTo500ItemsAtATime"), InfoBarSeverity.Error);
                        return;
                    }
                    setDestinationFolder(null);
                    setNewDestinationName("");
                    setFolderSelection(checkedItems);
                }, batchEnabled));
            actions.Add(filter == Trash
                ? BatchAction(t.Get("Vault.Restore"), "\uE777", () => RequestMutation(checkedItems, VaultMutation.Restore),
                    batchEnabled && checkedItems.All(item => item.CanRestore))
                : BatchAction(filter == Archive ? t.Get("Vault.Unarchive") : t.Get("Settings.Archive"), "\uE7B8",
                    () => RequestMutation(checkedItems, archiveAction), batchEnabled && checkedItems.All(item => item.CanArchive)));
            actions.Add(BatchAction(DeleteLabel(t, filter == Trash), "\uE74D", () => Delete(checkedItems),
                batchEnabled && checkedItems.All(item => item.CanDelete), destructive: true));
            actions.Add(BatchAction(t.Get("Common.Cancel"), "\uE711", () => mark([]), hasSelection));
            var batchActions = HStack(BatchButtonGap,
                actions.Select((action, index) => (Element)action.WithKey($"batch-action:{index}")).ToArray())
                .HAlign(HorizontalAlignment.Right);
            var selectionLabel = t.Format("Vault.SelectedCount", lastBatchCount.Current);
            var batchBar = Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Caption(selectionLabel).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(selectionLabel)
                    .Margin(0, 0, 8, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                batchActions.Grid(row: 0, column: 1)))
                .Ref(batchBarRef).OnMountAdd(bar => bar.Visibility = Visibility.Collapsed)
                .Background(Theme.Ref(Props.Material == Material.Solid
                    ? "SolidBackgroundFillColorBaseBrush" : "AcrylicInAppFillColorDefaultBrush"))
                .Padding(BatchBarHorizontalPadding, BatchBarVerticalPadding)
                .BorderBrush(Theme.Ref("SurfaceStrokeColorFlyoutBrush")).BorderThickness(BatchBarBorderWidth)
                .CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Bottom)
                .Margin(8, 0, 8, BatchBarBottomInset).IsHitTestVisible(hasSelection)
                .OnSizeChanged((bar, args) => batchLayout.Update((Border)bar, args.NewSize.Width))
                .WithKey("batch-actions");
            var paneOnly = pane is not null && compactWorkspace;
            var splitPane = pane is not null && !paneOnly;
            var content = Grid(columns: splitPane ? [GridSize.Star(1.18), GridSize.Px(VaultPaneSplitter.Gutter), GridSize.Star()] : [GridSize.Star()],
                rows: [GridSize.Star()],
                Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                    Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Px(VaultRowActionsWidth)], rows: [GridSize.Auto],
                        VaultSelectionBox(ThreeStateCheckBox(allSelected, next =>
                        {
                            if (next == allSelected) return;
                            if (allSelected == true) mark([]);
                            else SelectAll();
                        }), t.Get("Vault.SelectAll"), canSelect && selectableIds.Length > 0)
                            .ToolTip(allSelected == true ? t.Get("Vault.ClearSelection") : t.Get("Vault.SelectAll"))
                            .Grid(row: 0, column: 0),
                        Caption(t.Get("Common.Name")).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center)
                            .Margin(VaultRowNameBorder + VaultRowNamePadding + VaultRowIconSize + VaultRowIconGap, 0, 0, 0)
                            .Grid(row: 0, column: 1),
                        Caption(t.Get("Vault.Actions")).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center)
                            .Margin((ActionGlyphSize - ActionGlyphIconSize) / 2, 0, 0, 0).Grid(row: 0, column: 2))
                        .Padding(VaultRowPadding, 0, VaultRowPadding + VaultRowEndMargin, 4).Grid(row: 0, column: 0),
                    itemList.Grid(row: 1, column: 0),
                    batchBar.Grid(row: 1, column: 0)).Grid(row: 0, column: 0)
                    .IsVisible(!paneOnly),
                !splitPane ? null : new XamlHostElement(
                    static () => new VaultPaneSplitter(), control => ((VaultPaneSplitter)control).Configure(
                        Props.PaneWidth, Props.SavePaneWidth, t.Get("Vault.ResizePane")))
                    .WithKey("vault-splitter").Grid(row: 0, column: 1),
                pane is null ? null : Border(Border(pane).WithKey(paneKey!).OnMountAdd(PanelMotion.EnterWhenLoaded))
                    .Ref(paneRef).WithKey("vault-pane").Grid(row: 0, column: splitPane ? 2 : 0))
                .OnSizeChanged((_, args) =>
                {
                    setCompactWorkspace(args.NewSize.Width < VaultPaneSplitter.MinimumWorkspaceWidth);
                });

            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                VStack(12, title,
                    Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        AutoSuggestBox(search, value => { setSearch(value); select(null); ReleasePane(); },
                        query => { if (!string.IsNullOrWhiteSpace(query) && filtered.Length > 0) View(filtered[0]); })
                        .Ref(searchBox).QueryIcon(SymbolIcon("Find"))
                        .IsEnabled(draft is null)
                        .PlaceholderText(t.Get("Common.SearchVault"))
                        .AutomationName(t.Get("Common.SearchVault")).CornerRadius(Radius).Grid(row: 0, column: 0),
                        Border(ActionMenu(ActionGlyph(t.Get("Vault.Sort"), "\uE8CB"), SortActions(t, Props.Sort, Props.SetSort)))
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 },
                    vault.Unavailable > 0
                        ? Description(t.Format("Vault.UnavailableCount", vault.Unavailable))
                        : null).Grid(row: 0, column: 0),
                content.Margin(0, 12, 0, 0).Grid(row: 1, column: 0),
                confirmDelete is not { Length: > 0 } pending ? null : ConfirmDeletion(pending),
                confirmArchive is not { Length: > 0 } archive ? null : ConfirmArchive(archive),
                folderSelection is not { Length: > 0 } moving ? null : MoveToFolderDialog(moving),
                ownership is null ? null : new ComponentElement(typeof(VaultOwnershipDialog), new OwnershipProps(Props, ownership,
                    CloseOwnership, () => { select(null); ReleasePane(); CloseOwnership(); })).WithKey("ownership:" + ownership.Id),
                attachments is null ? null : new ComponentElement(typeof(AttachmentDialog),
                    new AttachmentProps(t, Props.Session, attachments, () =>
                    {
                        showAttachments(null);
                        attachmentAccess.Current?.Dispose(); attachmentAccess.Current = null;
                    }, Props.Notify, Props.Generator.Theme)),
                share is null ? null : new ComponentElement(typeof(ItemShareDialog), new ItemShareProps(Props, share, CloseShare))
                    .WithKey("item-share:" + share.Id),
                authorization is null ? null : new ComponentElement(typeof(ItemAuthorizationDialog),
                    new ItemAuthorizationProps(t, Props.Session, authorization, Props.Generator.Theme, () => setAuthorization(null)))
                    .WithKey("item-authorization"),
                history is null ? null : (ContentDialog(t.Get("Vault.PasswordHistory"),
                    ScrollView(VStack(12, history.Select((entry, index) =>
                        new ComponentElement(typeof(DetailSecretField), new DetailSecretProps(t,
                            entry.LastUsed?.ToLocalTime().ToString("g") ?? "—", () => entry.Password, Props.Copy, Props.Notify))
                            .WithKey(index.ToString())).ToArray())).MaxHeight(360), "").Closed(_ =>
                    {
                        showHistory(null); historyAccess.Current?.Dispose(); historyAccess.Current = null;
                    }) with
                    {
                        IsOpen = true,
                        CloseButtonText = t.Get("Common.Close"),
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) =>
                        dialog.RequestedTheme = paneRef.Current?.ActualTheme ?? ElementTheme.Default),
                folderEdit is null ? null : FolderEditor(folderEdit),
                folderDelete is null ? null : (ContentDialog(t.Get("Vault.DeleteFolder"),
                    Description(t.Format("Vault.ConfirmDeleteFolder", folderDelete.Name)),
                    t.Get("Vault.DeleteFolder")).Closed(result =>
                    {
                        setFolderDelete(null);
                        if (result == ContentDialogResult.Primary) Props.DeleteFolder(folderDelete.Id);
                    }) with
                    {
                        IsOpen = true,
                        CloseButtonText = t.Get("Common.Cancel"),
                        DefaultButton = ContentDialogButton.Close,
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Generator.Theme)
                    .WithKey("folder-delete"))
                .Padding(24).Set(control =>
                {
                    var viewing = selected is not null && draft is null && !Props.Busy;
                    DesktopAccelerators.Update(control,
                    [
                        new(VirtualKey.F, () => searchBox.Current?.Focus(FocusState.Keyboard), Enabled: draft is null),
                        new(VirtualKey.N, () => CreateItem(1), Enabled: canCreateItem && !Props.Busy && draft is null),
                        new(VirtualKey.U, () =>
                        {
                            if (selected is { UserName: { Length: > 0 } user }) CopyField(selected, user);
                        }, Enabled: viewing && selected!.UserName is { Length: > 0 }),
                        new(VirtualKey.P, () => CopySecret(selected!, totp: false),
                            Enabled: viewing && selected!.CanCopyPassword),
                        new(VirtualKey.T, () => CopySecret(selected!, totp: true),
                            Enabled: viewing && selected!.HasTotp),
                    ]);
                });

            Element ConfirmDeletion(VaultItem[] items)
            {
                var permanent = items[0].IsDeleted;
                var label = DeleteLabel(t, permanent);
                var message = permanent
                    ? items.Length == 1
                        ? t.Format("Vault.ConfirmPermanentDeleteItem", items[0].Name)
                        : t.Format("Vault.ConfirmPermanentDeleteItems", items.Length)
                    : items.Length == 1
                        ? t.Format("Vault.ConfirmTrashItem", items[0].Name)
                        : t.Format("Vault.ConfirmTrashItems", items.Length);
                return (ContentDialog(label, Description(message), label).Closed(result =>
                {
                    setConfirmDelete(null);
                    if (result != ContentDialogResult.Primary) return;
                    var mutation = permanent ? VaultMutation.PermanentDelete : VaultMutation.Trash;
                    Mutate(items.Select(item => item.Id).ToArray(), mutation);
                }) with
                {
                    IsOpen = true,
                    CloseButtonText = t.Get("Common.Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) =>
                {
                    dialog.RequestedTheme = Props.Generator.Theme;
                    dialog.PrimaryButtonStyle = CriticalActionStyle.Value;
                }).WithKey("item-delete");
            }

            Element FolderEditor(VaultFolder folder)
            {
                var existing = folder.Id != Guid.Empty;
                var trimmed = folderName.Trim();
                var valid = trimmed.Length != 0 && System.Text.Encoding.UTF8.GetByteCount(trimmed) <= VaultSession.MaxFolderNameLength;
                return (ContentDialog(existing ? t.Get("Vault.EditFolder") : t.Get("Vault.NewFolder"),
                    TextBox(folderName, setFolderName, header: t.Get("Vault.FolderName"))
                        .CornerRadius(Radius).Set(control => control.MaxLength = VaultSession.MaxFolderNameLength),
                    t.Get("Common.Save")).Closed(result =>
                    {
                        setFolderEdit(null);
                        if (result == ContentDialogResult.Primary && valid) Props.SaveFolder(folder.Id, trimmed);
                        if (result == ContentDialogResult.Secondary && existing) setFolderDelete(folder);
                    }) with
                    {
                        IsOpen = true,
                        IsPrimaryButtonEnabled = valid,
                        SecondaryButtonText = existing ? t.Get("Vault.DeleteFolder") : "",
                        CloseButtonText = t.Get("Common.Cancel"),
                        DefaultButton = ContentDialogButton.Primary,
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Generator.Theme)
                    .WithKey("folder-editor");
            }

            void OpenHistory(Guid id)
                => WithAccess([id], vault.Items.FirstOrDefault(item => item.Id == id)?.Name ?? "", access =>
            {
                try
                {
                    if (Props.Session.ReadPasswordHistory(id) is { Count: > 0 } entries)
                    {
                        historyAccess.Current?.Dispose(); historyAccess.Current = access;
                        showHistory(entries);
                    }
                    else access.Dispose();
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                {
                    access.Dispose();
                    Props.Notify(t.Get("Vault.CouldNotReadPasswordHistory"), InfoBarSeverity.Error);
                }
            });

            Element ConfirmArchive(VaultItem[] items)
            {
                var label = t.Get("Settings.Archive");
                var prompt = items.Length == 1
                    ? t.Format("Vault.ConfirmArchiveItem", items[0].Name)
                    : t.Format("Vault.ConfirmArchiveItems", items.Length);
                return (ContentDialog(label, Description(prompt), label).Closed(result =>
                {
                    setConfirmArchive(null);
                    if (result == ContentDialogResult.Primary)
                        Mutate(items.Select(item => item.Id).ToArray(), VaultMutation.Archive);
                }) with
                {
                    IsOpen = true,
                    CloseButtonText = t.Get("Common.Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Generator.Theme)
                    .WithKey("item-archive");
            }

            Element MoveToFolderDialog(VaultItem[] items)
            {
                var offerNewFolder = Props.Session.CanWriteFolders;
                Guid?[] folders = [null, .. vault.Folders.Select(folder => (Guid?)folder.Id)];
                if (offerNewFolder) folders = [.. folders, Guid.Empty];
                string[] labels = [t.Get("Common.NoFolder"), .. vault.Folders.Select(folder => folder.Name)];
                if (offerNewFolder) labels = [.. labels, t.Get("Vault.NewFolder")];
                var selectedFolder = Array.IndexOf(folders, destinationFolder);
                var creating = destinationFolder == Guid.Empty;
                var newName = newDestinationName.Trim();
                var label = t.Get("Vault.MoveToFolder");
                var canMove = !Props.Busy && !Props.Session.IsOffline && selectedFolder >= 0
                    && (creating
                        ? newName.Length > 0 && System.Text.Encoding.UTF8.GetByteCount(newName) <= VaultSession.MaxFolderNameLength
                        : items.Any(item => item.FolderId != destinationFolder));
                return (ContentDialog(label, VStack(10,
                    Description(items.Length == 1 ? items[0].Name : t.Format("Vault.SelectedItems", items.Length)),
                    ComboBox(labels, selectedFolder, index =>
                    {
                        if (index >= 0 && index < folders.Length) setDestinationFolder(folders[index]);
                    }).Header(t.Get("Vault.Folder")).AutomationName(t.Get("Vault.Folder"))
                        .CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
                    creating ? TextBox(newDestinationName, setNewDestinationName, header: t.Get("Vault.FolderName"))
                        .AutomationName(t.Get("Vault.FolderName")).CornerRadius(Radius).MaxLength(VaultSession.MaxFolderNameLength) : null),
                    t.Get("Vault.MoveItems")).Closed(result =>
                {
                    setFolderSelection(null);
                    if (result != ContentDialogResult.Primary || !canMove) return;
                    var ids = items.Select(item => item.Id).ToArray();
                    WithAccess(ids, items.Length == 1 ? items[0].Name : t.Format("Vault.SelectedItems", items.Length),
                        access => Props.MoveToFolder(ids, creating ? null : destinationFolder, creating ? newName : null,
                            () => mark([]), access.Dispose));
                }) with
                {
                    IsOpen = true,
                    IsPrimaryButtonEnabled = canMove,
                    CloseButtonText = t.Get("Common.Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Generator.Theme)
                    .WithKey("move-to-folder");
            }

            void OpenEditor(VaultItem item, bool clone = false)
                => WithAccess([item.Id], item.Name, access =>
                {
                    ReleasePane(); paneAccess.Current = access;
                    OpenAuthorizedEditor(item, clone);
                });

            void OpenAuthorizedEditor(VaultItem item, bool clone)
            {
                if (Props.Busy) return;
                try
                {
                    if (Props.Session.ReadEditDraft(item.Id) is { } editable)
                    {
                        select(item.Id);
                        if (clone)
                        {
                            var fields = new Dictionary<string, string>(editable.Fields)
                            {
                                ["name"] = t.Format("Vault.CloneName", item.Name),
                            };
                            edit(editable with { Id = Guid.Empty, CloneSource = item.Id, FolderId = item.FolderId, Fields = fields });
                        }
                        else edit(editable);
                        return;
                    }
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException or VaultInputException) { }
                ReleasePane();
                Props.Notify(t.Get("Vault.ThisItemCannotBeEdited"), InfoBarSeverity.Error);
            }
        }

        private Element Details(UiText t, VaultItem item, VaultItems vault, Action close, Action edit, Action delete, Action history,
            Action authorize, Action share, Action<VaultMutation> mutate)
        {
            var folder = vault.Folders.FirstOrDefault(value => value.Id == item.FolderId)?.Name;
            VaultItemDetails? data = null;
            if (item.CanRead)
            {
                try { data = Props.Session.ReadItemDetails(item.Id); }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
            }

            var copyLabel = t.Get("Common.Copy");
            Element CopyValue(string value) => ActionGlyph(copyLabel, "\uE8C8", () => Props.Copy(value));
            Element SecretField(string label, string field, int index = -1) => !item.CanReadSensitive
                ? DetailField(label, "••••••••", null)
                : new ComponentElement(typeof(DetailSecretField), new DetailSecretProps(t, label,
                    () => Props.Session.ReadItemSecret(item.Id, item.Modified, field, index),
                    Props.Copy, Props.Notify)).WithKey($"{item.Id:N}:{item.Modified:O}:{field}:{index}");

            var itemFields = data?.Fields
                .Where(field => field.Key is not ("name" or "notes" or "totp") && field.Value.Length > 0)
                .Select(field =>
                {
                    var label = VaultEditor.FieldLabel(t, field.Key);
                    var display = VaultEditor.DisplayField(t, field.Key, field.Value);
                    return VaultSession.IsSensitiveField(field.Key) ? SecretField(label, field.Key)
                        : DetailField(label, display, CopyValue(display));
                }).ToArray() ?? [];
            var websites = data?.Websites.Where(website => website.Address.Length > 0).Select(website =>
            {
                var uri = WebsiteUri(website.Address);
                return DetailField(t.Get("Vault.Website"), website.Address,
                    HStack(2, uri is null ? null : ActionGlyph(t.Get("Vault.OpenWebsite"), "\uE8A7", () => OpenWebsite(uri)),
                        CopyValue(website.Address)));
            }).ToArray() ?? [];
            var customFields = data?.CustomFields.Select(field =>
            {
                var name = field.Name.Length == 0 ? t.Get("Vault.UnnamedField") : field.Name;
                return field.Type switch
                {
                    VaultFieldType.Hidden => field.Value.Length == 0 ? DetailField(name, "", null)
                        : SecretField(name, "", field.SourceIndex),
                    VaultFieldType.Boolean => DetailField(name, field.Value.Equals("true", StringComparison.OrdinalIgnoreCase)
                        ? t.Get("Common.Yes") : t.Get("Common.No"), null),
                    VaultFieldType.Linked => DetailField(name, VaultEditor.LinkedFields(item.Type)
                        .FirstOrDefault(link => link.Id == field.LinkedId).Field is { } linked
                            ? VaultEditor.FieldLabel(t, linked) : t.Get("Vault.LinkedField"), null),
                    VaultFieldType.Text => DetailField(name, field.Value, CopyValue(field.Value)),
                    _ => DetailField(name, t.Get("Vault.UnknownFieldType"), null),
                };
            }).ToArray() ?? [];
            var notes = data?.Fields.GetValueOrDefault("notes");
            var details = VStack(12,
                Surface(HStack(12, IconFor(Props.Account, item, 44), VStack(5, BodyStrong(item.Name).TextWrapping(),
                    Description(item.OrganizationName ?? folder ?? ItemType(t, item.Type))))),
                item.OrganizationId is null ? null : Description(t.Get("Vault.OrganizationVault") + " · "
                    + (item.Editable ? t.Get("Vault.CanEdit") : t.Get("Vault.ReadOnly"))),
                item.CanReadSensitive ? null : Description(t.Get("Vault.SensitiveFieldsHidden")),
                item.RequiresMasterPassword && Props.Session.RequiresItemAuthorization((Guid[])[item.Id])
                    ? IconButton(t.Get("ItemAuthorization.VerifyMasterPassword"), "\uE72E", authorize).AccentButton()
                    : item.CanRead && data is null ? Description(t.Get("Vault.CouldNotReadItemContents")) : null,
                itemFields.Length == 0 ? null : Surface(VStack(12,
                    Caption(item.Type == 1 ? t.Get("Vault.LoginCredentials") : ItemKind(t, item.Type)).Foreground(Theme.SecondaryText),
                    VStack(12, itemFields))),
                item.HasTotp ? VerificationCodeCard(t, Props.Session, item, Props.Copy) : null,
                websites.Length == 0 ? null : Surface(VStack(12, websites)),
                data?.Passkeys is not { Count: > 0 } passkeys ? null : Surface(VStack(8,
                    Caption(t.Get("Vault.Passkeys")).Foreground(Theme.SecondaryText),
                    VStack(8, passkeys.Select(passkey => DetailField(passkey.RelyingParty, passkey.UserName, null)
                        .WithKey(passkey.SourceIndex.ToString())).ToArray()))),
                string.IsNullOrEmpty(notes) ? null : Surface(DetailField(t.Get("Common.Notes"), notes, CopyValue(notes))),
                customFields.Length == 0 ? null : Surface(VStack(12,
                    Caption(t.Get("Vault.CustomFields")).Foreground(Theme.SecondaryText), VStack(12, customFields))),
                item.HasPasswordHistory ? IconButton(t.Get("Vault.PasswordHistory"), "\uE81C", history) : null);
            return ItemPane(t.Format("Vault.ViewItem", t.InSentence(ItemKind(t, item.Type))), details,
                HStack(4, item.CanShare ? ActionGlyph(t.Get("Sharing.ShareViaLink"), "\uE72D", share)
                    .IsEnabled(!Props.Busy) : null, ActionGlyph(t.Get("Vault.CloseDetails"), "\uE711", close)),
                !item.CanModify && !item.CanRead ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    item.Editable ? IconButton(t.Get("Common.Edit"), "\uE70F", edit)
                        .AccentButton().IsEnabled(!Props.Busy).HAlign(HorizontalAlignment.Left).Grid(row: 0, column: 0) : null,
                    HStack(8,
                        item.IsDeleted
                            ? item.CanRestore ? ActionGlyph(t.Get("Vault.Restore"), "\uE777", () => mutate(VaultMutation.Restore)).IsEnabled(!Props.Busy) : null
                            : item.CanArchive ? ActionGlyph(item.IsArchived ? t.Get("Vault.Unarchive") : t.Get("Settings.Archive"), "\uE7B8",
                                () => mutate(item.IsArchived ? VaultMutation.Unarchive : VaultMutation.Archive)).IsEnabled(!Props.Busy) : null,
                        item.CanDelete ? DeleteButton(t, delete, !Props.Busy, iconOnly: true, permanent: item.IsDeleted) : null)
                        .Grid(row: 0, column: 1)));
        }
    }

    private sealed record DetailSecretProps(UiText Text, string Label, Func<string?> Read, Action<string> Copy,
        Action<string, InfoBarSeverity> Notify);

    private sealed class DetailSecretField : Component<DetailSecretProps>
    {
        public override Element Render()
        {
            var (revealed, setRevealed) = UseState<string?>(null);
            var t = Props.Text;

            string? Read()
            {
                try
                {
                    if (Props.Read() is { } value) return value;
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                Props.Notify(t.Get("Vault.CouldNotReadThisField"), InfoBarSeverity.Error);
                return null;
            }

            return DetailField(Props.Label, revealed ?? SecretMask, HStack(2,
                SecretVisibility(t, revealed is not null, () => setRevealed(revealed is null ? Read() : null)),
                ActionGlyph(t.Get("Common.Copy"), "\uE8C8", () =>
                {
                    if (Read() is { } value) Props.Copy(value);
                })));
        }
    }

    private static Element IconFor(AccountProfile account, VaultItem item, double size)
    {
        var uri = item.Type == 1 && !item.IsDeleted && item.CanLoadWebsiteIcon ? WebsiteIconUri(account, item.Website) : null;
        return uri is null ? Tile(ItemGlyph(item.Type), size) :
            new ComponentElement(typeof(WebsiteIcon), new IconProps(uri, size)).WithKey(uri);
    }

    private sealed record IconProps(string Uri, double Size);

    private sealed class WebsiteIcon : Component<IconProps>
    {
        public override Element Render()
        {
            var fallback = this.UseElementRef<Border>();
            void SetFallback(Visibility visibility)
            {
                if (fallback.Current is { XamlRoot: not null } element) element.Visibility = visibility;
            }
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                Border(Glyph("\uE774").HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
                    .CornerRadius(Radius).Background(Theme.ControlFillSecondary).Ref(fallback),
                Image(Props.Uri).Width(Props.Size - 8).Height(Props.Size - 8)
                    .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center)
                    .ImageOpened(() => SetFallback(Visibility.Collapsed))
                    .ImageFailed(_ => SetFallback(Visibility.Visible)))
                .Width(Props.Size).Height(Props.Size).AccessibilityHidden();
        }
    }

    private static Element DetailField(string label, string value, Element? actions) =>
        Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            VStack(4, Caption(label).Foreground(Theme.SecondaryText), Body(value).TextWrapping()).Grid(row: 0, column: 0),
            actions?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1));

    private const double BatchIconSize = 16;
    private const double BatchIconButtonWidth = 36;
    private const double BatchButtonHeight = 40;
    private const double BatchLabelButtonPadding = 15;
    private const double BatchIconButtonPadding = 9;
    private const double BatchButtonGap = 6;
    private const double BatchLabelGap = 5;
    private const double BatchBarHorizontalPadding = 8;
    private const double BatchBarVerticalPadding = 7;
    private const double BatchBarBorderWidth = 1;
    private const double BatchBarHeight = BatchButtonHeight + 2 * (BatchBarVerticalPadding + BatchBarBorderWidth);
    private const double BatchBarBottomInset = 8;
    private const double ActionGlyphSize = 32;
    private const double ActionGlyphIconSize = 16;

    private sealed class BatchActionLayout
    {
        private const double SelectionLabelWidth = 64;
        private const double ButtonBorderAllowance = 2;
        private static readonly TimeSpan TransitionDuration = TimeSpan.FromMilliseconds(150);
        private double _availableWidth = -1;
        private Storyboard? _transition;

        public void Stop()
        {
            _transition?.Stop();
            _transition = null;
        }

        public void Update(Border bar, double availableWidth)
        {
            if (availableWidth <= 0 || _availableWidth == availableWidth
                || bar.Child is not Grid surface || surface.Children[1] is not StackPanel actions) return;

            var buttons = actions.Children.Cast<Button>().Select(button =>
            {
                var content = (StackPanel)button.Content;
                var label = (TextBlock)content.Children[1];
                var measure = new TextBlock
                {
                    Text = label.Text, FontFamily = label.FontFamily, FontSize = label.FontSize,
                    FontWeight = label.FontWeight, IsTextScaleFactorEnabled = label.IsTextScaleFactorEnabled,
                };
                measure.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                var labelWidth = Math.Ceiling(measure.DesiredSize.Width);
                var fullWidth = Math.Max(BatchIconButtonWidth, BatchIconSize + labelWidth + BatchLabelGap
                    + 2 * BatchLabelButtonPadding + ButtonBorderAllowance);
                return (Button: button, Content: content, Label: label, LabelWidth: labelWidth, FullWidth: fullWidth);
            }).ToArray();
            var horizontalInsets = 2 * (BatchBarHorizontalPadding + BatchBarBorderWidth);
            var actionGaps = (buttons.Length - 1) * BatchButtonGap;
            var requiredWidth = buttons.Sum(item => item.FullWidth) + actionGaps + horizontalInsets + SelectionLabelWidth;
            var show = availableWidth >= requiredWidth;
            var wasMeasured = _availableWidth > 0;
            _availableWidth = availableWidth;
            if (buttons.All(item => item.Button.GetAnimationBaseValue(FrameworkElement.WidthProperty) is double width
                && width == (show ? item.FullWidth : BatchIconButtonWidth))) return;

            // Compress a width jump into the visible area before animating, keeping the leftmost action reachable.
            var compactWidth = buttons.Length * BatchIconButtonWidth;
            var shownWidth = buttons.Sum(item => double.IsFinite(item.Button.Width) ? item.Button.Width : BatchIconButtonWidth);
            var actionWidth = Math.Max(compactWidth, availableWidth - horizontalInsets - actionGaps - SelectionLabelWidth);
            var fraction = shownWidth <= actionWidth ? 1 : (actionWidth - compactWidth) / (shownWidth - compactWidth);
            var initial = buttons.Select(item => (item.Button.Width, item.Label.Width, item.Label.Opacity, item.Content.Spacing)).ToArray();
            Stop();
            var transition = wasMeasured && new UISettings().AnimationsEnabled
                ? new Storyboard { FillBehavior = FillBehavior.Stop } : null;
            for (var index = 0; index < buttons.Length; index++)
            {
                var (button, content, label, fullLabelWidth, fullWidth) = buttons[index];
                var (width, labelWidth, opacity, spacing) = initial[index];
                var targetWidth = show ? fullWidth : BatchIconButtonWidth;
                var targetLabelWidth = show ? fullLabelWidth : 0;
                var targetOpacity = show ? 1 : 0;
                var targetSpacing = show ? BatchLabelGap : 0;
                button.Width = targetWidth;
                label.Width = targetLabelWidth;
                label.Opacity = targetOpacity;
                content.Spacing = targetSpacing;
                if (transition is null) continue;
                Add(button, nameof(FrameworkElement.Width), BatchIconButtonWidth + (width - BatchIconButtonWidth) * fraction,
                    targetWidth, dependent: true);
                Add(label, nameof(FrameworkElement.Width), labelWidth * fraction, targetLabelWidth, dependent: true);
                Add(label, nameof(UIElement.Opacity), opacity, targetOpacity, dependent: false);
                Add(content, nameof(StackPanel.Spacing), spacing * fraction, targetSpacing, dependent: true);
            }
            _transition = transition;
            transition?.Begin();

            void Add(DependencyObject target, string property, double from, double to, bool dependent)
            {
                if (!double.IsFinite(from) || Math.Abs(from - to) < 0.1) return;
                var motion = new DoubleAnimation
                {
                    From = from, To = to, Duration = new Duration(TransitionDuration), EnableDependentAnimation = dependent,
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                };
                Storyboard.SetTarget(motion, target);
                Storyboard.SetTargetProperty(motion, property);
                transition!.Children.Add(motion);
            }
        }
    }

    private static ButtonElement ActionGlyph(string label, string glyph, Action? action = null) =>
        Button(Glyph(glyph, ActionGlyphIconSize), action).Width(ActionGlyphSize).Height(ActionGlyphSize).Padding(4).SubtleButton()
            .CornerRadius(Radius).AutomationName(label).ToolTip(label);

    private static void ApplyBatchDeleteStyle(Button button)
    {
        if (button.Resources.ThemeDictionaries.Count != 0) return;
        button.Resources.ThemeDictionaries.Add("Default", BatchDeleteResources(dark: true));
        button.Resources.ThemeDictionaries.Add("Light", BatchDeleteResources(dark: false));
        button.Resources.ThemeDictionaries.Add("HighContrast", new ResourceDictionary());
    }

    private static ResourceDictionary BatchDeleteResources(bool dark)
    {
        var hover = new SolidColorBrush(dark
            ? Windows.UI.Color.FromArgb(255, 255, 153, 164) : Windows.UI.Color.FromArgb(255, 196, 43, 28));
        var pressed = new SolidColorBrush(dark
            ? Windows.UI.Color.FromArgb(255, 231, 123, 137) : Windows.UI.Color.FromArgb(255, 163, 32, 23));
        var onRed = new SolidColorBrush(dark ? Microsoft.UI.Colors.Black : Microsoft.UI.Colors.White);
        return new ResourceDictionary
        {
            ["ButtonBackgroundPointerOver"] = hover,
            ["ButtonBorderBrushPointerOver"] = hover,
            ["ButtonForegroundPointerOver"] = onRed,
            ["ButtonBackgroundPressed"] = pressed,
            ["ButtonBorderBrushPressed"] = pressed,
            ["ButtonForegroundPressed"] = onRed,
        };
    }

    private static readonly Lazy<Style> CriticalActionStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button"
               BasedOn="{StaticResource DefaultButtonStyle}">
            <Setter Property="CornerRadius" Value="8" />
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCriticalBrush}" />
        </Style>
        """));

    private static string DeleteLabel(UiText t, bool permanent) => permanent
        ? t.Get("Vault.PermanentlyDelete") : t.Get("Common.Delete");

    private static ButtonElement DeleteButton(UiText t, Action delete, bool enabled, bool iconOnly = false, bool permanent = false)
    {
        var label = DeleteLabel(t, permanent);
        return (iconOnly ? ActionGlyph(label, "\uE74D", delete) : IconButton(label, "\uE74D", delete))
            .Foreground(Theme.Ref("SystemFillColorCriticalBrush")).IsEnabled(enabled);
    }

    private static VaultAction[] SortActions(UiText t, VaultSort sort, Action<VaultSort> change) =>
        new[]
        {
            (VaultSort.Name, t.Get("Common.Name")),
            (VaultSort.Modified, t.Get("Vault.DateModified")),
            (VaultSort.Created, t.Get("Vault.DateAdded")),
        }.Select(option => new VaultAction(option.Item2, option.Item1 == sort ? "\uE73E" : "\uE8CB",
            () => change(option.Item1))).ToArray();

    private static bool MatchesFilter(VaultItem item, string filter)
    {
        if (filter == Trash) return item.IsDeleted;
        if (item.IsDeleted) return false;
        if (filter == Archive) return item.IsArchived;
        if (item.IsArchived) return false;
        if (filter == Favorites) return item.Favorite;
        if (filter == NoFolder) return item.FolderId is null;
        if (filter == Personal) return item.OrganizationId is null;
        if (filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[OrganizationPrefix.Length..], out var organization))
            return item.OrganizationId == organization;
        if (filter.StartsWith(CollectionPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[CollectionPrefix.Length..], out var collection))
            return item.CollectionIds?.Contains(collection) == true;
        if (filter.StartsWith(TypePrefix, StringComparison.Ordinal) && int.TryParse(filter[TypePrefix.Length..], out var type))
            return item.Type == type;
        if (filter.StartsWith(FolderPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[FolderPrefix.Length..], out var folder))
            return item.FolderId == folder;
        return true;
    }

    private static string FilterTitle(UiText t, VaultItems vault, string filter)
    {
        if (filter == Archive) return t.Get("Settings.Archive");
        if (filter == Trash) return t.Get("Settings.Trash");
        if (filter == Favorites) return t.Get("Settings.Favorites");
        if (filter == NoFolder) return t.Get("Common.NoFolder");
        if (filter == Personal) return t.Get("Vault.MyVault");
        if (filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[OrganizationPrefix.Length..], out var organization))
            return vault.Organizations.FirstOrDefault(item => item.Id == organization)?.Name ?? t.Get("Vault.OrganizationVault");
        if (filter.StartsWith(CollectionPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[CollectionPrefix.Length..], out var collection))
            return vault.Collections.FirstOrDefault(item => item.Id == collection)?.Name ?? t.Get("Vault.Collection");
        if (filter.StartsWith(TypePrefix, StringComparison.Ordinal) && int.TryParse(filter[TypePrefix.Length..], out var type))
            return ItemType(t, type);
        if (filter.StartsWith(FolderPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[FolderPrefix.Length..], out var folder)
            && vault.Folders.FirstOrDefault(item => item.Id == folder) is { } match)
            return match.Name;
        return t.Get("Vault.AllItems");
    }

    private static string ItemType(UiText t, int type) => type switch
    {
        1 => t.Get("Vault.Logins"),
        2 => t.Get("Vault.SecureNotes"),
        3 => t.Get("Vault.Cards"),
        4 => t.Get("Vault.Identities"),
        5 => t.Get("Vault.SSHKeys"),
        6 => t.Get("Vault.BankAccounts"),
        7 => t.Get("Vault.DriversLicenses"),
        8 => t.Get("Vault.Passports"),
        _ => t.Get("Common.Item"),
    };

    private static string ItemKind(UiText t, int type) => type switch
    {
        1 => t.Get("Vault.Login"),
        2 => t.Get("Vault.SecureNote"),
        3 => t.Get("Vault.Card"),
        4 => t.Get("Vault.Identity"),
        5 => t.Get("Vault.SSHKey"),
        6 => t.Get("Vault.BankAccount"),
        7 => t.Get("Vault.DriversLicense"),
        8 => t.Get("Vault.Passport"),
        _ => t.Get("Common.Item"),
    };

    private static string ItemGlyph(int type) => type switch
    {
        1 => "\uE774", 2 => "\uE70B", 3 => "\uE8C7", 4 => "\uE779", 5 => "\uE192",
        6 => "\uE825", 7 => "\uE8D4", 8 => "\uE909", _ => "\uE8B7",
    };

    private static Uri? WebsiteUri(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var candidate = value.Trim();
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) &&
            (!candidate.Contains('.') || !Uri.TryCreate("https://" + candidate, UriKind.Absolute, out uri)))
            return null;
        return uri.Scheme is "https" or "http" && uri.Host.Length > 0 && uri.UserInfo.Length == 0 ? uri : null;
    }

    private static string? WebsiteIconUri(AccountProfile account, string? website)
    {
        if (WebsiteUri(website) is not { HostNameType: UriHostNameType.Dns, IsLoopback: false } uri) return null;
        var host = uri.IdnHost.TrimEnd('.');
        if (!host.Contains('.') || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase))
            return null;
        var server = account.Server == AccountServer.SelfHosted
            ? account.Endpoints?.Icons ?? account.ServerUrl + "/icons" : "https://icons.bitwarden.net";
        return $"{server}/{Uri.EscapeDataString(host)}/icon.png";
    }

    private static async void OpenWebsite(Uri? website)
    {
        if (website is not null) await Windows.System.Launcher.LaunchUriAsync(website);
    }
}
