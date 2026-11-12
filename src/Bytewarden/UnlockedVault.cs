using Bytewarden.Core;
using System.Security.Cryptography;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media.Animation;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private const string Favorites = "vault:favorites";
    private const string Archive = "vault:archive";
    private const string Trash = "vault:trash";
    private const string FolderGroup = "vault:folders";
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
            SidebarItem(t.Choose("所有项目", "All items"), "\uE8FD", Vault),
        };
        if (ShowSidebarItem(preferences, Favorites))
            items.Add(SidebarItem(t.Choose("收藏", "Favorites"), "\uE734", Favorites));
        if (hasCodes && ShowSidebarItem(preferences, VerificationCodes))
            items.Add(SidebarItem(t.Choose("动态验证码", "Verification codes"), "\uE916", VerificationCodes));
        var types = VaultTypes.Where(type => ShowSidebarItem(preferences, TypePrefix + type))
            .Select(type => SidebarItem(ItemType(t, type), ItemGlyph(type), TypePrefix + type)).ToArray();
        if (types.Length > 0)
            items.Add(SidebarItem(t.Choose("项目类型", "Item types"), "\uE80A", TypeGroup) with { Children = types });
        if (vault.Organizations.Count > 0)
        {
            var owners = new List<NavigationViewItemData> { SidebarItem(t.Choose("我的密码库", "My vault"), "\uE77B", Personal) };
            foreach (var organization in vault.Organizations)
            {
                var collections = vault.Collections.Where(collection => collection.OrganizationId == organization.Id)
                    .Select(collection => SidebarItem(collection.Name, "\uE8F1", CollectionPrefix + collection.Id.ToString("N"))).ToArray();
                owners.Add(SidebarItem(organization.Name, "\uE902", OrganizationPrefix + organization.Id.ToString("N")) with
                {
                    Children = collections,
                });
            }
            items.Add(SidebarItem(t.Choose("归属", "Ownership"), "\uE902", OwnershipGroup) with { Children = owners.ToArray() });
        }
        if (vault.Folders.Count > 0)
            items.Add(SidebarItem(t.Choose("文件夹", "Folders"), "\uE8B7", FolderGroup) with
            {
                Children = vault.Folders.Select(folder => SidebarItem(folder.Name, "\uE8B7", FolderPrefix + folder.Id.ToString("N"))).ToArray(),
            });
        if (ShowSidebarItem(preferences, Archive)) items.Add(SidebarItem(t.Choose("归档", "Archive"), "\uE7B8", Archive));
        if (ShowSidebarItem(preferences, Trash)) items.Add(SidebarItem(t.Choose("回收站", "Trash"), "\uE74D", Trash));
        var groups = new List<NavigationViewItemData>
        {
            SidebarItem(t.Choose("密码库", "Vault"), "\uE8F1", VaultGroup) with { Children = items.ToArray() },
        };
        AddToolsNavigation(groups, t, preferences, unlocked: true);
        return groups.ToArray();
    }

    private static NavigationViewItemData[] LockedNavigation(UiText t, Preferences preferences)
    {
        var items = new List<NavigationViewItemData> { SidebarItem(t.Choose("密码库", "Vault"), "\uE72E", Vault) };
        AddToolsNavigation(items, t, preferences, unlocked: false);
        return items.ToArray();
    }

    private static void AddToolsNavigation(List<NavigationViewItemData> items, UiText t, Preferences preferences, bool unlocked)
    {
        var tools = new[] { SidebarItem("Send", "\uE724", Send), GeneratorNavigation(t),
            SidebarItem(t.Choose("导入", "Import"), "\uE898", Import), SidebarItem(t.Choose("导出", "Export"), "\uE896", Export) }
            .Where(item => ShowSidebarItem(preferences, item.Tag!) && (unlocked || item.Tag == Generator)).ToArray();
        if (tools.Length > 0)
            items.Add(SidebarItem(t.Choose("工具", "Tools"), "\uE90F", ToolsGroup) with { Children = tools });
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
        SidebarItem(t.Choose("生成器", "Generator"), "\uE72C", Generator);

    private sealed record VaultProps(UiText Text, VaultSession Session, VaultItems Vault, AccountProfile Account, string Filter,
        bool Busy, bool Syncing, Action Lock, Action Sync, Action<Guid> CopyPassword, Action<string> Copy,
        Action<Guid, VaultMutation, Action?> Mutate, Action<Guid[], VaultMutation, Action?> MutateMany,
        Func<Func<Task>, CancellationToken, Task> RunEditorSave,
        Action<Guid, string> SaveFolder, Action<Guid> DeleteFolder, Action<OwnershipChange, Action, Action> ChangeOwnership,
        Action<string, InfoBarSeverity> Notify, Guid? OpenItem, VaultSort Sort, Action<VaultSort> SetSort, GeneratorProps Generator,
        double? PaneWidth, Action<double> SavePaneWidth);

    private sealed class UnlockedVault : Component<VaultProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var (search, setSearch) = UseState("");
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
            var (history, showHistory) = UseState<IReadOnlyList<VaultPasswordHistoryEntry>?>(null);
            var (folderEdit, setFolderEdit) = UseState<VaultFolder?>(null);
            var (folderName, setFolderName) = UseState("");
            var (folderDelete, setFolderDelete) = UseState<VaultFolder?>(null);
            var paneRef = this.UseElementRef<Border>();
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
                    Props.Notify(t.Choose("无法访问此项目，请同步后重试。", "This item is unavailable. Sync and try again."), InfoBarSeverity.Error);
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
                    : t.Choose($"已选 {ids.Length} 个项目", $"{ids.Length} selected items"), access =>
                {
                    if (ids.Length == 1) Props.Mutate(ids[0], change, access.Dispose);
                    else Props.MutateMany(ids, change, access.Dispose);
                });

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
                    Props.Notify(t.Choose("无法读取验证码。", "Verification code is unavailable."), InfoBarSeverity.Error);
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
                    Props.Notify(t.Choose("无法复制此字段，请同步后重试。", "Could not copy this field. Sync and try again."), InfoBarSeverity.Error);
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
            var matches = vault.Items.Where(item => MatchesFilter(item, filter) &&
                (item.Name.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                || item.UserName?.Contains(term, StringComparison.OrdinalIgnoreCase) == true
                || item.Website?.Contains(term, StringComparison.OrdinalIgnoreCase) == true));
            var filtered = (Props.Sort switch
            {
                VaultSort.Modified => matches.OrderByDescending(item => item.Modified),
                VaultSort.Created => matches.OrderByDescending(item => item.Created),
                _ => matches.OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase),
            }).ToArray();
            var selected = filtered.FirstOrDefault(item => item.Id == selectedId);
            var attachmentTarget = draft is { Id: var draftId } && draftId != Guid.Empty
                ? vault.Items.FirstOrDefault(item => item.Id == draftId && item.CanRead && item.CanEditAttachments) : null;
            var checkedItems = filtered.Where(item => marked.Contains(item.Id) && item.CanModify).ToArray();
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
                    Props.Notify(t.Choose("此项目已无法编辑，请同步后重试。", "This item can no longer be edited. Sync and try again."), InfoBarSeverity.Warning);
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
                    Props.Notify(t.Choose("每次最多删除 500 项。", "Delete up to 500 items at a time."), InfoBarSeverity.Error);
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
                    () => View(selected), () => Share(selected), change => Mutate([selected.Id], change));

            var syncLabel = Props.Syncing ? t.Choose("正在同步…", "Syncing…") : t.Choose("同步", "Sync");
            var lastSync = Props.Session.LastSynced.ToLocalTime().ToString("HH:mm");
            var canCreateBlob = Props.Session.CanCreatePersonalBlobItems
                && !filter.StartsWith(CollectionPrefix, StringComparison.Ordinal)
                && !filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal);
            List<VaultAction> newActions = Props.Session.CanWriteLegacyActions || canCreateBlob
                ? VaultTypes.Select(type => new VaultAction(ItemKind(t, type), ItemGlyph(type), () =>
                {
                    ReleasePane(); select(null);
                    var collection = filter.StartsWith(CollectionPrefix, StringComparison.Ordinal)
                        && Guid.TryParse(filter[CollectionPrefix.Length..], out var collectionId)
                            ? vault.Collections.FirstOrDefault(value => value.Id == collectionId) : null;
                    var owner = collection?.OrganizationId ?? (filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal)
                        && Guid.TryParse(filter[OrganizationPrefix.Length..], out var organizationId) ? organizationId : (Guid?)null);
                    edit(VaultSession.NewDraft(type, currentFolder?.Id, owner, collection?.CanAddItems == true ? (Guid[])[collection.Id] : null));
                })).ToList()
                : [];
            if (Props.Session.CanWriteFolders)
                newActions.Add(new VaultAction(t.Choose("文件夹", "Folder"), "\uE8B7",
                    () => EditFolder(new VaultFolder(Guid.Empty, ""))));
            var title = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                VStack(3, Title(FilterTitle(t, vault, filter)).TextTrimming(TextTrimming.CharacterEllipsis),
                    Props.Syncing || Props.Session.CanWriteLegacyActions ? null : Caption(Props.Session.IsOffline
                        ? t.Choose("离线 · 只读", "Offline · Read only")
                        : t.Choose("V2 加密", "V2 encryption")).Foreground(Theme.SecondaryText))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                HStack(8,
                    currentFolder is null ? null : ActionGlyph(t.Choose("编辑文件夹", "Edit folder"), "\uE70F",
                        () => EditFolder(currentFolder)).IsEnabled(!Props.Busy && Props.Session.CanWriteFolders && draft is null),
                    ActionMenu(IconButton(t.Choose("新增", "New"), "\uE710").AccentButton()
                        .IsEnabled(!Props.Busy && newActions.Count != 0 && draft is null), newActions),
                    Button(HStack(7, Props.Syncing ? BusyRing() : Glyph("\uE895"), Body(syncLabel)), Props.Sync)
                        .AutomationName(syncLabel).CornerRadius(Radius).IsEnabled(!Props.Busy && draft is null)
                        .ToolTip(t.Choose($"上次同步：{lastSync}", $"Last synced: {lastSync}")),
                    IconButton(t.Choose("锁定", "Lock"), "\uE72E", Props.Lock)).Grid(row: 0, column: 1));
            var itemList = filtered.Length == 0
                ? Surface(Description(t.Choose("没有符合条件的项目。", "No matching items."))).VAlign(VerticalAlignment.Top)
                : Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                    Border(LazyVStack(filtered, item => item.Id.ToString(),
                    (item, _) => new ComponentElement(typeof(VaultRow), new VaultRowProps(Props, item,
                        item.Id == selectedId, draft is not null, marked.Contains(item.Id), () => View(item),
                        () => OpenEditor(item), () => OpenEditor(item, clone: true), () => Delete([item]),
                        () => Attachments(item), () => ChangeOwnership(item), () => Share(item),
                        check => ToggleCheck(item.Id, check), change => Mutate([item.Id], change),
                        () => CopySecret(item, false), () => CopySecret(item, true), value => CopyField(item, value), field => CopyItemField(item, field)))))
                        .Grid(row: 0, column: 0),
                    Border(null).Set(ScrollEdgeFade.AttachList).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0));
            var content = Grid(columns: pane is null ? [GridSize.Star()] : [GridSize.Star(1.18), GridSize.Px(VaultPaneSplitter.Gutter), GridSize.Star()],
                rows: [GridSize.Star()],
                Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                    Grid(columns: [GridSize.Star(), GridSize.Px(3 * ActionGlyphSize + 2 * VaultRowActionGap)], rows: [GridSize.Auto],
                        Caption(t.Choose("名称", "Name")).Foreground(Theme.SecondaryText).Grid(row: 0, column: 0),
                        Caption(t.Choose("操作", "Actions")).Foreground(Theme.SecondaryText).Grid(row: 0, column: 1))
                        .Padding(94, 4, VaultRowPadding + VaultRowEndMargin, 8).Grid(row: 0, column: 0),
                    itemList.Grid(row: 1, column: 0)).Grid(row: 0, column: 0),
                pane is null ? null : new Microsoft.UI.Reactor.Hosting.XamlHostElement(
                    static () => new VaultPaneSplitter(), control => ((VaultPaneSplitter)control).Configure(
                        Props.PaneWidth, Props.SavePaneWidth, t.Choose("调整宽度", "Resize pane")))
                    .WithKey("vault-splitter").Grid(row: 0, column: 1),
                pane is null ? null : Border(Border(pane).WithKey(paneKey!).OnMountAdd(PanelMotion.EnterWhenLoaded))
                    .Ref(paneRef).Grid(row: 0, column: 2));

            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                VStack(12, title,
                    Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        AutoSuggestBox(search, value => { setSearch(value); select(null); ReleasePane(); },
                        query => { if (!string.IsNullOrWhiteSpace(query) && filtered.Length > 0) View(filtered[0]); })
                        .QueryIcon(SymbolIcon("Find"))
                        .IsEnabled(draft is null)
                        .PlaceholderText(t.Choose("搜索密码库", "Search vault"))
                        .AutomationName(t.Choose("搜索密码库", "Search vault")).CornerRadius(Radius).Grid(row: 0, column: 0),
                        Border(ActionMenu(ActionGlyph(t.Choose("排序", "Sort"), "\uE8CB"), SortActions(t, Props.Sort, Props.SetSort)))
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 },
                    checkedItems.Length == 0 ? null : HStack(8,
                        Caption(t.Choose($"已选 {checkedItems.Length} 项", $"{checkedItems.Length} selected")).VAlign(VerticalAlignment.Center),
                        IconButton(t.Choose("清除选择", "Clear selection"), "\uE711", () => mark([])).SubtleButton(),
                        filter == Trash ? IconButton(t.Choose("恢复", "Restore"), "\uE777", () => Bulk(VaultMutation.Restore))
                            .IsEnabled(!Props.Busy && draft is null && checkedItems.All(item => item.CanRestore)) : IconButton(
                                filter == Archive ? t.Choose("取消归档", "Unarchive") : t.Choose("归档", "Archive"), "\uE7B8",
                                () => Bulk(filter == Archive ? VaultMutation.Unarchive : VaultMutation.Archive))
                            .IsEnabled(!Props.Busy && draft is null && checkedItems.All(item => item.CanArchive)),
                        DeleteButton(t, () => Delete(checkedItems), !Props.Busy && draft is null && checkedItems.All(item => item.CanDelete), permanent: filter == Trash)),
                    vault.Unavailable > 0
                        ? Description(t.Choose($"有 {vault.Unavailable} 个项目暂时无法显示。", $"{vault.Unavailable} items are unavailable in this version."))
                        : null).Grid(row: 0, column: 0),
                content.Margin(0, 12, 0, 0).Grid(row: 1, column: 0),
                confirmDelete is not { Length: > 0 } pending ? null : ConfirmDeletion(pending),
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
                history is null ? null : (ContentDialog(t.Choose("密码历史记录", "Password history"),
                    ScrollView(VStack(12, history.Select((entry, index) =>
                        new ComponentElement(typeof(DetailSecretField), new DetailSecretProps(t,
                            entry.LastUsed?.ToLocalTime().ToString("g") ?? "—", () => entry.Password, Props.Copy, Props.Notify))
                            .WithKey(index.ToString())).ToArray())).MaxHeight(360), "").Closed(_ =>
                    {
                        showHistory(null); historyAccess.Current?.Dispose(); historyAccess.Current = null;
                    }) with
                    {
                        IsOpen = true,
                        CloseButtonText = t.Choose("关闭", "Close"),
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) =>
                        dialog.RequestedTheme = paneRef.Current?.ActualTheme ?? ElementTheme.Default),
                folderEdit is null ? null : FolderEditor(folderEdit),
                folderDelete is null ? null : (ContentDialog(t.Choose("删除文件夹", "Delete folder"),
                    Description(t.Choose($"删除「{folderDelete.Name}」？其中的项目会保留在密码库。",
                        $"Delete “{folderDelete.Name}”? Its items will stay in your vault.")),
                    t.Choose("删除文件夹", "Delete folder")).Closed(result =>
                    {
                        setFolderDelete(null);
                        if (result == ContentDialogResult.Primary) Props.DeleteFolder(folderDelete.Id);
                    }) with
                    {
                        IsOpen = true,
                        CloseButtonText = t.Choose("取消", "Cancel"),
                        DefaultButton = ContentDialogButton.Close,
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Generator.Theme)
                    .WithKey("folder-delete"))
                .Padding(24);

            Element ConfirmDeletion(VaultItem[] items)
            {
                var permanent = items[0].IsDeleted;
                var label = DeleteLabel(t, permanent);
                var message = permanent
                    ? items.Length == 1
                        ? t.Choose($"永久删除「{items[0].Name}」？此操作无法撤销。", $"Permanently delete “{items[0].Name}”? This cannot be undone.")
                        : t.Choose($"永久删除这 {items.Length} 个项目？此操作无法撤销。", $"Permanently delete these {items.Length} items? This cannot be undone.")
                    : items.Length == 1
                        ? t.Choose($"将「{items[0].Name}」移到回收站？", $"Move “{items[0].Name}” to the trash?")
                        : t.Choose($"将 {items.Length} 个项目移到回收站？", $"Move {items.Length} items to the trash?");
                return (ContentDialog(label, Description(message), label).Closed(result =>
                {
                    setConfirmDelete(null);
                    if (result != ContentDialogResult.Primary) return;
                    var mutation = permanent ? VaultMutation.PermanentDelete : VaultMutation.Trash;
                    Mutate(items.Select(item => item.Id).ToArray(), mutation);
                }) with
                {
                    IsOpen = true,
                    CloseButtonText = t.Choose("取消", "Cancel"),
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
                return (ContentDialog(existing ? t.Choose("编辑文件夹", "Edit folder") : t.Choose("新建文件夹", "New folder"),
                    TextBox(folderName, setFolderName, header: t.Choose("文件夹名称", "Folder name"))
                        .CornerRadius(Radius).Set(control => control.MaxLength = VaultSession.MaxFolderNameLength),
                    t.Choose("保存", "Save")).Closed(result =>
                    {
                        setFolderEdit(null);
                        if (result == ContentDialogResult.Primary && valid) Props.SaveFolder(folder.Id, trimmed);
                        if (result == ContentDialogResult.Secondary && existing) setFolderDelete(folder);
                    }) with
                    {
                        IsOpen = true,
                        IsPrimaryButtonEnabled = valid,
                        SecondaryButtonText = existing ? t.Choose("删除文件夹", "Delete folder") : "",
                        CloseButtonText = t.Choose("取消", "Cancel"),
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
                    Props.Notify(t.Choose("无法读取密码历史记录。", "Could not read password history."), InfoBarSeverity.Error);
                }
            });

            void Bulk(VaultMutation mutation)
            {
                if (checkedItems.Length > 500)
                {
                    Props.Notify(t.Choose("每次最多操作 500 项。", "Select up to 500 items at a time."), InfoBarSeverity.Error);
                    return;
                }
                Mutate(checkedItems.Select(item => item.Id).ToArray(), mutation);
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
                                ["name"] = t.Choose($"{item.Name}（副本）", $"{item.Name} (copy)"),
                            };
                            edit(editable with { Id = Guid.Empty, CloneSource = item.Id, FolderId = item.FolderId, Fields = fields });
                        }
                        else edit(editable);
                        return;
                    }
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException or VaultInputException) { }
                ReleasePane();
                Props.Notify(t.Choose("无法编辑此项目。", "This item cannot be edited."), InfoBarSeverity.Error);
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

            var copyLabel = t.Choose("复制", "Copy");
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
                return DetailField(t.Choose("网站", "Website"), website.Address,
                    HStack(2, uri is null ? null : ActionGlyph(t.Choose("打开网站", "Open website"), "\uE8A7", () => OpenWebsite(uri)),
                        CopyValue(website.Address)));
            }).ToArray() ?? [];
            var customFields = data?.CustomFields.Select(field =>
            {
                var name = field.Name.Length == 0 ? t.Choose("未命名字段", "Unnamed field") : field.Name;
                return field.Type switch
                {
                    VaultFieldType.Hidden => field.Value.Length == 0 ? DetailField(name, "", null)
                        : SecretField(name, "", field.SourceIndex),
                    VaultFieldType.Boolean => DetailField(name, field.Value.Equals("true", StringComparison.OrdinalIgnoreCase)
                        ? t.Choose("是", "Yes") : t.Choose("否", "No"), null),
                    VaultFieldType.Linked => DetailField(name, VaultEditor.LinkedFields(item.Type)
                        .FirstOrDefault(link => link.Id == field.LinkedId).Field is { } linked
                            ? VaultEditor.FieldLabel(t, linked) : t.Choose("关联字段", "Linked field"), null),
                    VaultFieldType.Text => DetailField(name, field.Value, CopyValue(field.Value)),
                    _ => DetailField(name, t.Choose("未知字段类型", "Unknown field type"), null),
                };
            }).ToArray() ?? [];
            var notes = data?.Fields.GetValueOrDefault("notes");
            var details = VStack(12,
                Surface(HStack(12, IconFor(Props.Account, item, 44), VStack(5, BodyStrong(item.Name).TextWrapping(),
                    Description(item.OrganizationName ?? folder ?? ItemType(t, item.Type))))),
                item.OrganizationId is null ? null : Description(t.Choose("组织密码库", "Organization vault") + " · "
                    + (item.Editable ? t.Choose("可以编辑", "Can edit") : t.Choose("只读", "Read only"))),
                item.CanReadSensitive ? null : Description(t.Choose("组织权限已隐藏密码和敏感字段。", "Passwords and sensitive fields are hidden by organization permissions.")),
                item.RequiresMasterPassword && Props.Session.RequiresItemAuthorization((Guid[])[item.Id])
                    ? IconButton(t.Choose("验证主密码", "Verify master password"), "\uE72E", authorize).AccentButton()
                    : item.CanRead && data is null ? Description(t.Choose("无法读取项目内容。", "Could not read item contents.")) : null,
                itemFields.Length == 0 ? null : Surface(VStack(12,
                    Caption(item.Type == 1 ? t.Choose("登录凭据", "Login credentials") : ItemKind(t, item.Type)).Foreground(Theme.SecondaryText),
                    VStack(12, itemFields))),
                item.HasTotp ? VerificationCodeCard(t, Props.Session, item, Props.Copy) : null,
                websites.Length == 0 ? null : Surface(VStack(12, websites)),
                data?.Passkeys is not { Count: > 0 } passkeys ? null : Surface(VStack(8,
                    Caption(t.Choose("通行密钥", "Passkeys")).Foreground(Theme.SecondaryText),
                    VStack(8, passkeys.Select(passkey => DetailField(passkey.RelyingParty, passkey.UserName, null)
                        .WithKey(passkey.SourceIndex.ToString())).ToArray()))),
                string.IsNullOrEmpty(notes) ? null : Surface(DetailField(t.Choose("备注", "Notes"), notes, CopyValue(notes))),
                customFields.Length == 0 ? null : Surface(VStack(12,
                    Caption(t.Choose("自定义字段", "Custom fields")).Foreground(Theme.SecondaryText), VStack(12, customFields))),
                item.HasPasswordHistory ? IconButton(t.Choose("密码历史记录", "Password history"), "\uE81C", history) : null);
            return ItemPane(t.Choose($"查看{ItemKind(t, item.Type)}", $"View {ItemKind(t, item.Type).ToLowerInvariant()}"), details,
                HStack(4, item.CanShare ? ActionGlyph(t.Choose("通过链接分享", "Share via link"), "\uE72D", share)
                    .IsEnabled(!Props.Busy) : null, ActionGlyph(t.Choose("关闭详情", "Close details"), "\uE711", close)),
                !item.CanModify && !item.CanRead ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    item.Editable ? IconButton(t.Choose("编辑", "Edit"), "\uE70F", edit)
                        .AccentButton().IsEnabled(!Props.Busy).HAlign(HorizontalAlignment.Left).Grid(row: 0, column: 0) : null,
                    HStack(8,
                        item.IsDeleted
                            ? item.CanRestore ? ActionGlyph(t.Choose("恢复", "Restore"), "\uE777", () => mutate(VaultMutation.Restore)).IsEnabled(!Props.Busy) : null
                            : item.CanArchive ? ActionGlyph(item.IsArchived ? t.Choose("取消归档", "Unarchive") : t.Choose("归档", "Archive"), "\uE7B8",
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
                Props.Notify(t.Choose("无法读取此字段。", "Could not read this field."), InfoBarSeverity.Error);
                return null;
            }

            return DetailField(Props.Label, revealed ?? SecretMask, HStack(2,
                SecretVisibility(t, revealed is not null, () => setRevealed(revealed is null ? Read() : null)),
                ActionGlyph(t.Choose("复制", "Copy"), "\uE8C8", () =>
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

    private const double ActionGlyphSize = 32;

    private static ButtonElement ActionGlyph(string label, string glyph, Action? action = null) =>
        Button(Glyph(glyph), action).Width(ActionGlyphSize).Height(ActionGlyphSize).Padding(4).SubtleButton()
            .CornerRadius(Radius).AutomationName(label).ToolTip(label);

    private static readonly Lazy<Style> CriticalActionStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button"
               BasedOn="{StaticResource DefaultButtonStyle}">
            <Setter Property="CornerRadius" Value="8" />
            <Setter Property="Foreground" Value="{ThemeResource SystemFillColorCriticalBrush}" />
        </Style>
        """));

    private static string DeleteLabel(UiText t, bool permanent) => permanent
        ? t.Choose("永久删除", "Permanently delete") : t.Choose("删除", "Delete");

    private static ButtonElement DeleteButton(UiText t, Action delete, bool enabled, bool iconOnly = false, bool permanent = false)
    {
        var label = DeleteLabel(t, permanent);
        return (iconOnly ? ActionGlyph(label, "\uE74D", delete) : IconButton(label, "\uE74D", delete))
            .Foreground(Theme.Ref("SystemFillColorCriticalBrush")).IsEnabled(enabled);
    }

    private static VaultAction[] SortActions(UiText t, VaultSort sort, Action<VaultSort> change) =>
        new[]
        {
            (VaultSort.Name, t.Choose("名称", "Name")),
            (VaultSort.Modified, t.Choose("修改日期", "Date modified")),
            (VaultSort.Created, t.Choose("添加日期", "Date added")),
        }.Select(option => new VaultAction(option.Item2, option.Item1 == sort ? "\uE73E" : "\uE8CB",
            () => change(option.Item1))).ToArray();

    private static bool MatchesFilter(VaultItem item, string filter)
    {
        if (filter == Trash) return item.IsDeleted;
        if (item.IsDeleted) return false;
        if (filter == Archive) return item.IsArchived;
        if (item.IsArchived) return false;
        if (filter == Favorites) return item.Favorite;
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
        if (filter == Archive) return t.Choose("归档", "Archive");
        if (filter == Trash) return t.Choose("回收站", "Trash");
        if (filter == Favorites) return t.Choose("收藏", "Favorites");
        if (filter == Personal) return t.Choose("我的密码库", "My vault");
        if (filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[OrganizationPrefix.Length..], out var organization))
            return vault.Organizations.FirstOrDefault(item => item.Id == organization)?.Name ?? t.Choose("组织密码库", "Organization vault");
        if (filter.StartsWith(CollectionPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[CollectionPrefix.Length..], out var collection))
            return vault.Collections.FirstOrDefault(item => item.Id == collection)?.Name ?? t.Choose("集合", "Collection");
        if (filter.StartsWith(TypePrefix, StringComparison.Ordinal) && int.TryParse(filter[TypePrefix.Length..], out var type))
            return ItemType(t, type);
        if (filter.StartsWith(FolderPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[FolderPrefix.Length..], out var folder)
            && vault.Folders.FirstOrDefault(item => item.Id == folder) is { } match)
            return match.Name;
        return t.Choose("所有项目", "All items");
    }

    private static string ItemType(UiText t, int type) => type switch
    {
        1 => t.Choose("登录项", "Logins"),
        2 => t.Choose("安全笔记", "Secure notes"),
        3 => t.Choose("支付卡", "Cards"),
        4 => t.Choose("身份", "Identities"),
        5 => t.Choose("SSH 密钥", "SSH keys"),
        6 => t.Choose("银行账户", "Bank accounts"),
        7 => t.Choose("驾照", "Driver’s licenses"),
        8 => t.Choose("护照", "Passports"),
        _ => t.Choose("项目", "Item"),
    };

    private static string ItemKind(UiText t, int type) => type switch
    {
        1 => t.Choose("登录", "Login"),
        2 => t.Choose("安全笔记", "Secure note"),
        3 => t.Choose("支付卡", "Card"),
        4 => t.Choose("身份", "Identity"),
        5 => t.Choose("SSH 密钥", "SSH key"),
        6 => t.Choose("银行账户", "Bank account"),
        7 => t.Choose("驾照", "Driver’s license"),
        8 => t.Choose("护照", "Passport"),
        _ => t.Choose("项目", "Item"),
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
