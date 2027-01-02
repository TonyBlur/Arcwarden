using Arcwarden.Core;
using System.Security.Cryptography;
using DispatcherQueue = Microsoft.UI.Dispatching.DispatcherQueue;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private static bool CanSelectForBatch(VaultItem item) => item.CanModify || !item.IsDeleted && item.CanArchive;

    private enum VaultShortcut { FocusSearch, NewLogin }

    private sealed record OpenItemRequest(Guid ItemId, bool StartEdit = false);

    private sealed record VaultProps(UiText Text, VaultSession Session, VaultItems Vault, AccountProfile Account, string Filter,
        VaultBrowseState Browse, PageScrollPosition ScrollPosition, bool Busy, bool Syncing, Action Lock, Action Sync, Action<Guid> CopyPassword, Action<string> Copy,
        Action<Guid, VaultMutation, Action?> Mutate, Action<Guid[], VaultMutation, Action?> MutateMany,
        Action<Guid[], Guid?, string?, Action, Action> MoveToFolder,
        Func<Func<Task>, CancellationToken, Task> RunEditorSave,
        Action<Guid> EditFolder, Action<Guid?, Guid?> NewSharedFolder, Action<Guid> EditSharedFolder,
        Action<Guid> ManageSharedFolderAccess, Action<Guid> DeleteSharedFolder,
        Action<string> Navigate, Action<Guid> OpenSharedFolder,
        IReadOnlyList<VaultSharedFolderTree> SharedFolderTrees, IReadOnlyList<Guid> PinnedSharedFolders, Action<Guid, bool> SetSharedFolderPinned,
        Action<OwnershipChange, Action, Action> ChangeOwnership,
        Action<string, InfoBarSeverity> Notify, OpenItemRequest? OpenItem, Func<VaultShortcut?> TakeShortcut,
        VaultItemSort Sort, Action<VaultItemSort> SetSort, GeneratorProps Generator,
        Material Material, bool ShowQuickCopy, bool ShowModifiedColumn, bool ShowCreatedColumn, Action<bool, bool> SetDateColumns,
        double? PaneWidth, Action<double> SavePaneWidth, Action<Func<bool>?> RetainInBackground,
        bool OpenItemsInNewWindow, Action<Guid, bool> PopOutItem, Action<VaultEditDraft> PopOutDraft);

    private sealed class UnlockedVault : Component<VaultProps>
    {
        private const double QuickCopyMinimumListWidth = 620;
        private static readonly TimeSpan SearchDebounce = TimeSpan.FromMilliseconds(100);

        public override Element Render()
        {
            var t = Props.Text;
            var (search, setSearch) = UseState(Props.Browse.Search);
            var (advancedSort, setAdvancedSort) = UseState(Props.Browse.AdvancedSort);
            var (filters, setFilters) = UseState(Props.Browse.Filters);
            var (searchResult, setSearchResult) = UseState<VaultSearchResult?>(null);
            var pendingSearchSubmit = UseRef<(VaultItem[] Scope, string Term)?>(null);
            var waitingSearch = UseRef<(VaultItem[] Scope, string Term, TaskCompletionSource Submit)?>(null);
            var (workspaceWidth, setWorkspaceWidth) = UseState(0.0);
            var (dragPaneWidth, setDragPaneWidth) = UseState<double?>(null);
            var (folderPreviewRows, setFolderPreviewRows) = UseState(1);
            var latestWorkspaceWidth = UseRef(0.0);
            var latestFolderPreviewRows = UseRef(1);
            var resizeDispatchPending = UseRef(false);
            var columnScroll = UseMemo(() => new VaultColumnScroll(), []);
            var searchBox = this.UseElementRef<AutoSuggestBox>();
            var (selectedId, select) = UseState<Guid?>(null);
            var (draft, edit) = UseState<VaultEditDraft?>(null);
            var committedDraft = UseRef<VaultEditDraft?>(null);
            UseEffect(() => { committedDraft.Current = null; }, draft);
            var emptySelection = UseMemo(() => new HashSet<Guid>(), []);
            var (marked, setMarked) = UseState(emptySelection);
            var latestSelection = UseRef(emptySelection);
            var selectionAnchor = UseRef<(Guid Id, Guid[] Order)?>(null);
            void Mark(HashSet<Guid> selection, (Guid Id, Guid[] Order)? anchor = null)
            {
                // Row events can arrive before Reactor renders the previous change.
                latestSelection.Current = selection;
                selectionAnchor.Current = anchor;
                setMarked(selection);
            }
            var (attachments, showAttachments) = UseState<VaultItem?>(null);
            var (ownership, setOwnership) = UseState<(VaultItem[] Items, bool FromSelection)?>(null);
            var (share, setShare) = UseState<VaultItem?>(null);
            var (authorization, setAuthorization) = UseState<ItemAuthorizationRequest?>(null);
            var paneAccess = UseRef<VaultItemAccess?>(null);
            var pendingClone = UseRef<CloneConfirmation?>(null);
            var (cloneConfirmation, setCloneConfirmation) = UseState<CloneConfirmation?>(null);
            var attachmentAccess = UseRef<VaultItemAccess?>(null);
            var historyAccess = UseRef<VaultItemAccess?>(null);
            var ownershipAccess = UseRef<VaultItemAccess?>(null);
            var shareAccess = UseRef<VaultItemAccess?>(null);
            var active = UseRef(true);
            var handledOpenItem = UseRef<OpenItemRequest?>(null);
            var listPaneRef = this.UseElementRef<Grid>();
            var paneRef = this.UseElementRef<Border>();
            var innerPaneRef = this.UseElementRef<Border>();
            var paneMotion = UseRef<PanelMotion.AnimationHandle?>(null);
            var closeGeneration = UseRef(0);
            var isClosing = UseRef(false);
            var lastSplitPane = UseRef(false);
            var lastPaneOnly = UseRef(false);
            UseEffect(() => () =>
            {
                active.Current = false;
                closeGeneration.Current++;
                isClosing.Current = false;
                var running = paneMotion.Current;
                paneMotion.Current = null;
                running?.Stop();
                paneAccess.Current?.Dispose();
                pendingClone.Current?.Access.Dispose();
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
            var keepInBackground = draft is not null || marked.Count != 0 ||
                attachments is not null || ownership is not null || share is not null || authorization is not null ||
                confirmDelete is not null || confirmArchive is not null || folderSelection is not null || history is not null
                || cloneConfirmation is not null;
            UseEffect(() =>
            {
                Props.RetainInBackground(() => keepInBackground || latestSelection.Current.Count != 0);
                return () => Props.RetainInBackground(null);
            }, keepInBackground);

            var vault = Props.Vault;
            var filter = Props.Filter;
            void CancelPaneClose()
            {
                var wasClosing = isClosing.Current || paneMotion.Current is not null;
                closeGeneration.Current++;
                isClosing.Current = false;
                var running = paneMotion.Current;
                paneMotion.Current = null;
                running?.Stop();
                if (wasClosing)
                {
                    PanelMotion.Reset(paneRef.Current);
                    PanelMotion.Reset(innerPaneRef.Current);
                }
                else if (paneRef.Current is { } panel)
                {
                    PanelMotion.Reset(panel);
                }
            }

            void ClosePane(Action finish)
            {
                if (isClosing.Current) return;
                CancelPaneClose();
                if (paneRef.Current is not { IsLoaded: true } panel || !SystemMotion.AnimationsEnabled)
                {
                    finish();
                    return;
                }
                isClosing.Current = true;
                var generation = ++closeGeneration.Current;
                PanelMotion.Reset(innerPaneRef.Current);
                paneMotion.Current = PanelMotion.Play(panel, showing: false, horizontal: true, completed: () =>
                {
                    if (!active.Current || closeGeneration.Current != generation) return;
                    paneMotion.Current = null;
                    isClosing.Current = false;
                    finish();
                });
            }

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

            void CloseDetailsPane() => ClosePane(() =>
            {
                select(null);
                ReleasePane();
            });

            void View(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                CancelPaneClose();
                ReleasePane();
                paneAccess.Current = access;
                select(item.Id);
            });

            void OpenItemDefault(VaultItem item)
            {
                if (Props.OpenItemsInNewWindow)
                {
                    Props.PopOutItem(item.Id, false);
                    return;
                }
                View(item);
            }

            void Attachments(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                attachmentAccess.Current?.Dispose();
                attachmentAccess.Current = access;
                showAttachments(item);
            });

            void ChangeOwnership(VaultItem[] items, bool fromSelection = false)
            {
                if (items.Length > 500)
                {
                    Props.Notify(t.Get("Vault.SelectUpTo500ItemsAtATime"), InfoBarSeverity.Error);
                    return;
                }
                WithAccess(items.Select(item => item.Id).ToArray(),
                    items.Length == 1 ? items[0].Name : t.Format("Vault.SelectedItems", items.Length), access =>
                {
                    ownershipAccess.Current?.Dispose(); ownershipAccess.Current = access;
                    setOwnership((items, fromSelection));
                });
            }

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
                if (Props.OpenItem is { } request && !Equals(handledOpenItem.Current, request)
                    && vault.Items.FirstOrDefault(item => item.Id == request.ItemId) is { } item)
                {
                    handledOpenItem.Current = request;
                    if (Props.OpenItemsInNewWindow)
                        Props.PopOutItem(item.Id, request.StartEdit && item.Editable);
                    else if (request.StartEdit && item.Editable)
                        OpenEditor(item);
                    else
                        View(item);
                }
                return () => { };
            }, Props.OpenItem);
            var currentFolder = filter.StartsWith(FolderPrefix, StringComparison.Ordinal)
                && Guid.TryParse(filter[FolderPrefix.Length..], out var currentFolderId)
                ? vault.Folders.FirstOrDefault(folder => folder.Id == currentFolderId) : null;
            var currentCollection = filter.StartsWith(CollectionPrefix, StringComparison.Ordinal)
                && Guid.TryParseExact(filter.AsSpan(CollectionPrefix.Length), "N", out var collectionId)
                ? VaultSharedFolders.FindVisible(vault, collectionId) : null;
            var unassigned = TryReadUnassignedRoute(filter, out var unassignedOwner);
            var organizationId = unassigned ? unassignedOwner
                : filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal)
                    && Guid.TryParseExact(filter.AsSpan(OrganizationPrefix.Length), "N", out var ownerId)
                    ? ownerId : currentCollection?.OrganizationId;
            var organizationTree = Props.SharedFolderTrees.FirstOrDefault(tree => tree.Organization.Id == organizationId);
            var folderPath = UseMemo(() =>
            {
                if (currentFolder is not null)
                    return VaultFolderHierarchy.FindPath(VaultFolderHierarchy.Build(vault.Folders,
                        StringComparer.Create(t.Culture, ignoreCase: true)), currentFolder.Id);
                return currentCollection is { IsDefault: false } && organizationTree is not null
                    ? VaultFolderHierarchy.FindPath(organizationTree.Roots, currentCollection.Id) : [];
            }, vault.Folders, currentFolder?.Id ?? Guid.Empty, currentCollection?.Id ?? Guid.Empty,
                organizationTree ?? (object)"no-organization", t.Culture);
            var defaultCollection = UseMemo(() => filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal)
                && Guid.TryParseExact(filter.AsSpan(OrganizationPrefix.Length), "N", out var owner)
                ? vault.Collections.FirstOrDefault(folder => folder.OrganizationId == owner && folder.IsDefault)?.Id : null, vault, filter);
            var term = search.Trim();
            var advancedSearch = VaultSession.IsAdvancedSearch(term);
            var effectiveSort = advancedSearch ? advancedSort : Props.Sort;
            var isTypePage = filter.StartsWith(TypePrefix, StringComparison.Ordinal);
            var isPersonalFolderPage = currentFolder is not null || filter == NoFolder;
            var isPersonalVaultPage = filter == Personal;
            var isOrganizationPage = filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal);
            var isCollectionPage = currentCollection is not null;
            var showTypeFilter = !isTypePage;
            var showVaultsFilter = !unassigned && !isPersonalVaultPage && !isOrganizationPage && !isCollectionPage;
            var showMyItemsFilter = !unassigned && !isPersonalVaultPage && !isCollectionPage && defaultCollection is not null;
            var showSharedFoldersFilter = !unassigned && !isPersonalVaultPage && !isCollectionPage;
            var showPersonalFoldersFilter = !unassigned && !isPersonalFolderPage && (vault.Folders.Count > 0 || filters.Folders.Length > 0);
            var scopeFilters = filters;
            if (!showTypeFilter && scopeFilters.Type is not null) scopeFilters = scopeFilters with { Type = null };
            if (!showVaultsFilter && scopeFilters.Vaults.Length > 0) scopeFilters = scopeFilters with { Vaults = [] };
            if (!showMyItemsFilter && scopeFilters.MyItems) scopeFilters = scopeFilters with { MyItems = false };
            if (!showSharedFoldersFilter && scopeFilters.SharedFolders.Length > 0) scopeFilters = scopeFilters with { SharedFolders = [] };
            if (!showPersonalFoldersFilter && scopeFilters.Folders.Length > 0) scopeFilters = scopeFilters with { Folders = [] };
            var listScroll = term.Length == 0 && scopeFilters.IsEmpty ? Props.ScrollPosition : Props.Browse.ScrollFor(filter);
            var scoped = UseMemo(() => vault.Items
                .Where(item => MatchesFilter(item, filter, currentCollection) && scopeFilters.Matches(item, defaultCollection)).ToArray(),
                vault, filter, scopeFilters, defaultCollection.GetValueOrDefault(), currentCollection ?? (object)"no-shared-folder");
            var filterOptions = UseMemo(() => BuildFilterOptions(t, vault, Props.SharedFolderTrees), vault, Props.SharedFolderTrees, t.Culture);
            var scopedFilterOptions = isOrganizationPage && organizationId is { } orgScope
                ? filterOptions with
                {
                    SharedFolders = filterOptions.SharedFolders.Where(folder => folder.OrganizationId == orgScope).ToArray(),
                    SharedFolderTrees = filterOptions.SharedFolderTrees.Where(tree => tree.Organization.Id == orgScope).ToArray(),
                }
                : filterOptions;
            var session = Props.Session;
            var revision = session.Revision;
            UseEffect(() => session.ClearAdvancedSearchIndex, session, scoped, advancedSearch);
            var ready = searchResult is { } result && ReferenceEquals(result.Scope, scoped)
                && result.Term == term && result.Revision == revision ? result : null;
            var searching = term.Length > 0 && scoped.Length > 0 && ready is null;
            var matches = term.Length == 0 ? scoped : ready?.Items ?? [];
            var filtered = UseMemo(() => effectiveSort?.Apply(matches, alreadyInNameOrder: !advancedSearch) ?? matches,
                matches, effectiveSort ?? (object)"relevance", advancedSearch);

            void ChangeSort(VaultItemSort? sort)
            {
                if (advancedSearch)
                {
                    Props.Browse.SetAdvancedSort(sort);
                    setAdvancedSort(sort);
                }
                else if (sort is { } regularSort) Props.SetSort(regularSort);
            }
            UseEffect(() =>
            {
                var previousBasicResult = searching && !advancedSearch && searchResult?.Term == term ? searchResult : null;
                if (searchResult is not null && ready is null && previousBasicResult is null) setSearchResult(null);
                if (!searching) return () => { };

                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                var submit = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                waitingSearch.Current = (scoped, term, submit);
                var submitted = pendingSearchSubmit.Current is { } pending
                    && ReferenceEquals(pending.Scope, scoped) && pending.Term == term;
                async Task FindAsync()
                {
                    try
                    {
                        if (!submitted && previousBasicResult is null)
                            await Task.WhenAny(Task.Delay(SearchDebounce, cancellation), submit.Task).ConfigureAwait(false);
                        cancellation.ThrowIfCancellationRequested();
                        var items = await session.SearchItemsAsync(vault, scoped, term, cancellation, previousBasicResult)
                            .ConfigureAwait(false);
                        if (items is null || cancellation.IsCancellationRequested) return;
                        dispatcher.TryEnqueue(() =>
                        {
                            if (active.Current && !cancellation.IsCancellationRequested
                                && Props.Browse.Search.Trim() == term && session.IsCurrentSearchView(vault))
                                setSearchResult(new(scoped, term, revision, items));
                        });
                    }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                }
                _ = FindAsync();
                return () =>
                {
                    if (waitingSearch.Current?.Submit == submit) waitingSearch.Current = null;
                    source.Cancel();
                    source.Dispose();
                };
            }, session, vault, scoped, term, revision);

            UseEffect(() =>
            {
                if (pendingSearchSubmit.Current is not { } pending) return;
                if (!ReferenceEquals(pending.Scope, scoped) || pending.Term != term || draft is not null || Props.Busy)
                {
                    pendingSearchSubmit.Current = null;
                    return;
                }
                if (searching) return;
                pendingSearchSubmit.Current = null;
                if (filtered is [var first, ..] && session.IsCurrentSearchView(vault)) OpenItemDefault(first);
            }, scoped, term, searching, filtered, Props.Busy, draft is not null);

            void ClearSelectionForFilter()
            {
                pendingSearchSubmit.Current = null;
                CancelPaneClose();
                Mark(emptySelection);
                select(null);
                ReleasePane();
            }

            void ChangeSearch(string value)
            {
                if (!active.Current || !session.IsUnlocked || Props.Browse.Search == value) return;
                Props.Browse.SetSearch(value);
                setSearch(value);
                ClearSelectionForFilter();
            }

            void ChangeFilters(VaultListFilters next)
            {
                if (!active.Current || !session.IsUnlocked || Props.Busy || draft is not null || Props.Browse.Filters == next) return;
                Props.Browse.SetFilters(next);
                setFilters(next);
                ClearSelectionForFilter();
            }

            void SubmitSearch(string query)
            {
                var submitted = query.Trim();
                if (submitted.Length == 0 || scoped.Length == 0 || draft is not null || Props.Busy) return;
                if (submitted != term) ChangeSearch(query);
                if (searching || submitted != term)
                {
                    pendingSearchSubmit.Current = (scoped, submitted);
                    if (waitingSearch.Current is { } waiting && ReferenceEquals(waiting.Scope, scoped) && waiting.Term == submitted)
                        waiting.Submit.TrySetResult();
                    return;
                }
                if (filtered is [var first, ..] && session.IsCurrentSearchView(vault)) OpenItemDefault(first);
            }
            var selected = (selectedId is { } id && Props.OpenItem?.ItemId == id ? vault.Items : filtered)
                .FirstOrDefault(item => item.Id == selectedId);
            var attachmentTarget = draft is { Id: var draftId } && draftId != Guid.Empty
                ? vault.Items.FirstOrDefault(item => item.Id == draftId && item.CanRead && item.CanEditAttachments) : null;
            VaultItem[] SelectedItems(HashSet<Guid> selection) => selection.Count == 0 ? []
                : filtered.Where(item => selection.Contains(item.Id) && CanSelectForBatch(item)).ToArray();
            var checkedItems = UseMemo(() => SelectedItems(marked), filtered, marked);
            var hasSelection = checkedItems.Length > 0;
            var canSelect = !Props.Busy && draft is null && !searching;
            var batchEnabled = hasSelection && canSelect;
            var selectableIds = UseMemo(() => filtered.Where(CanSelectForBatch).Select(item => item.Id).ToArray(), filtered);
            bool? allSelected = !hasSelection ? false : checkedItems.Length == selectableIds.Length ? true : null;

            bool CanChangeSelection() => canSelect && active.Current && session.IsCurrentSearchView(vault);

            bool SelectAll()
            {
                if (!CanChangeSelection() || selectableIds.Length == 0) return false;
                if (latestSelection.Current.Count != selectableIds.Length ||
                    selectableIds.Any(id => !latestSelection.Current.Contains(id))) Mark(selectableIds.ToHashSet());
                return true;
            }

            bool ClearBatchSelection()
            {
                if (!CanChangeSelection() || latestSelection.Current.Count == 0) return false;
                Mark(emptySelection);
                return true;
            }
            // Add the clearance to the scroll content so the overlay never shrinks the viewport.
            var listRows = UseMemo(() => hasSelection ? (VaultItem?[])[.. filtered, null] : filtered, filtered, hasSelection);
            var editSource = draft is { Id: var editingId } && editingId == Guid.Empty && ReferenceEquals(committedDraft.Current, draft)
                ? null : draft?.CloneSource ?? draft?.Id;
            var editPermissionLost = editSource is { } source && source != Guid.Empty
                && !vault.Items.Any(item => item.Id == source && draft!.SecretsHidden == !item.CanReadSensitive
                    && (draft.CloneSource is null || item.CanReadSensitive)
                    && (item.Editable || Props.Session.IsOffline && Props.Session.ReadEditDraft(source) is not null));
            var paneKey = draft is not null && !editPermissionLost ? $"edit:{draft.Id:N}:{draft.Type}" : selected is null ? null : $"view:{selected.Id:N}";
            UseEffect(() =>
            {
                if (paneKey is null) ReleasePane();
                else CancelPaneClose();
                return () => CancelPaneClose();
            }, paneKey);

            UseEffect(() =>
            {
                if (editPermissionLost)
                {
                    CancelPaneClose();
                    edit(null); ReleasePane();
                    Props.Notify(t.Get("Vault.ItemNoLongerEditable"), InfoBarSeverity.Warning);
                }
                return () => { };
            }, editPermissionLost);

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

            void ToggleCheck(Guid id, bool check, bool extend)
            {
                if (!CanChangeSelection() || latestSelection.Current.Contains(id) == check) return;
                var index = Array.IndexOf(selectableIds, id);
                if (index < 0) return;
                var first = index;
                var anchor = (Id: id, Order: selectableIds);
                if (extend && selectionAnchor.Current is { } previous && ReferenceEquals(previous.Order, selectableIds))
                {
                    first = Array.IndexOf(selectableIds, previous.Id);
                    if (first >= 0) anchor = previous;
                    else first = index;
                }

                var next = new HashSet<Guid>(latestSelection.Current);
                var last = Math.Max(first, index);
                for (var position = Math.Min(first, index); position <= last; position++)
                {
                    if (check) next.Add(selectableIds[position]);
                    else next.Remove(selectableIds[position]);
                }
                Mark(next, anchor);
            }

            Element? pane = draft is not null && !editPermissionLost
                ? BuildItemEditor(t, draft, vault, Props.Session, Props.Account, Props.Busy,
                    Props.RunEditorSave, () =>
                    {
                        if (selected is null) ClosePane(() => edit(null));
                        else { CancelPaneClose(); edit(null); }
                    }, Props.Generator,
                    attachmentTarget is null ? null : () => Attachments(attachmentTarget),
                    Props.Sync, Props.Notify, () => committedDraft.Current = draft,
                    currentDraft =>
                    {
                        CancelPaneClose();
                        Props.PopOutDraft(currentDraft);
                        edit(null);
                    }, paneKey!)
                : selected is null ? null : BuildItemDetails(t, selected, vault, Props.Session, Props.Account, Props.Busy,
                    Props.Copy, Props.Notify,
                    CloseDetailsPane,
                    () => OpenEditor(selected), () => OpenEditor(selected, clone: true), () => Delete([selected]),
                    () => OpenHistory(selected.Id), () => View(selected), () => Share(selected),
                    change => RequestMutation([selected], change), Props.Generator.Theme,
                    () =>
                    {
                        var targetId = selected.Id;
                        CancelPaneClose();
                        Props.PopOutItem(targetId, false);
                        select(null);
                        ReleasePane();
                    }, paneKey!);

            var syncLabel = Props.Syncing ? t.Get("Vault.Syncing") : t.Get("Common.Sync");
            var lastSync = Props.Session.LastSynced.ToLocalTime().ToString("HH:mm");
            var canCreateOrganizationItem = vault.Collections.Any(folder =>
                folder.CanAddItems && (organizationId is null || folder.OrganizationId == organizationId));
            var canCreateBlob = Props.Session.CanCreatePersonalBlobItems && currentCollection is null && organizationId is null;
            var canCreateItem = !unassigned && (Props.Session.CanWriteLegacyActions || canCreateBlob || canCreateOrganizationItem);
            void CreateItem(int type)
            {
                if (!canCreateItem || Props.Busy || draft is not null || !Props.Session.IsUnlocked) return;
                var collection = currentCollection;
                var owner = organizationId;
                var nextDraft = VaultSession.NewDraft(type, currentFolder?.Id, owner, collection?.CanAddItems == true ? (Guid[])[collection.Id] : null);
                if (Props.OpenItemsInNewWindow)
                {
                    Props.PopOutDraft(nextDraft);
                    return;
                }
                CancelPaneClose();
                ReleasePane(); select(null);
                edit(nextDraft);
            }

            void FocusSearch()
            {
                if (!active.Current || !Props.Session.IsUnlocked || draft is not null
                    || searchBox.Current is not { IsLoaded: true, IsEnabled: true } box) return;
                box.ApplyTemplate();
                (FindSearchInput(box) ?? (Control)box).Focus(FocusState.Keyboard);
            }

            static TextBox? FindSearchInput(DependencyObject root)
            {
                for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
                {
                    var child = VisualTreeHelper.GetChild(root, index);
                    if (child is TextBox input) return input;
                    if (FindSearchInput(child) is { } nested) return nested;
                }
                return null;
            }

            List<VaultAction> newActions = canCreateItem
                ? VaultTypes.Select(type => new VaultAction(ItemKind(t, type), ItemGlyph(type), () => CreateItem(type))).ToList()
                : [];
            if (!unassigned && Props.Session.CanWriteFolders)
                newActions.Add(new VaultAction(t.Get("Vault.Folder"), AppIcons.Folder,
                    () => Props.EditFolder(Guid.Empty)));
            var collectionOwner = currentCollection?.OrganizationId ?? organizationId;
            if (!unassigned && vault.Organizations.Any(owner => owner.CanCreateCollections && (collectionOwner is null || owner.Id == collectionOwner)))
                newActions.Add(new VaultAction(t.Get("Vault.NewSharedFolder"), AppIcons.Folder,
                    () => Props.NewSharedFolder(collectionOwner, currentCollection is { IsDefault: false } parent ? parent.Id : null)));
            var folderNode = folderPath.LastOrDefault();
            var filterTitle = currentCollection?.IsDefault == true ? t.Get("Vault.FilterMyItems")
                : folderNode?.Label ?? FilterTitle(t, vault, filter);
            var name = Title(filterTitle).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis)
                .VAlign(VerticalAlignment.Center);
            Element? folderAction = currentFolder is not null
                ? ActionGlyph(t.Get("Vault.EditFolder"), AppIcons.Edit, () => Props.EditFolder(currentFolder.Id))
                    .IsEnabled(!Props.Busy && Props.Session.CanWriteFolders && draft is null)
                : currentCollection is not { IsDefault: false } ? null
                : PinFolderButton(t, currentCollection.Id, Props.PinnedSharedFolders, Props.SetSharedFolderPinned)
                    .IsEnabled(!Props.Busy && draft is null);
            if (currentCollection is { CanEdit: true } editable)
                folderAction = HStack(4, folderAction,
                    ActionGlyph(t.Get("Vault.EditSharedFolder"), AppIcons.Edit, () => Props.EditSharedFolder(editable.Id))
                        .IsEnabled(!Props.Busy && draft is null),
                    ActionGlyph(t.Get("CollectionAccess.Title"), AppIcons.Organization, () => Props.ManageSharedFolderAccess(editable.Id))
                        .IsEnabled(!Props.Busy && draft is null));
            if (currentCollection is { CanDelete: true, IsDefault: false } deletable)
                folderAction = HStack(4, folderAction,
                    ActionGlyph(t.Get("Vault.DeleteSharedFolder"), AppIcons.Delete, () => Props.DeleteSharedFolder(deletable.Id))
                        .Foreground(Theme.Ref("SystemFillColorCriticalBrush")).IsEnabled(!Props.Busy && draft is null));
            var heading = folderAction is null ? (Element)name
                : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    name.Grid(row: 0, column: 0),
                    folderAction.Grid(row: 0, column: 1)) with { ColumnSpacing = 6 };
            var pendingCount = Props.Session.PendingChangeCount;
            var statusCaption = pendingCount > 0
                ? t.Format(Props.Session.IsOffline ? "Vault.OfflinePendingSync" : "Vault.PendingSyncCount", pendingCount)
                : !Props.Session.CanWriteLegacyActions ? t.Get("Vault.V2Encryption") : null;
            var title = TrailingActionRow(null,
                VStack(3, heading.HAlign(HorizontalAlignment.Left),
                    statusCaption is null ? null : Caption(statusCaption).Foreground(Theme.SecondaryText)),
                WrapActions(
                    filter == Trash
                        ? IconButton(t.Get("Vault.EmptyTrash"), AppIcons.Delete, () =>
                        {
                            var trashItems = scoped.Where(item => item.CanDelete).ToArray();
                            if (trashItems.Length > 0) Delete(trashItems);
                        }).Set(button => button.Style = CriticalActionStyle.Value).IsEnabled(!Props.Busy && draft is null && scoped.Any(item => item.CanDelete))
                        : unassigned ? null : ActionMenu(IconButton(t.Get("Vault.New"), AppIcons.Add).AccentButton()
                            .IsEnabled(!Props.Busy && newActions.Count != 0 && draft is null), newActions),
                    Button(HStack(7, Props.Syncing ? BusyRing() : Glyph(AppIcons.Sync), Body(syncLabel)), Props.Sync)
                        .AutomationName(syncLabel).CornerRadius(Radius).IsEnabled(!Props.Busy && !Props.Syncing && draft is null)
                        .ToolTip(t.Format("Vault.LastSynced", lastSync)),
                    IconButton(t.Get("Vault.Lock"), AppIcons.Lock, Props.Lock)), stackBelow: 440);
            var listOrderKey = advancedSearch && effectiveSort is null
                ? $"vault-list:rel:{term}"
                : $"vault-list:{effectiveSort?.Field}:{effectiveSort?.Descending}";
            var emptyGlyph = term.Length > 0 || !scopeFilters.IsEmpty ? AppIcons.Search
                : filter == Trash ? AppIcons.Delete
                : filter == Archive ? AppIcons.Archive
                : filter == Favorites ? FavoriteGlyph
                : filter.StartsWith(FolderPrefix, StringComparison.Ordinal) || filter.StartsWith(CollectionPrefix, StringComparison.Ordinal) ? AppIcons.Folder
                : AppIcons.AllItems;
            var compactWorkspace = workspaceWidth > 0 && workspaceWidth < VaultPaneSplitter.MinimumWorkspaceWidth;
            var paneOnly = pane is not null && compactWorkspace;
            var splitPane = pane is not null && !paneOnly;
            var resolvedPaneWidth = splitPane
                ? VaultPaneSplitter.ComputeWidth(workspaceWidth, dragPaneWidth ?? Props.PaneWidth)
                : 0d;
            var effectiveListWidth = workspaceWidth <= 0 ? 0d
                : splitPane ? Math.Max(0d, workspaceWidth - VaultPaneSplitter.Gutter - resolvedPaneWidth)
                : workspaceWidth;
            var roomForQuickCopy = effectiveListWidth >= QuickCopyMinimumListWidth;
            var quickCopyVisible = Props.ShowQuickCopy && roomForQuickCopy;
            var showModifiedColumn = Props.ShowModifiedColumn;
            var showCreatedColumn = Props.ShowCreatedColumn;
            var dateColumnCount = (showModifiedColumn ? 1 : 0) + (showCreatedColumn ? 1 : 0);
            var wantsDateColumns = dateColumnCount > 0;
            var middleContentWidth = dateColumnCount * VaultRowDateColumnWidth;
            const double pinnedLeftMinWidth = 220; // Row padding (22) + Checkbox (34) + readable Name min (164)
            const double minMiddleViewportWidth = 64;
            var actionsWidthWithDates = (quickCopyVisible ? VaultRowQuickCopyActionsWidth : VaultRowActionsWidth) + VaultRowActionsMargin;
            var availableMiddleWidth = effectiveListWidth <= 0 ? middleContentWidth
                : effectiveListWidth - pinnedLeftMinWidth - actionsWidthWithDates;
            var hasDateColumns = wantsDateColumns && availableMiddleWidth >= minMiddleViewportWidth;
            var middleViewportWidth = hasDateColumns ? Math.Min(availableMiddleWidth, middleContentWidth) : 0d;
            var headerActionsWidth = hasDateColumns ? actionsWidthWithDates : VaultRowActionsWidth;
            var effectiveMiddleContentWidth = hasDateColumns ? middleContentWidth : 0d;
            UseEffect(() =>
            {
                columnScroll.UpdateMetrics(middleViewportWidth, effectiveMiddleContentWidth);
            }, middleViewportWidth, effectiveMiddleContentWidth);
            var canScrollMiddleColumns = hasDateColumns && middleContentWidth - middleViewportWidth > 0.5;
            var canAddToAnyCollection = UseMemo(() => vault.Collections.Any(collection => collection.CanAddItems), vault.Collections);
            var itemList = searching
                ? Surface(HStack(8, BusyRing(), Description(t.Get("Vault.Searching")))).VAlign(VerticalAlignment.Top)
                : filtered.Length == 0
                    ? EmptyState(emptyGlyph, null, t.Get(unassigned && scoped.Length == 0 ? "Vault.NoUnassignedItems" : "Vault.NoMatchingItems"))
                        .VAlign(VerticalAlignment.Top)
                : VaultListViewport(LazyVStack(listRows, item => item?.Id.ToString() ?? "batch-clearance",
                    (item, _) => item is null ? Border(null).Height(BatchBarHeight + 2 * BatchBarBottomInset).IsHitTestVisible(false).AccessibilityHidden()
                        : new ComponentElement(typeof(VaultRow), new VaultRowProps(Props, item,
                        item.Id == selectedId, draft is not null, marked.Contains(item.Id), quickCopyVisible,
                        showModifiedColumn, showCreatedColumn, canAddToAnyCollection, middleViewportWidth, canScrollMiddleColumns, columnScroll, () => OpenItemDefault(item),
                        () => { if (Props.OpenItemsInNewWindow) Props.PopOutItem(item.Id, true); else OpenEditor(item); },
                        () => OpenEditor(item, clone: true), () => Delete([item]),
                        () => Attachments(item), () => ChangeOwnership([item]), () => Share(item),
                        (check, extend) => ToggleCheck(item.Id, check, extend), change => RequestMutation([item], change),
                        () => CopySecret(item, false), () => CopySecret(item, true), value => CopyField(item, value), field => CopyItemField(item, field)))),
                    listScroll, control => VaultListKeyboard.Attach(control, filtered.Length, SelectAll, ClearBatchSelection))
                    .WithKey(listOrderKey);
            var archiveAction = filter == Archive ? VaultMutation.Unarchive : VaultMutation.Archive;
            var actions = new List<VaultBatchCommand>
            {
                new VaultBatchCommand(t.Get("Vault.SelectAll"), AppIcons.SelectAll, () => SelectAll(),
                    canSelect && allSelected != true && selectableIds.Length > 0),
                new VaultBatchCommand(t.Get("Vault.InvertSelection"), AppIcons.InvertSelection,
                    () => Mark(selectableIds.Where(id => !latestSelection.Current.Contains(id)).ToHashSet()), batchEnabled),
            };
            if (filter != Trash && !unassigned && !Props.Session.IsOffline)
                actions.Add(new VaultBatchCommand(t.Get("Vault.MoveToFolder"), AppIcons.Folder, () =>
                {
                    var items = SelectedItems(latestSelection.Current);
                    if (items.Length == 0 || items.Any(item => !item.CanModify)) return;
                    if (items.Length > 500)
                    {
                        Props.Notify(t.Get("Vault.SelectUpTo500ItemsAtATime"), InfoBarSeverity.Error);
                        return;
                    }
                    setDestinationFolder(null);
                    setNewDestinationName("");
                    setFolderSelection(items);
                }, batchEnabled && checkedItems.All(item => item.CanModify)));
            bool CanAssignCollections(VaultItem[] items)
            {
                if (items.Length == 0 || Props.Session.IsOffline || items.Any(item =>
                    item is not { Editable: true, IsDeleted: false, IsArchived: false, CanReadSensitive: true })) return false;
                var owners = items.Select(item => item.OrganizationId).OfType<Guid>().Distinct().Take(2).ToArray();
                return owners.Length == 0 ? vault.Collections.Any(collection => collection.CanAddItems)
                    : owners.Length == 1 && vault.Collections.Any(collection =>
                        collection.OrganizationId == owners[0] && collection.CanReassignItems);
            }
            var canAssignCollections = CanAssignCollections(checkedItems);
            if (canAssignCollections)
                actions.Add(new VaultBatchCommand(t.Get("Ownership.AssignToCollections"), AppIcons.Vault, () =>
                {
                    var items = SelectedItems(latestSelection.Current);
                    if (CanAssignCollections(items)) ChangeOwnership(items, fromSelection: true);
                }, batchEnabled));
            actions.Add(filter == Trash
                ? new VaultBatchCommand(t.Get("Vault.Restore"), AppIcons.Restore, () => RequestMutation(SelectedItems(latestSelection.Current), VaultMutation.Restore),
                    batchEnabled && checkedItems.All(item => item.CanRestore))
                : new VaultBatchCommand(filter == Archive ? t.Get("Vault.Unarchive") : t.Get("Settings.Archive"), AppIcons.Archive,
                    () => RequestMutation(SelectedItems(latestSelection.Current), archiveAction), batchEnabled && checkedItems.All(item => item.CanArchive)));
            actions.Add(new VaultBatchCommand(DeleteLabel(t, filter == Trash), AppIcons.Delete, () => Delete(SelectedItems(latestSelection.Current)),
                batchEnabled && checkedItems.All(item => item.CanDelete), Destructive: true));
            actions.Add(new VaultBatchCommand(t.Get("Common.Cancel"), AppIcons.Dismiss, () => ClearBatchSelection(), batchEnabled));
            var batchBar = new ComponentElement(typeof(VaultBatchActionBar),
                new VaultBatchProps(t, Props.Material, checkedItems.Length, actions)).WithKey("batch-actions");

            var nameSort = effectiveSort is { Field: VaultSortField.Name };
            var modifiedSort = effectiveSort is { Field: VaultSortField.Modified };
            var createdSort = effectiveSort is { Field: VaultSortField.Created };
            var sortDescending = effectiveSort?.Descending == true;
            var nameHeader = t.Get("Common.Name");
            var modifiedHeader = t.Get("Vault.DateModified");
            var createdHeader = t.Get("Vault.DateAdded");
            var sortStatus = effectiveSort is { } currentSort ? SortLabel(t, currentSort) : t.Get("Vault.SortRelevance");
            const int headerPadding = 6;

            Element DateHeaderButton(string label, VaultSortField field, bool activeSort, int column) =>
                Button(HStack(6, Caption(label).Foreground(Theme.SecondaryText),
                    activeSort ? Glyph(SortDirectionGlyph(sortDescending), 12) : null),
                    () => ChangeSort(new VaultItemSort(field, activeSort ? !sortDescending : true)))
                    .AutomationName(label).ItemStatus(activeSort ? SortDirectionLabel(t, sortDescending) : "")
                    .SubtleButton().CornerRadius(Radius).Padding(headerPadding, 4).IsEnabled(canSelect)
                    .HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Center)
                    .Margin(VaultRowDateColumnGap - headerPadding, 0, 0, 0)
                    .Grid(row: 0, column: column);

            var nameHeaderArea = Button(HStack(6, Caption(nameHeader).Foreground(Theme.SecondaryText),
                    nameSort ? Glyph(SortDirectionGlyph(sortDescending), 12) : null),
                    () => ChangeSort(new VaultItemSort(VaultSortField.Name, nameSort && !sortDescending)))
                .AutomationName(nameHeader).ItemStatus(nameSort ? SortDirectionLabel(t, sortDescending) : "")
                .SubtleButton().CornerRadius(Radius).Padding(headerPadding, 4).IsEnabled(canSelect)
                .HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Center)
                .Margin(VaultRowNameBorder + VaultRowNamePadding + VaultRowIconSize + VaultRowIconGap - headerPadding, 0, 0, 0)
                .Grid(row: 0, column: 1);

            Element? middleHeader = null;
            if (wantsDateColumns)
            {
                var dateCols = new List<GridSize>(2);
                var dateHeaderCells = new List<Element?>(2);
                var colIdx = 0;
                if (showModifiedColumn)
                {
                    dateCols.Add(GridSize.Px(VaultRowDateColumnWidth));
                    dateHeaderCells.Add(DateHeaderButton(modifiedHeader, VaultSortField.Modified, modifiedSort, colIdx++));
                }
                if (showCreatedColumn)
                {
                    dateCols.Add(GridSize.Px(VaultRowDateColumnWidth));
                    dateHeaderCells.Add(DateHeaderButton(createdHeader, VaultSortField.Created, createdSort, colIdx++));
                }
                var strip = Grid(columns: dateCols.ToArray(), rows: [GridSize.Star()], dateHeaderCells.ToArray())
                    .Width(middleContentWidth).HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Stretch);
                middleHeader = canScrollMiddleColumns
                    ? Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                            Border(Border(strip).HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Stretch))
                                .HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Stretch).Grid(row: 0, column: 0),
                            Border(null).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0))
                        .WithKey("middle-scroll")
                        .Width(middleViewportWidth)
                        .IsVisible(hasDateColumns)
                        .VAlign(VerticalAlignment.Stretch)
                        .Set(host => columnScroll.AttachViewport(host))
                        .Grid(row: 0, column: 2)
                    : strip.WithKey("middle-static")
                        .Width(middleViewportWidth)
                        .IsVisible(hasDateColumns)
                        .VAlign(VerticalAlignment.Stretch)
                        .Grid(row: 0, column: 2);
            }

            GridSize[] headerColumns = wantsDateColumns
                ? [GridSize.Auto, GridSize.Star(), GridSize.Px(middleViewportWidth), GridSize.Px(headerActionsWidth)]
                : [GridSize.Auto, GridSize.Star(), GridSize.Px(headerActionsWidth)];
            var headerActionCol = wantsDateColumns ? 3 : 2;
            var headerRow = Grid(columns: headerColumns, rows: [GridSize.Auto],
                VaultSelectionBox(ThreeStateCheckBox(allSelected, next =>
                {
                    if (next == allSelected) return;
                    if (allSelected == true) ClearBatchSelection();
                    else SelectAll();
                }), t.Get("Vault.SelectAll"), canSelect && selectableIds.Length > 0)
                    .ToolTip(allSelected == true ? t.Get("Vault.ClearSelection") : t.Get("Vault.SelectAll"))
                    .Grid(row: 0, column: 0),
                nameHeaderArea,
                middleHeader,
                Caption(t.Get("Vault.Actions")).Foreground(Theme.SecondaryText)
                    .HAlign(hasDateColumns ? HorizontalAlignment.Right : HorizontalAlignment.Left)
                    .VAlign(VerticalAlignment.Center)
                    .Margin(hasDateColumns ? 0 : (ActionGlyphSize - ActionGlyphIconSize) / 2, 0,
                        hasDateColumns ? (ActionGlyphSize - ActionGlyphIconSize) / 2 : 0, 0)
                    .Grid(row: 0, column: headerActionCol))
                .Padding(VaultRowPadding, 0, VaultRowPadding + VaultRowEndMargin, 4);

            Element? horizontalScrollBarRow = !canScrollMiddleColumns ? null
                : Grid(columns: [GridSize.Star(), GridSize.Px(middleViewportWidth), GridSize.Px(headerActionsWidth)],
                    rows: [GridSize.Auto],
                    Border(null).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0),
                    new XamlHostElement(
                        static () => new ScrollBar
                        {
                            Orientation = Orientation.Horizontal,
                            IndicatorMode = ScrollingIndicatorMode.MouseIndicator,
                            Minimum = 0,
                            Height = 14,
                        },
                        control => columnScroll.AttachScrollBar((ScrollBar)control))
                        .WithKey("vault-columns-hscroll").Grid(row: 0, column: 1),
                    Border(null).IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 2))
                    .Padding(VaultRowPadding, 2, VaultRowPadding + VaultRowEndMargin, 0);

            void QueueResizeFlush(FrameworkElement source)
            {
                if (resizeDispatchPending.Current || source.DispatcherQueue is not { } dispatcher) return;
                resizeDispatchPending.Current = true;
                if (!dispatcher.TryEnqueue(() =>
                {
                    resizeDispatchPending.Current = false;
                    if (!active.Current) return;
                    var nextWidth = latestWorkspaceWidth.Current;
                    if (nextWidth > 0 && Math.Abs(nextWidth - workspaceWidth) >= 2)
                        setWorkspaceWidth(nextWidth);
                    var nextRows = latestFolderPreviewRows.Current;
                    if (nextRows != folderPreviewRows)
                        setFolderPreviewRows(nextRows);
                }))
                {
                    resizeDispatchPending.Current = false;
                }
            }

            static void InvalidateListLayout(FrameworkElement? listPane)
            {
                if (listPane is null) return;
                listPane.InvalidateMeasure();
                listPane.InvalidateArrange();
                if (FindDescendant<ScrollViewer>(listPane) is { } scroller)
                {
                    scroller.InvalidateMeasure();
                    scroller.InvalidateArrange();
                }
                if (FindDescendant<ItemsRepeater>(listPane) is { } repeater)
                {
                    repeater.InvalidateMeasure();
                    repeater.InvalidateArrange();
                }
            }

            static T? FindDescendant<T>(DependencyObject root) where T : DependencyObject
            {
                for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
                {
                    var child = VisualTreeHelper.GetChild(root, index);
                    if (child is T match) return match;
                    if (FindDescendant<T>(child) is { } nested) return nested;
                }
                return null;
            }

            Element? paneContainer = null;
            if (pane is not null)
            {
                var wrapper = Border(
                        Border(pane)
                            .Ref(innerPaneRef)
                            .WithKey(paneKey!)
                            .OnMountAdd(element => PanelMotion.EnterWhenLoaded(element)))
                    .Ref(paneRef)
                    .WithKey("vault-pane")
                    .Grid(row: 0, column: splitPane ? 2 : 0, columnSpan: splitPane ? 1 : 3);
                paneContainer = splitPane
                    ? wrapper.Width(resolvedPaneWidth)
                    : wrapper.Set(border => { if (!double.IsNaN(border.Width)) border.Width = double.NaN; });
            }

            var content = Grid(
                columns: [GridSize.Star(), GridSize.Auto, GridSize.Auto],
                rows: [GridSize.Star()],
                Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star(), GridSize.Auto],
                    headerRow.Grid(row: 0, column: 0),
                    itemList.Grid(row: 1, column: 0),
                    batchBar.Grid(row: 1, column: 0),
                    horizontalScrollBarRow?.Grid(row: 2, column: 0))
                    .Ref(listPaneRef)
                    .WithKey("vault-list-pane")
                    .Grid(row: 0, column: 0)
                    .Set(host => columnScroll.AttachWheelHost(host))
                    .IsVisible(!paneOnly),
                !splitPane ? null : new XamlHostElement(
                    static () => new VaultPaneSplitter(), control => ((VaultPaneSplitter)control).Configure(
                        Props.PaneWidth, setDragPaneWidth, Props.SavePaneWidth, t.Get("Vault.ResizePane")))
                    .Width(VaultPaneSplitter.Gutter)
                    .WithKey("vault-splitter").Grid(row: 0, column: 1),
                paneContainer)
                .Set(grid =>
                {
                    var layoutChanged = lastSplitPane.Current != splitPane || lastPaneOnly.Current != paneOnly;
                    lastSplitPane.Current = splitPane;
                    lastPaneOnly.Current = paneOnly;
                    if (!layoutChanged) return;
                    grid.InvalidateMeasure();
                    grid.InvalidateArrange();
                    InvalidateListLayout(listPaneRef.Current);
                    if (!splitPane && !paneOnly)
                    {
                        TrayMemory.ScheduleIdleReclaim();
                        grid.DispatcherQueue?.TryEnqueue(() =>
                        {
                            if (!active.Current || !grid.IsLoaded || lastSplitPane.Current || lastPaneOnly.Current) return;
                            if (listPaneRef.Current is { IsLoaded: true } listPane)
                            {
                                grid.InvalidateMeasure();
                                grid.InvalidateArrange();
                                InvalidateListLayout(listPane);
                                grid.UpdateLayout();
                            }
                        });
                    }
                })
                .OnSizeChanged((sender, args) =>
                {
                    var rounded = Math.Round(args.NewSize.Width);
                    if (rounded > 0 && Math.Abs(rounded - latestWorkspaceWidth.Current) >= 2)
                    {
                        latestWorkspaceWidth.Current = rounded;
                        if (sender is FrameworkElement element) QueueResizeFlush(element);
                    }
                });

            var folderNavigationEnabled = draft is null && !Props.Busy;
            Action<Guid> openFolder = currentFolder is null ? Props.OpenSharedFolder : id => Props.Navigate(FolderRoute(id));
            var children = (IReadOnlyList<VaultFolderNode>?)folderNode?.Children
                ?? (currentCollection is null && !unassigned ? organizationTree?.Roots : null) ?? [];
            Element? breadcrumbs = null;
            if (unassigned && organizationTree is { Organization: var recoveryOwner })
                breadcrumbs = FolderPathBar(t, t.Get("Vault.FilterSharedFolders"), () => Props.Navigate(SharedFoldersPageRoute), [],
                    openFolder, folderNavigationEnabled, (recoveryOwner.Name, () => Props.Navigate(OrganizationPrefix + recoveryOwner.Id.ToString("N"))));
            else if (folderPath.Count > 0)
            {
                breadcrumbs = currentFolder is not null
                    ? FolderPathBar(t, t.Get("Vault.FilterMyFolders"), () => Props.Navigate(FolderGroup), folderPath,
                        openFolder, folderNavigationEnabled)
                    : FolderPathBar(t, t.Get("Vault.FilterSharedFolders"), () => Props.Navigate(SharedFoldersPageRoute), folderPath,
                        openFolder, folderNavigationEnabled, organizationTree is { Organization: var owner }
                            ? (owner.Name, () => Props.Navigate(OrganizationPrefix + owner.Id.ToString("N"))) : null);
            }
            var filtersEnabled = !Props.Busy && draft is null;
            var typeFilterActions = showTypeFilter
                ? BuildTypeFilterActions(t, Props.Browse, scopeFilters, ChangeFilters)
                : [];
            var folderFilterSections = BuildFolderFilterSections(t, scopedFilterOptions, Props.Browse, scopeFilters, defaultCollection,
                showVaultsFilter, showMyItemsFilter, showSharedFoldersFilter, showPersonalFoldersFilter, ChangeFilters);
            var typeFilterTooltip = BuildTypeFilterTooltip(t, scopeFilters);
            var folderFilterTooltip = BuildFolderFilterTooltip(t, scopedFilterOptions, scopeFilters);
            var typeFilterActive = showTypeFilter && scopeFilters.Type is not null;
            var folderFilterCount = scopeFilters.Vaults.Length + (scopeFilters.MyItems ? 1 : 0)
                + scopeFilters.SharedFolders.Length + scopeFilters.Folders.Length;
            var folderFilterActive = folderFilterCount > 0;
            var filterSelectedStatus = t.Get("Vault.FilterOn");
            var filterUnselectedStatus = t.Get("Vault.FilterOff");
            var filterClearLabel = t.Get("Vault.ClearSelection");
            var toolbarButtonCount = 1 + (typeFilterActions.Length > 0 ? 1 : 0) + (folderFilterSections.Length > 0 ? 1 : 0);
            var toolbarLabelThreshold = toolbarButtonCount switch
            {
                >= 3 => 600d,
                2 => 490d,
                _ => 380d,
            };
            var showToolbarLabels = workspaceWidth <= 0 || workspaceWidth >= toolbarLabelThreshold;

            ButtonElement ToolbarMenuButton(string automationName, string glyph, string caption, string tooltip) =>
                showToolbarLabels
                    ? Button(HStack(6, Glyph(glyph, 14), Body(caption)), null)
                        .Width(double.NaN).Height(ActionGlyphSize).Padding(10, 0).SubtleButton()
                        .CornerRadius(Radius).AutomationName(automationName).ToolTip(tooltip)
                    : ActionGlyph(automationName, glyph).ToolTip(tooltip);

            var searchInput = AutoSuggestBox(onTextChanged: ChangeSearch, onQuerySubmitted: SubmitSearch)
                .OnMountAdd(element => ((AutoSuggestBox)element).Text = Props.Browse.Search)
                .Ref(searchBox).QueryIcon(FontIcon(AppIcons.Search, WindowsIcons.Family, 14))
                .IsEnabled(draft is null)
                .PlaceholderText(filter == Vault ? t.Get("Common.SearchVault")
                    : t.Format("Vault.SearchIn", filterTitle))
                .AutomationName(t.Get("Common.SearchVault")).CornerRadius(Radius)
                .MinWidth(140)
                .VAlign(VerticalAlignment.Center)
                .WithKey("vault-search");
            var typeButtonGlyph = scopeFilters.Type is { } activeType ? ItemGlyph(activeType) : AppIcons.ItemTypes;
            var typeButtonCaption = scopeFilters.Type is { } selectedType ? ItemType(t, selectedType) : t.Get("Common.Type");
            var typeFilterButton = typeFilterActions.Length == 0 ? null
                : Border(ActionMenu(
                    ToolbarMenuButton(t.Get("Common.Type"), typeButtonGlyph, typeButtonCaption, typeFilterTooltip)
                        .ItemStatus(typeFilterActive ? typeFilterTooltip : "")
                        .IsEnabled(filtersEnabled)
                        .Set(button => ApplyFilterIconButtonStyle(button, typeFilterActive)),
                    typeFilterActions))
                    .VAlign(VerticalAlignment.Center)
                    .WithKey("vault-filter-type");
            var folderButtonCaption = folderFilterCount > 0
                ? t.Format("Vault.FilterCount", t.Get("Vault.FilterMyFolders"), folderFilterCount)
                : t.Get("Vault.FilterMyFolders");
            var folderFilterButton = folderFilterSections.Length == 0 ? null
                : Border(
                    ToolbarMenuButton(t.Get("Vault.FilterMyFolders"), AppIcons.Folder, folderButtonCaption, folderFilterTooltip)
                        .ItemStatus(folderFilterActive ? folderFilterTooltip : "")
                        .IsEnabled(filtersEnabled)
                        .Set(button =>
                        {
                            ApplyFilterIconButtonStyle(button, folderFilterActive);
                            VaultFolderFilterFlyout.Bind(button, folderFilterSections, filterSelectedStatus, filterUnselectedStatus, filterClearLabel);
                        }))
                    .VAlign(VerticalAlignment.Center)
                    .WithKey("vault-filter-folder");
            var sortButton = Border(ActionMenu(
                ToolbarMenuButton(t.Get("Vault.Sort"), AppIcons.Sort, t.Get("Vault.Sort"), sortStatus)
                    .ItemStatus(sortStatus).IsEnabled(canSelect),
                SortAndColumnActions(t, effectiveSort, advancedSearch, ChangeSort,
                    Props.ShowModifiedColumn, Props.ShowCreatedColumn, Props.SetDateColumns)))
                .VAlign(VerticalAlignment.Center)
                .WithKey("vault-sort");
            var toolbarCols = new List<GridSize> { GridSize.Star() };
            var toolbarChildren = new List<Element> { searchInput.Grid(row: 0, column: 0) };
            if (typeFilterButton is not null)
            {
                toolbarChildren.Add(typeFilterButton.Grid(row: 0, column: toolbarCols.Count));
                toolbarCols.Add(GridSize.Auto);
            }
            if (folderFilterButton is not null)
            {
                toolbarChildren.Add(folderFilterButton.Grid(row: 0, column: toolbarCols.Count));
                toolbarCols.Add(GridSize.Auto);
            }
            toolbarChildren.Add(sortButton.Grid(row: 0, column: toolbarCols.Count));
            toolbarCols.Add(GridSize.Auto);
            var searchToolbar = Grid(columns: toolbarCols.ToArray(), rows: [GridSize.Auto], toolbarChildren.ToArray()) with { ColumnSpacing = 6 };
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                VStack(12, breadcrumbs, title,
                    searchToolbar,
                    vault.Unavailable > 0
                        ? Description(t.Format("Vault.UnavailableCount", vault.Unavailable))
                        : null,
                    children.Count > 0 ? new ComponentElement(typeof(FolderChildren),
                        new FolderChildrenProps(t, filterTitle, children, openFolder, folderNavigationEnabled, folderPreviewRows))
                        .WithKey("subfolders:" + filter) : null).Grid(row: 0, column: 0),
                content.Margin(0, 12, 0, 0).Grid(row: 1, column: 0),
                confirmDelete is not { Length: > 0 } pending ? null : ConfirmDeletion(pending),
                confirmArchive is not { Length: > 0 } archive ? null : ConfirmArchive(archive),
                folderSelection is not { Length: > 0 } moving ? null : MoveToFolderDialog(moving),
                ownership is not { } assignment ? null : new ComponentElement(typeof(VaultOwnershipDialog),
                    new OwnershipProps(Props, assignment.Items, assignment.FromSelection,
                        filter.StartsWith(CollectionPrefix, StringComparison.Ordinal)
                            && Guid.TryParse(filter[CollectionPrefix.Length..], out var activeCollectionId) ? activeCollectionId : null,
                        CloseOwnership, () =>
                    {
                        if (assignment.FromSelection) Mark([]);
                        CancelPaneClose();
                        select(null);
                        ReleasePane();
                        CloseOwnership();
                    })).WithKey("ownership:" + assignment.Items[0].Id),
                attachments is null ? null : new ComponentElement(typeof(AttachmentDialog),
                    new AttachmentProps(t, Props.Session, attachments, () =>
                    {
                        showAttachments(null);
                        attachmentAccess.Current?.Dispose(); attachmentAccess.Current = null;
                    }, Props.Notify, Props.Generator.Theme)),
                share is null ? null : new ComponentElement(typeof(ItemShareDialog),
                    new ItemShareProps(t, Props.Session, share, Props.Copy, Props.Notify, Props.Generator.Theme, CloseShare))
                    .WithKey("item-share:" + share.Id),
                authorization is null ? null : new ComponentElement(typeof(ItemAuthorizationDialog),
                    new ItemAuthorizationProps(t, Props.Session, authorization, Props.Generator.Theme, () => setAuthorization(null)))
                    .WithKey("item-authorization"),
                authorization is null && cloneConfirmation is { } confirmation ? ConfirmClone(confirmation) : null,
                history is null ? null : PasswordHistoryDialog(t, history, Props.Generator.Theme, Props.Copy, Props.Notify, () =>
                {
                    showHistory(null); historyAccess.Current?.Dispose(); historyAccess.Current = null;
                }))
                .Padding(PagePadding)
                .OnSizeChanged((sender, args) =>
                {
                    if (children.Count > 0)
                    {
                        var nextRows = args.NewSize.Height >= 720 ? 3 : args.NewSize.Height >= 580 ? 2 : 1;
                        if (nextRows != latestFolderPreviewRows.Current)
                        {
                            latestFolderPreviewRows.Current = nextRows;
                            if (sender is FrameworkElement element) QueueResizeFlush(element);
                        }
                    }
                }).Set(control =>
                {
                    if (Props.TakeShortcut() is { } shortcut)
                    {
                        void Dispatch() => control.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (!active.Current || !control.IsLoaded || !Props.Session.IsUnlocked) return;
                            if (shortcut == VaultShortcut.FocusSearch) FocusSearch();
                            else CreateItem(1);
                        });

                        if (control.IsLoaded) Dispatch();
                        else control.Loaded += OnLoaded;
                        void OnLoaded(object sender, RoutedEventArgs args)
                        {
                            control.Loaded -= OnLoaded;
                            Dispatch();
                        }
                    }

                    var viewing = selected is not null && draft is null && !Props.Busy;
                    DesktopAccelerators.Update(control,
                    [
                        new(VirtualKey.F, FocusSearch, Enabled: draft is null),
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

            Element ConfirmDeletion(VaultItem[] items) =>
                ConfirmDeletionDialog(t, items, Props.Generator.Theme, () => setConfirmDelete(null),
                    mutation => Mutate(items.Select(item => item.Id).ToArray(), mutation));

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

            Element ConfirmArchive(VaultItem[] items) =>
                ConfirmArchiveDialog(t, items, Props.Generator.Theme, () => setConfirmArchive(null),
                    () => Mutate(items.Select(item => item.Id).ToArray(), VaultMutation.Archive));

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
                return DialogChrome.Create(t, label, VStack(10,
                    Description(items.Length == 1 ? items[0].Name : t.Format("Vault.SelectedItems", items.Length)),
                    ComboBox(labels, selectedFolder, index =>
                    {
                        if (index >= 0 && index < folders.Length) setDestinationFolder(folders[index]);
                    }).Header(t.Get("Vault.Folder")).AutomationName(t.Get("Vault.Folder"))
                        .CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
                    creating ? TextBox(newDestinationName, setNewDestinationName, header: t.Get("Vault.FolderName"))
                        .AutomationName(t.Get("Vault.FolderName")).CornerRadius(Radius).MaxLength(VaultSession.MaxFolderNameLength) : null),
                    Props.Generator.Theme, t.Get("Vault.MoveItems")).Closed(result =>
                {
                    setFolderSelection(null);
                    if (result != ContentDialogResult.Primary || !canMove) return;
                    var ids = items.Select(item => item.Id).ToArray();
                    WithAccess(ids, items.Length == 1 ? items[0].Name : t.Format("Vault.SelectedItems", items.Length),
                        access => Props.MoveToFolder(ids, creating ? null : destinationFolder, creating ? newName : null,
                            () => Mark([]), access.Dispose));
                }).IsPrimaryButtonEnabled(canMove).WithKey("move-to-folder");
            }

            void OpenEditor(VaultItem item, bool clone = false)
            {
                if (pendingClone.Current is not null) return;
                WithAccess([item.Id], item.Name, access =>
                {
                    try
                    {
                        if (clone && Props.Session.ReadClonePreview(item.Id) is { } preview)
                        {
                            if (preview.HasPasskeys)
                            {
                                var confirmation = new CloneConfirmation(Guid.NewGuid(), preview, access);
                                pendingClone.Current = confirmation;
                                setCloneConfirmation(confirmation);
                            }
                            else OpenClone(preview, access);
                            return;
                        }
                        if (!clone && Props.Session.ReadEditDraft(item.Id) is { } editable)
                        {
                            ShowEditor(item.Id, editable, access);
                            return;
                        }
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException or VaultInputException) { }
                    access.Dispose();
                    Props.Notify(t.Get("Vault.ThisItemCannotBeEdited"), InfoBarSeverity.Error);
                });
            }

            Element ConfirmClone(CloneConfirmation request) =>
                ConfirmClonePasskeysDialog(t, request.Key, Props.Generator.Theme, approved =>
                {
                    if (!ReferenceEquals(pendingClone.Current, request)) return;
                    pendingClone.Current = null;
                    if (!active.Current) { request.Access.Dispose(); return; }
                    setCloneConfirmation(null);
                    if (approved && !Props.Busy && Props.Session.IsUnlocked)
                        OpenClone(request.Source, request.Access);
                    else request.Access.Dispose();
                });

            void OpenClone(VaultClonePreview preview, VaultItemAccess access)
            {
                try
                {
                    if (BuildCloneDraft(t, Props.Session, preview) is { } cloneDraft)
                    {
                        if (Props.OpenItemsInNewWindow)
                        {
                            access.Dispose();
                            Props.PopOutDraft(cloneDraft);
                            return;
                        }
                        ShowEditor(preview.Id, cloneDraft, access);
                        return;
                    }
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException or VaultInputException) { }
                access.Dispose();
                Props.Notify(t.Get("Vault.CloneSourceChanged"), InfoBarSeverity.Warning);
            }

            void ShowEditor(Guid id, VaultEditDraft editable, VaultItemAccess access)
            {
                CancelPaneClose();
                ReleasePane();
                paneAccess.Current = access;
                select(id);
                edit(editable);
            }
        }

    }

    private static VaultAction[] SortAndColumnActions(UiText t, VaultItemSort? sort, bool advanced, Action<VaultItemSort?> changeSort,
        bool showModified, bool showCreated, Action<bool, bool> setDateColumns)
    {
        var sortLabel = t.Get("Vault.Sort");
        var options = Enum.GetValues<VaultSortField>()
            .Select((field, idx) =>
            {
                var (label, glyph, defaultDescending) = field switch
                {
                    VaultSortField.Modified => (t.Get("Vault.DateModified"), AppIcons.Clock, true),
                    VaultSortField.Created => (t.Get("Vault.DateAdded"), AppIcons.Calendar, true),
                    _ => (t.Get("Common.Name"), AppIcons.SortName, false),
                };
                var selected = sort?.Field == field;
                var descending = selected ? sort!.Value.Descending : defaultDescending;
                return new VaultAction(label, glyph,
                    () => changeSort(new VaultItemSort(field, selected ? !descending : defaultDescending)),
                    Selected: selected,
                    TrailingGlyph: selected ? SortDirectionGlyph(descending) : null,
                    AccessibleName: selected ? SortLabel(t, sort!.Value) : label,
                    KeepOpen: true,
                    SectionHeader: !advanced && idx == 0 ? sortLabel : null);
            }).ToArray();
        VaultAction[] sortItems = advanced
            ? [new VaultAction(t.Get("Vault.SortRelevance"), AppIcons.Search, () => changeSort(null),
                Selected: sort is null, KeepOpen: true, SectionHeader: sortLabel), .. options]
            : options;
        VaultAction[] columnItems =
        [
            new(t.Get("Vault.DateModified"), AppIcons.Clock,
                () => setDateColumns(!showModified, showCreated),
                Selected: showModified, KeepOpen: true, SectionHeader: t.Get("Vault.Columns")),
            new(t.Get("Vault.DateAdded"), AppIcons.Calendar,
                () => setDateColumns(showModified, !showCreated),
                Selected: showCreated, KeepOpen: true),
        ];
        return [.. sortItems, .. columnItems];
    }

    private static string SortLabel(UiText t, VaultItemSort sort)
    {
        var field = sort.Field switch
        {
            VaultSortField.Modified => t.Get("Vault.DateModified"),
            VaultSortField.Created => t.Get("Vault.DateAdded"),
            _ => t.Get("Common.Name"),
        };
        return t.Format("Vault.SortOption", field, SortDirectionLabel(t, sort.Descending));
    }

    private static string SortDirectionLabel(UiText t, bool descending) =>
        t.Get(descending ? "Vault.SortDescending" : "Vault.SortAscending");

    private static string SortDirectionGlyph(bool descending) => descending ? AppIcons.ArrowDown : AppIcons.ArrowUp;

    private static bool MatchesFilter(VaultItem item, string filter, VaultCollection? collection)
    {
        if (filter == Trash) return item.IsDeleted;
        if (item.IsDeleted) return false;
        if (filter == Archive) return item.IsArchived;
        if (item.IsArchived) return false;
        if (filter.StartsWith(UnassignedPrefix, StringComparison.Ordinal))
            return TryReadUnassignedRoute(filter, out var owner) && item.OrganizationId == owner
                && item.IsUnassignedOrganizationItem && item.CanRead;
        if (item.IsUnassignedOrganizationItem) return false;
        if (filter == Favorites) return item.Favorite;
        if (filter == NoFolder) return item.FolderId is null;
        if (filter == Personal) return item.OrganizationId is null;
        if (filter.StartsWith(OrganizationPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[OrganizationPrefix.Length..], out var organization))
            return item.OrganizationId == organization;
        if (filter.StartsWith(CollectionPrefix, StringComparison.Ordinal))
            return collection is not null && VaultSharedFolders.ContainsItem(collection, item);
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
        if (filter.StartsWith(UnassignedPrefix, StringComparison.Ordinal)) return t.Get("Vault.Unassigned");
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
        1 => AppIcons.Globe, 2 => AppIcons.Note, 3 => AppIcons.Card, 4 => AppIcons.Identity, 5 => AppIcons.Key,
        6 => AppIcons.Bank, 7 => AppIcons.DriverLicense, 8 => AppIcons.Passport, _ => AppIcons.Folder,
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

    private static void OpenWebsite(Uri? website)
    {
        if (website is not null)
            CrashGuard.Run("UnlockedVault.OpenWebsite", async () => await Windows.System.Launcher.LaunchUriAsync(website));
    }
}
