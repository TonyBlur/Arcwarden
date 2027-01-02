using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record AuxWindowSnapshot(
        int SecurityEpoch,
        UiText Text,
        Preferences Preferences,
        AccountProfile? Account,
        VaultSession? Session,
        VaultItems? Vault,
        bool Unlocked,
        bool Busy,
        bool Syncing,
        IReadOnlyDictionary<Guid, string> AccountStatuses,
        Action<string> CopyField,
        Action<Guid> CopyPassword,
        Action<string, InfoBarSeverity> NotifyMain,
        Func<Func<Task>, CancellationToken, Task> RunEditorSave,
        Action<Guid, VaultMutation, Action?> Mutate,
        Action<Guid[], VaultMutation, Action?> MutateMany,
        Action Sync,
        Action Lock,
        Action? LockAll,
        Action<Guid> SelectAccount,
        Action OpenMainWindow,
        Action<bool> SetCommandPaletteAlwaysOnTop,
        Action<bool> SetCommandPaletteAutoClose,
        Action<Appearance> SetAppearance,
        Action<bool> SetAutomaticSync,
        Action<Guid, bool> OpenItemPopout,
        Action<VaultEditDraft> OpenDraftPopout,
        Action<int> OpenNewItemPopout,
        Action<int, int> SavePopoutWindowSize,
        Action<int, int> SaveCommandPaletteWindowSize,
        Action<int> ChangeZoom,
        Func<GeneratorProps?> CreateGeneratorProps,
        Func<Task<string?>> GeneratePasswordAsync);

    private sealed class AuxWindowHub
    {
        private readonly List<ReactorWindow> _itemWindows = [];
        private ReactorWindow? _paletteWindow;
        private bool _paletteVisible;
        private bool _paletteAllowDestroy;
        public AuxWindowSnapshot? Current { get; private set; }
        public event Action? Changed;
        public event Action<WindowKey>? PinRequested;
        public event Action? AllWindowsClosed;
        public event Action<bool>? PaletteVisibilityChanged;

        public void RequestPin(WindowKey key) => PinRequested?.Invoke(key);

        public void Publish(AuxWindowSnapshot snapshot)
        {
            var previous = Current;
            Current = snapshot;
            if (previous is not null && (previous.SecurityEpoch != snapshot.SecurityEpoch
                || (previous.Unlocked && !snapshot.Unlocked)
                || previous.Account?.Id != snapshot.Account?.Id))
            {
                CloseAllItemWindows();
            }
            Changed?.Invoke();
        }

        public bool IsPaletteVisible => _paletteWindow is not null && _paletteVisible;
        public bool AllowDestroyPalette => _paletteAllowDestroy;
        public bool HasOpenWindows => _itemWindows.Count > 0 || IsPaletteVisible;

        public void TrackItemWindow(ReactorWindow window)
        {
            _itemWindows.Add(window);
            window.Closed += (_, _) =>
            {
                _itemWindows.Remove(window);
                if (!HasOpenWindows)
                {
                    Current = null;
                    AllWindowsClosed?.Invoke();
                }
            };
        }

        public void TrackPaletteWindow(ReactorWindow window)
        {
            _paletteWindow = window;
            _paletteVisible = true;
            _paletteAllowDestroy = false;
            window.Closed += (_, _) =>
            {
                var wasTracked = ReferenceEquals(_paletteWindow, window);
                if (wasTracked)
                {
                    _paletteWindow = null;
                    _paletteVisible = false;
                    _paletteAllowDestroy = false;
                }
                if (!HasOpenWindows)
                {
                    Current = null;
                    AllWindowsClosed?.Invoke();
                }
            };
        }

        public void SetPaletteVisible(bool visible)
        {
            if (_paletteWindow is null || _paletteVisible == visible) return;
            _paletteVisible = visible;
            PaletteVisibilityChanged?.Invoke(visible);
            if (!visible && !HasOpenWindows)
            {
                Current = null;
                AllWindowsClosed?.Invoke();
            }
        }

        public ReactorWindow? PaletteWindow => _paletteWindow;

        public void CloseStandbyPaletteWindow()
        {
            if (_paletteWindow is not null && !_paletteVisible)
                ClosePaletteWindow();
        }

        public void ClosePaletteWindow()
        {
            if (_paletteWindow is not { } palette) return;
            _paletteAllowDestroy = true;
            _paletteVisible = false;
            _paletteWindow = null;
            try { palette.Close(); }
            catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
            finally { _paletteAllowDestroy = false; }
            if (!HasOpenWindows)
            {
                Current = null;
                AllWindowsClosed?.Invoke();
            }
        }

        public void CloseAllItemWindows()
        {
            foreach (var window in _itemWindows.ToArray())
            {
                try { window.Close(); }
                catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
            }
            _itemWindows.Clear();
            if (!HasOpenWindows) Current = null;
        }

        public void CloseAll()
        {
            CloseAllItemWindows();
            ClosePaletteWindow();
        }
    }

    private sealed class ItemPopoutWindow(
        AuxWindowHub hub,
        WindowKey windowKey,
        int openedEpoch,
        Guid? initialItemId,
        VaultEditDraft? initialDraft,
        bool startInEdit,
        bool startAlwaysOnTop,
        int initialWidth,
        int initialHeight) : Component
    {
        public override Element Render()
        {
            var window = UseWindow();
            var (_, setTick) = UseState(0);
            var tickRef = UseRef(0);
            var (alwaysOnTop, setAlwaysOnTop) = UseState(startAlwaysOnTop);
            var (draft, setDraft) = UseState<VaultEditDraft?>(initialDraft);
            var (notice, setNotice) = UseState<(long Id, string Message, InfoBarSeverity Severity)?>(null);
            var noticeRef = UseRef<(long Id, string Message, InfoBarSeverity Severity)?>(null);
            noticeRef.Current = notice;
            var noticeId = UseRef(0L);
            var (attachments, setAttachments) = UseState<VaultItem?>(null);
            var (share, setShare) = UseState<VaultItem?>(null);
            var (authorization, setAuthorization) = UseState<ItemAuthorizationRequest?>(null);
            var (history, setHistory) = UseState<IReadOnlyList<VaultPasswordHistoryEntry>?>(null);
            var (confirmDelete, setConfirmDelete) = UseState<VaultItem?>(null);
            var (confirmArchive, setConfirmArchive) = UseState<VaultItem?>(null);
            var (cloneConfirmation, setCloneConfirmation) = UseState<CloneConfirmation?>(null);
            var pendingClone = UseRef<CloneConfirmation?>(null);
            var viewAccess = UseRef<VaultItemAccess?>(null);
            var editAccess = UseRef<VaultItemAccess?>(null);
            var attachmentAccess = UseRef<VaultItemAccess?>(null);
            var shareAccess = UseRef<VaultItemAccess?>(null);
            var historyAccess = UseRef<VaultItemAccess?>(null);
            var active = UseRef(true);
            var startedAutoEdit = UseRef(false);
            var committedDraft = UseRef<VaultEditDraft?>(null);

            UseEffect(() =>
            {
                void OnChanged()
                {
                    if (!active.Current) return;
                    try
                    {
                        window?.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (active.Current) setTick(++tickRef.Current);
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
                }
                void OnPinRequested(WindowKey targetKey)
                {
                    if (!active.Current || targetKey != windowKey) return;
                    try
                    {
                        window?.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (active.Current) setAlwaysOnTop(true);
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
                }
                hub.Changed += OnChanged;
                hub.PinRequested += OnPinRequested;
                return () =>
                {
                    active.Current = false;
                    hub.Changed -= OnChanged;
                    hub.PinRequested -= OnPinRequested;
                    viewAccess.Current?.Dispose(); viewAccess.Current = null;
                    editAccess.Current?.Dispose(); editAccess.Current = null;
                    pendingClone.Current?.Access.Dispose(); pendingClone.Current = null;
                    attachmentAccess.Current?.Dispose(); attachmentAccess.Current = null;
                    shareAccess.Current?.Dispose(); shareAccess.Current = null;
                    historyAccess.Current?.Dispose(); historyAccess.Current = null;
                };
            }, []);

            UseEffect(() =>
            {
                if (window is null) return () => { };
                return AttachWindowSizeMemory(window, 420, 480, initialWidth, initialHeight,
                    () => hub.Current?.SavePopoutWindowSize);
            }, window ?? (object)"no-window");

            var snap = hub.Current;
            var validSession = snap is not null && snap.Unlocked && snap.Session is { IsUnlocked: true }
                && snap.Account is not null && snap.SecurityEpoch == openedEpoch;
            var activeSession = validSession ? snap!.Session : null;
            var beginEditRef = UseRef<Action<VaultItem>?>(null);

            // If main window is hidden in tray, snapshot.Vault may be null; read directly on demand.
            // Keep all hooks above the early return to satisfy Reactor's Rules of Hooks.
            var vault = UseMemo(() => activeSession is null ? null : (snap!.Vault ?? activeSession.ReadItemsForDisplay()),
                validSession, snap?.Vault ?? (object)"on-demand", activeSession ?? (object)"no-session", activeSession?.Revision ?? -1);

            var currentItem = validSession && vault is not null && initialItemId is { } id
                ? vault.Items.FirstOrDefault(item => item.Id == id)
                : null;

            UseEffect(() =>
            {
                if (!validSession && window is not null)
                {
                    try
                    {
                        window.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            try { window.Close(); }
                            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                }
            }, validSession, window ?? (object)"no-window");

            UseEffect(() =>
            {
                try
                {
                    if (window?.AppWindow.Presenter is OverlappedPresenter presenter)
                        presenter.IsAlwaysOnTop = alwaysOnTop;
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }, alwaysOnTop, window ?? (object)"no-window");

            UseEffect(() =>
            {
                if (window is null || snap is null || !AppWindowTitleBar.IsCustomizationSupported()) return;
                try
                {
                    var dark = snap.Preferences.Appearance == Appearance.Dark
                        || (snap.Preferences.Appearance == Appearance.System && Application.Current.RequestedTheme == ApplicationTheme.Dark);
                    window.AppWindow.TitleBar.PreferredTheme = dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }, window ?? (object)"no-window", snap?.Preferences.Appearance ?? Appearance.System);

            UseEffect(() =>
            {
                if (validSession && startInEdit && !startedAutoEdit.Current && draft is null && currentItem is not null)
                {
                    startedAutoEdit.Current = true;
                    if (currentItem.Editable)
                        beginEditRef.Current?.Invoke(currentItem);
                }
            }, validSession, currentItem?.Id ?? Guid.Empty, startInEdit);

            var shouldClearCommitted = validSession && draft is not null && ReferenceEquals(committedDraft.Current, draft) && snap is { Busy: false };
            UseEffect(() =>
            {
                if (!shouldClearCommitted) return;
                committedDraft.Current = null;
                editAccess.Current?.Dispose();
                editAccess.Current = null;
                if (initialItemId is null)
                {
                    try
                    {
                        window?.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            try { window.Close(); }
                            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                }
                else
                {
                    setDraft(null);
                }
            }, shouldClearCommitted);

            if (!validSession || snap is null || vault is null || shouldClearCommitted)
                return Border(null).Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"));

            var t = snap.Text;
            var session = snap.Session!;
            var account = snap.Account!;
            var preferences = snap.Preferences;

            void NotifyLocal(string message, InfoBarSeverity severity = InfoBarSeverity.Informational)
            {
                if (string.IsNullOrWhiteSpace(message)) { setNotice(null); return; }
                var nextId = ++noticeId.Current;
                setNotice((nextId, message, severity));
                if (severity != InfoBarSeverity.Error)
                {
                    var dispatcher = window?.NativeWindow.DispatcherQueue;
                    _ = Task.Delay(3000).ContinueWith(_ => dispatcher?.TryEnqueue(() =>
                    {
                        if (active.Current && noticeRef.Current?.Id == nextId) setNotice(null);
                    }), TaskScheduler.Default);
                }
            }

            void CopyLocal(string value)
            {
                snap.CopyField(value);
                NotifyLocal(t.Get("Vault.Copied"), InfoBarSeverity.Success);
            }

            void WithAccess(Guid[] ids, string label, Action<VaultItemAccess> granted)
            {
                try
                {
                    if (!session.RequiresItemAuthorization(ids))
                    {
                        granted(session.AcquireItemAccess(ids));
                        return;
                    }
                    setAuthorization(new(ids, label, access =>
                    {
                        setAuthorization(null);
                        granted(access);
                    }));
                }
                catch (Exception error) when (error is VaultInputException or BitwardenException)
                {
                    NotifyLocal(t.Get("Vault.ThisItemIsUnavailableSyncAndTryAgain"), InfoBarSeverity.Error);
                }
            }

            void OpenClone(VaultClonePreview preview, VaultItemAccess access)
            {
                try
                {
                    if (BuildCloneDraft(t, session, preview) is { } cloneDraft)
                    {
                        editAccess.Current?.Dispose();
                        editAccess.Current = access;
                        setDraft(cloneDraft);
                        return;
                    }
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException or VaultInputException) { }
                access.Dispose();
                NotifyLocal(t.Get("Vault.CloneSourceChanged"), InfoBarSeverity.Warning);
            }

            void BeginEdit(VaultItem item, bool clone = false)
            {
                if ((!item.Editable && !clone) || pendingClone.Current is not null) return;
                WithAccess([item.Id], item.Name, access =>
                {
                    try
                    {
                        if (clone && session.ReadClonePreview(item.Id) is { } preview)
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
                        if (!clone && session.ReadEditDraft(item.Id) is { } editable)
                        {
                            editAccess.Current?.Dispose();
                            editAccess.Current = access;
                            setDraft(editable);
                            return;
                        }
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException or VaultInputException) { }
                    access.Dispose();
                    NotifyLocal(t.Get("Vault.ThisItemCannotBeEdited"), InfoBarSeverity.Error);
                });
            }

            void OpenShare(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                shareAccess.Current?.Dispose();
                shareAccess.Current = access;
                setShare(item);
            });

            void CloseShare()
            {
                shareAccess.Current?.Dispose();
                shareAccess.Current = null;
                setShare(null);
            }

            void MutateItem(VaultItem item, VaultMutation mutation)
            {
                if (mutation == VaultMutation.Archive)
                {
                    setConfirmArchive(item);
                    return;
                }
                WithAccess([item.Id], item.Name, access => snap.Mutate(item.Id, mutation, access.Dispose));
            }

            beginEditRef.Current = item => BeginEdit(item);

            void CloseWindow()
            {
                try { window?.Close(); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }

            var generator = snap.CreateGeneratorProps()
                ?? new GeneratorProps(t, CopyLocal, NotifyLocal, null, preferences.Theme, session,
                    () => hub.Current is { Unlocked: true } s && s.SecurityEpoch == openedEpoch, session.GeneratorPolicy);
            generator = generator with { Copy = CopyLocal, Notify = NotifyLocal };

            void OpenAttachments(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                attachmentAccess.Current?.Dispose();
                attachmentAccess.Current = access;
                setAttachments(item);
            });

            void OpenHistory(VaultItem item) => WithAccess([item.Id], item.Name, access =>
            {
                try
                {
                    if (session.ReadPasswordHistory(item.Id) is { Count: > 0 } entries)
                    {
                        historyAccess.Current?.Dispose();
                        historyAccess.Current = access;
                        setHistory(entries);
                        return;
                    }
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                access.Dispose();
                NotifyLocal(t.Get("Vault.CouldNotReadItemContents"), InfoBarSeverity.Error);
            });

            var windowTitle = draft is not null
                ? (draft.Id == Guid.Empty
                    ? t.Format("Editor.NewItem", t.InSentence(ItemKind(t, draft.Type)))
                    : t.Format("Editor.EditItem", t.InSentence(ItemKind(t, draft.Type))))
                : currentItem?.Name ?? "Arcwarden";

            Element body;
            if (draft is not null)
            {
                var attachmentTarget = draft.Id != Guid.Empty
                    ? vault.Items.FirstOrDefault(item => item.Id == draft.Id && item.CanRead && item.CanEditAttachments)
                    : null;
                body = BuildItemEditor(
                    t, draft, vault, session, account, snap.Busy, snap.RunEditorSave,
                    () =>
                    {
                        editAccess.Current?.Dispose(); editAccess.Current = null;
                        if (initialItemId is null || startInEdit && initialDraft is not null)
                            CloseWindow();
                        else
                            setDraft(null);
                    },
                    generator,
                    attachmentTarget is null ? null : () => OpenAttachments(attachmentTarget),
                    snap.Sync, NotifyLocal,
                    () =>
                    {
                        committedDraft.Current = draft;
                        if (initialItemId is null) CloseWindow();
                    },
                    popOut: null,
                    key: $"popout-editor:{draft.Id:N}:{draft.Type}");
            }
            else if (currentItem is not null)
            {
                body = BuildItemDetails(
                    t, currentItem, vault, session, account, snap.Busy, CopyLocal, NotifyLocal,
                    close: null,
                    edit: () => BeginEdit(currentItem),
                    cloneItem: () => BeginEdit(currentItem, clone: true),
                    delete: () => setConfirmDelete(currentItem),
                    history: () => OpenHistory(currentItem),
                    authorize: () => WithAccess([currentItem.Id], currentItem.Name, access =>
                    {
                        viewAccess.Current?.Dispose();
                        viewAccess.Current = access;
                        setTick(++tickRef.Current);
                    }),
                    share: () => OpenShare(currentItem),
                    mutate: mutation => MutateItem(currentItem, mutation),
                    theme: preferences.Theme,
                    popOut: null,
                    key: $"popout-view:{currentItem.Id:N}");
            }
            else
            {
                body = EmptyState(AppIcons.Warning, t.Get("Vault.ItemUnavailable"), t.Get("Vault.CouldNotReadItemContents"))
                    .VAlign(VerticalAlignment.Center).HAlign(HorizontalAlignment.Center);
            }

            var pinButton = PinWindowButton(t, alwaysOnTop, () => setAlwaysOnTop(!alwaysOnTop));

            var titleBar = TitleBar(windowTitle).NoIcon().Tall().AutoRefreshDragRegions()
                .Set(control =>
                {
                    control.Resources["TitleBarMinDragRegionWidth"] = 4d;
                })
                .OnMountAdd(element =>
                {
                    var bar = (TitleBar)element;
                    bar.Unloaded += static (sender, _) =>
                    {
                        if (sender is TitleBar tb && tb.IconSource is not null) tb.IconSource = null;
                    };
                })
                .LeftHeader(Border(Image(Logo).Width(18).Height(18).AccessibilityHidden().VAlign(VerticalAlignment.Center))
                    .Margin(10, 0, 8, 0).VAlign(VerticalAlignment.Center).IsDragRegion(true))
                .RightHeader(Border(pinButton).IsDragRegion(false).HAlign(HorizontalAlignment.Right)
                    .Set(anchor => CaptionInsets.Attach(anchor, window?.AppWindow)));

            var popoutBody = Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                body.Padding(14, 6, 14, 14).Grid(row: 0, column: 0).WithKey("popout-body"),
                notice is null ? null : Border((InfoBar(message: notice.Value.Message).Closed(() => setNotice(null)) with
                    { IsOpen = true, IsClosable = true, Severity = notice.Value.Severity })
                    .CornerRadius(Radius)
                    .Set(control =>
                    {
                        control.IsIconVisible = notice.Value.Severity != InfoBarSeverity.Informational;
                        UiStyle.AnnounceLive(control, notice.Value.Message, assertive: notice.Value.Severity == InfoBarSeverity.Error);
                    }))
                    .CornerRadius(Radius).Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"))
                    .MaxWidth(420).HAlign(HorizontalAlignment.Right).VAlign(VerticalAlignment.Bottom)
                    .Margin(16).Grid(row: 0, column: 0).WithKey($"popout-notice:{notice.Value.Id}"));

            var root = Border(Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                titleBar.Grid(row: 0, column: 0).WithKey("popout-titlebar"),
                ZoomViewport(popoutBody, preferences.ZoomPercent / 100d)
                    .Grid(row: 1, column: 0).WithKey("popout-content"),
                attachments is null ? null : new ComponentElement(typeof(AttachmentDialog),
                    new AttachmentProps(t, session, attachments, () =>
                    {
                        setAttachments(null);
                        attachmentAccess.Current?.Dispose(); attachmentAccess.Current = null;
                    }, NotifyLocal, preferences.Theme)).WithKey("popout-attachments"),
                share is null ? null : new ComponentElement(typeof(ItemShareDialog),
                    new ItemShareProps(t, session, share, CopyLocal, NotifyLocal, preferences.Theme, CloseShare))
                    .WithKey("popout-share:" + share.Id),
                authorization is null ? null : new ComponentElement(typeof(ItemAuthorizationDialog),
                    new ItemAuthorizationProps(t, session, authorization, preferences.Theme, () => setAuthorization(null)))
                    .WithKey("popout-authorization"),
                authorization is null && cloneConfirmation is { } confirmation
                    ? ConfirmClonePasskeysDialog(t, confirmation.Key, preferences.Theme, approved =>
                    {
                        if (!ReferenceEquals(pendingClone.Current, confirmation)) return;
                        pendingClone.Current = null;
                        if (!active.Current) { confirmation.Access.Dispose(); return; }
                        setCloneConfirmation(null);
                        if (approved && !snap.Busy && session.IsUnlocked)
                            OpenClone(confirmation.Source, confirmation.Access);
                        else confirmation.Access.Dispose();
                    }) : null,
                history is null ? null : PasswordHistoryDialog(t, history, preferences.Theme, CopyLocal, NotifyLocal, () =>
                {
                    setHistory(null);
                    historyAccess.Current?.Dispose(); historyAccess.Current = null;
                }, key: "popout-history"),
                confirmArchive is not { } archiving ? null : ConfirmArchiveDialog(t, [archiving], preferences.Theme,
                    () => setConfirmArchive(null),
                    () => WithAccess([archiving.Id], archiving.Name, access => snap.Mutate(archiving.Id, VaultMutation.Archive, access.Dispose)),
                    key: "popout-archive"),
                confirmDelete is not { } deleting ? null : ConfirmDeletionDialog(t, [deleting], preferences.Theme,
                    () => setConfirmDelete(null),
                    mutation => WithAccess([deleting.Id], deleting.Name, access => snap.Mutate(deleting.Id, mutation, () =>
                    {
                        access.Dispose();
                        CloseWindow();
                    })),
                    key: "popout-delete")))
                .RequestedTheme(preferences.Theme)
                .Set(control => DesktopAccelerators.Update(control,
                [
                    new(VirtualKey.W, CloseWindow),
                    new(VirtualKey.T, () => setAlwaysOnTop(!alwaysOnTop), Shift: true),
                    new(DesktopAccelerators.Plus, () => snap.ChangeZoom(preferences.ZoomPercent + Preferences.ZoomStep)),
                    new(DesktopAccelerators.Plus, () => snap.ChangeZoom(preferences.ZoomPercent + Preferences.ZoomStep), Shift: true),
                    new(VirtualKey.Add, () => snap.ChangeZoom(preferences.ZoomPercent + Preferences.ZoomStep)),
                    new(DesktopAccelerators.Minus, () => snap.ChangeZoom(preferences.ZoomPercent - Preferences.ZoomStep)),
                    new(VirtualKey.Subtract, () => snap.ChangeZoom(preferences.ZoomPercent - Preferences.ZoomStep)),
                    new(VirtualKey.Number0, () => snap.ChangeZoom(Preferences.DefaultZoom)),
                    new(VirtualKey.NumberPad0, () => snap.ChangeZoom(Preferences.DefaultZoom)),
                ]));

            return root.Backdrop(preferences.WindowBackdrop).Background(Theme.Ref(preferences.Material == Material.Solid
                ? "SolidBackgroundFillColorBaseBrush" : "SubtleFillColorTransparentBrush"));
        }
    }

    private static Element PinWindowButton(UiText t, bool alwaysOnTop, Action toggle)
    {
        var label = t.Get(alwaysOnTop ? "Window.UnpinAlwaysOnTop" : "Window.PinAlwaysOnTop");
        var icon = Glyph(alwaysOnTop ? AppIcons.PinOff : AppIcons.Pin, 14)
            .Foreground(Theme.Ref(alwaysOnTop ? "TextOnAccentFillColorPrimaryBrush" : "TextFillColorSecondaryBrush"))
            .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center);
        var button = Button(icon, toggle)
            .AutomationName(label).ToolTip(label)
            .Width(32).Height(32).Padding(0).CornerRadius(Radius)
            .VAlign(VerticalAlignment.Center)
            .WithKey(alwaysOnTop ? "pin-active" : "pin-inactive");
        return alwaysOnTop ? button.AccentButton() : button.SubtleButton();
    }
}
