using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private enum PaletteViewMode { Search, Generator }

    private sealed class CommandPaletteWindow(AuxWindowHub hub, int initialWidth, int initialHeight) : Component
    {
        private const double PaletteRowHeight = 48;
        private const double TopBarHeight = 56;
        private const double FooterBarHeight = 40;
        private static SolidColorBrush? _transparentBrush;
        private static SolidColorBrush TransparentBrush => _transparentBrush ??= new(Microsoft.UI.Colors.Transparent);

        private sealed record PaletteRow(
            string Key,
            string Section,
            string Title,
            string? Subtitle,
            string Glyph,
            string? Shortcut,
            string? StatusBadge,
            bool StatusAccent,
            VaultItem? Item,
            Action Invoke);

        public override Element Render()
        {
            var window = UseWindow();
            var (_, setTick) = UseState(0);
            var tickRef = UseRef(0);
            var (standby, setStandby) = UseState(false);
            var standbyRef = UseRef(false);
            standbyRef.Current = standby;
            var showRequested = UseRef(false);
            var (mode, setMode) = UseState(PaletteViewMode.Search);
            var (query, setQuery) = UseState("");
            var queryRef = UseRef("");
            queryRef.Current = query;
            var (selectedIndex, setSelectedIndex) = UseState(-1);
            var (notice, setNotice) = UseState<(long Id, string Message, InfoBarSeverity Severity)?>(null);
            var noticeRef = UseRef<(long Id, string Message, InfoBarSeverity Severity)?>(null);
            noticeRef.Current = notice;
            var (generatedPreview, setGeneratedPreview) = UseState<string?>(null);
            var noticeId = UseRef(0L);
            var inputRef = this.UseElementRef<TextBox>();
            var activeRowsRef = UseRef<PaletteRow[]>([]);
            var selectedRef = UseRef(-1);
            var quickCopySelectedRef = UseRef<Action?>(null);
            var rowElementsRef = UseRef<Dictionary<string, FrameworkElement>>(new());
            var lastEpoch = UseRef<int?>(null);
            var alwaysOnTopRef = UseRef(false);
            var autoCloseRef = UseRef(true);
            var pendingSyncRef = UseRef(false);
            var sawSyncingRef = UseRef(false);
            var openedAtTickRef = UseRef(Stopwatch.GetTimestamp());
            var active = UseRef(true);
            var handleEscapeRef = UseRef<Action>(() => { });

            void FocusSearchBox(bool moveCaretToEnd = false)
            {
                if (!active.Current || standbyRef.Current || inputRef.Current is not { } box) return;
                box.DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
                {
                    if (!active.Current || standbyRef.Current || !box.IsLoaded) return;
                    box.Focus(FocusState.Programmatic);
                    if (moveCaretToEnd)
                        box.SelectionStart = box.Text?.Length ?? 0;
                });
            }

            void CloseWindow()
            {
                if (window is null) return;
                if (hub.AllowDestroyPalette || !ReferenceEquals(hub.PaletteWindow, window))
                {
                    try { window.Close(); }
                    catch (Exception error) when (error is InvalidOperationException or COMException) { }
                    return;
                }
                if (standbyRef.Current) return;
                standbyRef.Current = true;
                showRequested.Current = false;
                pendingSyncRef.Current = false;
                sawSyncingRef.Current = false;
                activeRowsRef.Current = [];
                rowElementsRef.Current.Clear();
                setQuery("");
                setSelectedIndex(-1);
                setMode(PaletteViewMode.Search);
                setGeneratedPreview(null);
                setNotice(null);
                setStandby(true);
                try { window.Hide(); }
                catch (Exception error) when (error is InvalidOperationException or COMException) { }
                hub.SetPaletteVisible(false);
            }

            UseEffect(() =>
            {
                void OnChanged()
                {
                    if (!active.Current || standbyRef.Current) return;
                    try
                    {
                        window?.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (active.Current && !standbyRef.Current) setTick(++tickRef.Current);
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                }
                void OnPaletteVisibilityChanged(bool visible)
                {
                    if (!active.Current || window is null) return;
                    try
                    {
                        window.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (!active.Current) return;
                            if (visible)
                            {
                                openedAtTickRef.Current = Stopwatch.GetTimestamp();
                                if (standbyRef.Current)
                                {
                                    showRequested.Current = true;
                                    standbyRef.Current = false;
                                    setStandby(false);
                                }
                                else
                                {
                                    if (!ReferenceEquals(hub.PaletteWindow, window)) return;
                                    try
                                    {
                                        window.Show();
                                        ForegroundWindowHelper.ForceActivate(window.NativeWindow, alwaysOnTopRef.Current);
                                        FocusSearchBox();
                                    }
                                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                                }
                            }
                            else
                            {
                                CloseWindow();
                            }
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                }
                hub.Changed += OnChanged;
                hub.PaletteVisibilityChanged += OnPaletteVisibilityChanged;
                return () =>
                {
                    active.Current = false;
                    hub.Changed -= OnChanged;
                    hub.PaletteVisibilityChanged -= OnPaletteVisibilityChanged;
                    activeRowsRef.Current = [];
                    rowElementsRef.Current.Clear();
                };
            }, []);

            UseEffect(() =>
            {
                if (window is null) return () => { };
                void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
                {
                    if (hub.AllowDestroyPalette || !ReferenceEquals(hub.PaletteWindow, window)) return;
                    args.Cancel = true;
                    CloseWindow();
                }
                window.AppWindow.Closing += OnClosing;
                return () =>
                {
                    try { window.AppWindow.Closing -= OnClosing; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                };
            }, window ?? (object)"no-window");

            UseEffect(() =>
            {
                if (window is null) return;
                if (standby)
                {
                    try { window.NativeWindow.SystemBackdrop = null; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                    return;
                }
                if (!showRequested.Current) return;
                window.NativeWindow.DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
                {
                    if (!active.Current || standbyRef.Current || !showRequested.Current || !ReferenceEquals(hub.PaletteWindow, window)) return;
                    showRequested.Current = false;
                    openedAtTickRef.Current = Stopwatch.GetTimestamp();
                    try
                    {
                        window.Show();
                        ForegroundWindowHelper.ForceActivate(window.NativeWindow, alwaysOnTopRef.Current);
                        FocusSearchBox();
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                });
            }, window ?? (object)"no-window", standby);

            UseEffect(() =>
            {
                if (window is null) return () => { };
                return AttachWindowSizeMemory(window, 480, 360, initialWidth, initialHeight,
                    () => hub.Current?.SaveCommandPaletteWindowSize);
            }, window ?? (object)"no-window");

            UseEffect(() =>
            {
                if (window is null) return () => { };
                void OnActivated(object sender, WindowActivatedEventArgs args)
                {
                    if (standbyRef.Current) return;
                    if (args.WindowActivationState == WindowActivationState.Deactivated)
                    {
                        if (!alwaysOnTopRef.Current && autoCloseRef.Current
                            && Stopwatch.GetElapsedTime(openedAtTickRef.Current).TotalMilliseconds >= 350)
                            CloseWindow();
                    }
                    else
                    {
                        openedAtTickRef.Current = Stopwatch.GetTimestamp();
                        FocusSearchBox();
                    }
                }
                window.NativeWindow.Activated += OnActivated;
                FocusSearchBox();
                return () =>
                {
                    try { window.NativeWindow.Activated -= OnActivated; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                };
            }, window ?? (object)"no-window");

            var snap = standby ? null : hub.Current;
            var activeSession = snap is { Unlocked: true, Session: { IsUnlocked: true } s } ? s : null;
            var resolvedVault = UseMemo(() =>
                standby || activeSession is null ? null : snap!.Vault ?? activeSession.ReadItemsForDisplay(),
                standby, snap?.Vault ?? (object)"on-demand", activeSession ?? (object)"locked", activeSession?.Revision ?? -1);

            var trimmedStart = query.TrimStart();
            var isCommandPrefix = trimmedStart.StartsWith('>');
            var isCodesPrefix = trimmedStart.StartsWith('@');
            var isSettingsPrefix = trimmedStart.StartsWith('/');
            var hasPrefix = isCommandPrefix || isCodesPrefix || isSettingsPrefix;
            var filterText = hasPrefix ? trimmedStart[1..].Trim() : query.Trim();

            var hasCodes = UseMemo(() =>
                resolvedVault?.Items.Any(item => item.HasTotp && !item.IsDeleted) == true,
                resolvedVault ?? (object)"no-vault");

            var matchedItems = UseMemo(() =>
                resolvedVault is null || hasPrefix
                    ? []
                    : CommandPaletteMatcher.RankVaultItems(resolvedVault.Items, filterText, maxResults: filterText.Length == 0 ? 6 : 12),
                resolvedVault ?? (object)"no-vault", filterText, hasPrefix);

            var liveTotpItems = UseMemo(() =>
                resolvedVault is null || !isCodesPrefix
                    ? null
                    : resolvedVault.Items
                        .Where(item => item.HasTotp && !item.IsDeleted)
                        .Where(item => string.IsNullOrEmpty(filterText)
                            || CommandPaletteMatcher.MatchScore(filterText, item.Name, item.UserName, item.Website) > 0)
                        .ToArray(),
                resolvedVault ?? (object)"no-vault", filterText, isCodesPrefix);

            var alwaysOnTop = snap?.Preferences.CommandPaletteAlwaysOnTop ?? false;
            var autoClose = snap?.Preferences.CommandPaletteAutoClose ?? true;
            alwaysOnTopRef.Current = alwaysOnTop;
            autoCloseRef.Current = autoClose;

            UseEffect(() =>
            {
                try
                {
                    if (window?.AppWindow.Presenter is OverlappedPresenter presenter)
                    {
                        presenter.SetBorderAndTitleBar(true, false);
                        presenter.IsMinimizable = false;
                        presenter.IsMaximizable = false;
                        presenter.IsResizable = true;
                    }
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            }, window ?? (object)"no-window");

            UseEffect(() =>
            {
                if (window is null) return;
                try
                {
                    if (window.AppWindow.Presenter is OverlappedPresenter presenter)
                        presenter.IsAlwaysOnTop = alwaysOnTop;
                    ForegroundWindowHelper.SetAlwaysOnTop(window.NativeWindow, alwaysOnTop);
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            }, alwaysOnTop, standby, window ?? (object)"no-window");

            void NotifyLocal(string message, InfoBarSeverity severity = InfoBarSeverity.Informational)
            {
                if (string.IsNullOrWhiteSpace(message)) { setNotice(null); return; }
                var nextId = ++noticeId.Current;
                setNotice((nextId, message, severity));
                if (severity != InfoBarSeverity.Error)
                {
                    var dispatcher = window?.NativeWindow.DispatcherQueue;
                    _ = Task.Delay(2800).ContinueWith(_ => dispatcher?.TryEnqueue(() =>
                    {
                        if (active.Current && noticeRef.Current?.Id == nextId) setNotice(null);
                    }), TaskScheduler.Default);
                }
            }

            var isSyncing = snap?.Syncing ?? false;
            UseEffect(() =>
            {
                if (!pendingSyncRef.Current) return;
                if (isSyncing)
                {
                    sawSyncingRef.Current = true;
                }
                else if (sawSyncingRef.Current)
                {
                    pendingSyncRef.Current = false;
                    sawSyncingRef.Current = false;
                    if (hub.Current is { } current)
                        NotifyLocal(current.Text.Get("Vault.VaultSynced"), InfoBarSeverity.Success);
                }
            }, isSyncing);

            if (standby || snap is null)
                return Border(null).WithKey("palette-standby").Backdrop(BackdropKind.None)
                    .Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"));

            // Reset view cleanly on lock / account switch / security epoch change
            if (lastEpoch.Current != snap.SecurityEpoch || !snap.Unlocked)
            {
                if (lastEpoch.Current is not null && (lastEpoch.Current != snap.SecurityEpoch || !snap.Unlocked))
                {
                    if (mode != PaletteViewMode.Search) setMode(PaletteViewMode.Search);
                    if (generatedPreview is not null) setGeneratedPreview(null);
                    pendingSyncRef.Current = false;
                    sawSyncingRef.Current = false;
                }
                lastEpoch.Current = snap.SecurityEpoch;
            }

            var t = snap.Text;
            var preferences = snap.Preferences;
            var appWindow = window?.AppWindow;

            void CopyLocal(string value)
            {
                snap.CopyField(value);
                NotifyLocal(t.Get("Vault.Copied"), InfoBarSeverity.Success);
            }

            void GoBackToSearch()
            {
                setMode(PaletteViewMode.Search);
                FocusSearchBox();
            }

            void ClearQuery()
            {
                setQuery("");
                setSelectedIndex(-1);
                FocusSearchBox();
            }

            void HandleEscape()
            {
                if (mode != PaletteViewMode.Search) GoBackToSearch();
                else if (hasPrefix) ClearQuery();
                else CloseWindow();
            }
            handleEscapeRef.Current = HandleEscape;

            void TogglePrefix(string prefix)
            {
                if (trimmedStart.StartsWith(prefix, StringComparison.Ordinal))
                    setQuery("");
                else
                    setQuery($"{prefix} ");
                setSelectedIndex(-1);
                FocusSearchBox(moveCaretToEnd: true);
            }

            static Element Hairline() => Border(null)
                .Height(1)
                .HAlign(HorizontalAlignment.Stretch)
                .Background(Theme.Ref("DividerStrokeColorDefaultBrush"));

            static Element FooterDivider() => Border(null)
                .Width(1).Height(14)
                .VAlign(VerticalAlignment.Center)
                .Background(Theme.Ref("DividerStrokeColorDefaultBrush"));

            static Element CompactKeycap(string label)
            {
                Element content = label switch
                {
                    "Win" => WindowsKeyLogo(10, "TextFillColorSecondaryBrush"),
                    "Return" or "Enter" => Glyph(AppIcons.KeyReturn, 11)
                        .Foreground(Theme.SecondaryText)
                        .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
                    "Shift" => Glyph(AppIcons.KeyShift, 11)
                        .Foreground(Theme.SecondaryText)
                        .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
                    _ => Caption(label)
                        .FontSize(11)
                        .FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                        .Foreground(Theme.SecondaryText)
                        .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
                };
                return Border(content)
                    .MinWidth(22).Height(20).Padding(6, 0).CornerRadius(4)
                    .Background(Theme.Ref("ControlFillColorDefaultBrush"))
                    .WithBorder(Theme.Ref("ControlStrokeColorDefaultBrush"))
                    .VAlign(VerticalAlignment.Center);
            }

            static Element FooterAction(string label, string[] keys, Action? invoke, bool enabled = true)
            {
                var parts = new List<Element>(keys.Length + 1)
                {
                    Caption(label)
                        .FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                        .Foreground(Theme.Ref(enabled ? "TextFillColorPrimaryBrush" : "TextFillColorDisabledBrush"))
                        .VAlign(VerticalAlignment.Center),
                };
                for (var i = 0; i < keys.Length; i++)
                    parts.Add(CompactKeycap(keys[i]).WithKey($"fk-{i}-{keys[i]}"));
                var btn = Button(HStack(6, parts.ToArray()).VAlign(VerticalAlignment.Center), invoke)
                    .SubtleButton()
                    .Height(28).Padding(8, 0).CornerRadius(5)
                    .IsEnabled(enabled && invoke is not null)
                    .AutomationName(label);
                return btn;
            }

            var pinButton = PinWindowButton(t, alwaysOnTop, () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop));
            var closeButton = Button(
                Glyph(AppIcons.Dismiss, 12).Foreground(Theme.SecondaryText)
                    .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center),
                CloseWindow)
                .SubtleButton()
                .Width(32).Height(32).Padding(0).CornerRadius(Radius)
                .VAlign(VerticalAlignment.Center)
                .AutomationName(t.Get("Common.Close")).ToolTip(t.Get("Common.Close"));

            var windowControls = HStack(4, pinButton, closeButton).VAlign(VerticalAlignment.Center);
            var footerSurfaceBrush = preferences.Material == Material.Solid
                ? "SolidBackgroundFillColorSecondaryBrush"
                : "LayerOnMicaBaseAltFillColorDefaultBrush";

            Element headerBar;
            Element bodyArea;
            Element footerBar;

            if (!snap.Unlocked || snap.Session is not { IsUnlocked: true } session || snap.Account is not { } account)
            {
                quickCopySelectedRef.Current = null;
                var subtitle = snap.Account is { } lockedAccount
                    ? $"{ProfileName(lockedAccount)} · {ServerLabel(t, lockedAccount)}"
                    : t.Get("CommandPalette.LockedHint");

                void UnlockNow()
                {
                    snap.OpenMainWindow();
                    CloseWindow();
                }

                headerBar = Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                    HStack(10,
                        Image(Logo).Width(20).Height(20).AccessibilityHidden().VAlign(VerticalAlignment.Center),
                        BodyStrong(t.Get("CommandPalette.Title")).FontSize(15).VAlign(VerticalAlignment.Center))
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    windowControls.Grid(row: 0, column: 1)))
                    .Height(TopBarHeight).Padding(16, 0, 12, 0)
                    .Set(border =>
                    {
                        border.Background = TransparentBrush;
                        CommandPaletteWindowDrag.Attach(border, appWindow);
                    });

                bodyArea = VStack(16,
                    EmptyState(AppIcons.Lock, t.Get("CommandPalette.LockedTitle"), subtitle),
                    IconButton(t.Get("Unlock.UnlockVault"), AppIcons.Unlock, UnlockNow)
                        .AccentButton().HAlign(HorizontalAlignment.Center))
                    .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center).Padding(24);

                footerBar = Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                    HStack(8,
                        Image(Logo).Width(16).Height(16).AccessibilityHidden().VAlign(VerticalAlignment.Center),
                        Caption(t.Get("CommandPalette.LockedTitle")).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center))
                        .HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    HStack(6,
                        FooterAction(t.Get("Unlock.UnlockVault"), ["Return"], UnlockNow),
                        FooterDivider(),
                        FooterAction(t.Get("Common.Close"), ["Esc"], CloseWindow))
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)))
                    .Height(FooterBarHeight).Padding(14, 0, 10, 0)
                    .Background(Theme.Ref(footerSurfaceBrush))
                    .Set(border => CommandPaletteWindowDrag.Attach(border, appWindow));
            }
            else
            {
                var vault = resolvedVault!;

                void CopyTotp(VaultItem item)
                {
                    try
                    {
                        if (session.ReadTotp(item.Id, DateTimeOffset.UtcNow) is { } code)
                            CopyLocal(code.Value);
                        else
                            NotifyLocal(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                    {
                        NotifyLocal(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                    }
                }

                void CopyItemPassword(VaultItem item)
                {
                    try
                    {
                        if (session.ReadItemSecret(item.Id, item.Modified, "password") is { } pwd)
                        {
                            CopyLocal(pwd);
                            return;
                        }
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                    NotifyLocal(t.Get("Vault.CouldNotCopyThisFieldSyncAndTryAgain"), InfoBarSeverity.Error);
                }

                void TriggerQuickGenerate()
                {
                    Microsoft.UI.Dispatching.DispatcherQueue? dispatcher = null;
                    try { dispatcher = window?.NativeWindow.DispatcherQueue; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                    CrashGuard.Run("CommandPaletteWindow.GeneratePassword", async () =>
                    {
                        var generated = await snap.GeneratePasswordAsync();
                        if (string.IsNullOrEmpty(generated) || dispatcher is null) return;
                        try
                        {
                            dispatcher.TryEnqueue(() =>
                            {
                                if (!active.Current || standbyRef.Current) return;
                                setGeneratedPreview(generated);
                                NotifyLocal(t.Get("CommandPalette.PasswordGeneratedCopied"), InfoBarSeverity.Success);
                            });
                        }
                        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                    });
                }

                void TriggerSync()
                {
                    pendingSyncRef.Current = true;
                    sawSyncingRef.Current = snap.Syncing;
                    snap.Sync();
                    NotifyLocal(t.Get("Vault.Syncing"), InfoBarSeverity.Informational);
                }

                if (mode == PaletteViewMode.Generator)
                {
                    quickCopySelectedRef.Current = null;
                    var generatorProps = (snap.CreateGeneratorProps()
                        ?? new GeneratorProps(t, CopyLocal, NotifyLocal, null, preferences.Theme, session,
                            () => hub.Current is { Unlocked: true }, session.GeneratorPolicy))
                        with { Copy = CopyLocal, Notify = NotifyLocal, ScrollPosition = null };

                    headerBar = Border(Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                        ActionGlyph(t.Get("Accounts.Back"), AppIcons.Back, GoBackToSearch)
                            .VAlign(VerticalAlignment.Center).Margin(0, 0, 8, 0).Grid(row: 0, column: 0),
                        HStack(8,
                            Glyph(AppIcons.Refresh, 16).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center),
                            BodyStrong(t.Get("Generator.Generator")).FontSize(16).VAlign(VerticalAlignment.Center))
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                        windowControls.Grid(row: 0, column: 2)))
                        .Height(TopBarHeight).Padding(12, 0, 12, 0)
                        .Set(border =>
                        {
                            border.Background = TransparentBrush;
                            CommandPaletteWindowDrag.Attach(border, appWindow);
                        });

                    bodyArea = new ComponentElement(typeof(GeneratorPage), generatorProps)
                        .WithKey($"palette-gen:{session.AccountId:N}");

                    footerBar = Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                        HStack(8,
                            Image(Logo).Width(16).Height(16).AccessibilityHidden().VAlign(VerticalAlignment.Center),
                            Caption(t.Get("Generator.Generator")).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center))
                            .HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        HStack(6,
                            FooterAction(t.Get("Accounts.Back"), ["Esc"], GoBackToSearch))
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)))
                        .Height(FooterBarHeight).Padding(14, 0, 10, 0)
                        .Background(Theme.Ref(footerSurfaceBrush))
                        .Set(border => CommandPaletteWindowDrag.Attach(border, appWindow));
                }
                else
                {
                    var canCreateLogin = !snap.Busy
                        && (session.CanWriteLegacyActions || session.CanCreatePersonalBlobItems
                            || vault.Collections.Any(folder => folder.CanAddItems));

                    var commands = new List<PaletteCommand>();
                    if (canCreateLogin)
                        commands.Add(new("new-login", t.Get("Shortcuts.NewLogin"), t.Get("Window.OpenInNewWindow"), AppIcons.Add, "Ctrl+N",
                            () => snap.OpenNewItemPopout(1)));
                    commands.Add(new("generate-copy", t.Get("CommandPalette.GenerateAndCopyPassword"), t.Get("Generator.Generator"),
                        AppIcons.Copy, null, TriggerQuickGenerate));
                    commands.Add(new("generator", t.Get("Generator.Generator"), t.Get("CommandPalette.QuickGeneratorHint"),
                        AppIcons.Refresh, "Ctrl+G", () => setMode(PaletteViewMode.Generator)));
                    if (hasCodes)
                        commands.Add(new("codes", t.Get("Settings.VerificationCodes"), t.Get("CommandPalette.QuickCodesHint"),
                            AppIcons.Timer, "@", () =>
                            {
                                setQuery("@ ");
                                setSelectedIndex(-1);
                                FocusSearchBox(moveCaretToEnd: true);
                            }));
                    if (!snap.Busy)
                        commands.Add(new("sync", t.Get("Shortcuts.SyncVault"), t.Get("Common.Vault"), AppIcons.Sync, "F5", TriggerSync));
                    commands.Add(new("lock", t.Get("Shortcuts.LockVault"), null, AppIcons.Lock, "Ctrl+L", () =>
                    {
                        snap.Lock();
                        CloseWindow();
                    }));
                    if (snap.LockAll is { } lockAll)
                        commands.Add(new("lock-all", t.Get("Accounts.LockAllVaults"), null, AppIcons.Lock, null, () =>
                        {
                            lockAll();
                            CloseWindow();
                        }));
                    foreach (var profile in preferences.Accounts)
                    {
                        if (profile.Id == account.Id) continue;
                        var targetId = profile.Id;
                        commands.Add(new($"switch:{targetId:N}", t.Format("CommandPalette.SwitchToAccount", ProfileName(profile)),
                            ServerLabel(t, profile), AppIcons.Person, null, () => snap.SelectAccount(targetId)));
                    }
                    commands.Add(new("open-main", t.Get("Tray.OpenArcwarden"), null, AppIcons.OpenExternal, null, () =>
                    {
                        snap.OpenMainWindow();
                        CloseWindow();
                    }));

                    var rows = new List<PaletteRow>(18);
                    var itemsSection = t.Get("CommandPalette.SectionItems");
                    var commandsSection = t.Get("CommandPalette.SectionCommands");
                    var settingsSection = t.Get("CommandPalette.PrefixSettings");

                    if (isCodesPrefix)
                    {
                        // Rendered via liveTotpItems below.
                    }
                    else if (isSettingsPrefix)
                    {
                        var themeLabel = preferences.Appearance switch
                        {
                            Appearance.Light => t.Get("Settings.Light"),
                            Appearance.Dark => t.Get("Settings.Dark"),
                            _ => t.Get("Common.FollowSystem"),
                        };
                        var nextAppearance = preferences.Appearance switch
                        {
                            Appearance.System => Appearance.Light,
                            Appearance.Light => Appearance.Dark,
                            _ => Appearance.System,
                        };
                        var settingEntries = new PaletteRow[]
                        {
                            new("setting:pin", settingsSection, t.Get("CommandPalette.SettingAlwaysOnTop"), t.Get("Shortcuts.AlwaysOnTop"),
                                alwaysOnTop ? AppIcons.PinOff : AppIcons.Pin, "Ctrl+Shift+T",
                                t.Get(alwaysOnTop ? "CommandPalette.StatusOn" : "CommandPalette.StatusOff"), alwaysOnTop, null,
                                () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop)),
                            new("setting:autoclose", settingsSection, t.Get("CommandPalette.SettingAutoClose"), t.Get("Settings.CommandPaletteAutoCloseHint"),
                                AppIcons.Dismiss, null,
                                t.Get(autoClose ? "CommandPalette.StatusOn" : "CommandPalette.StatusOff"), autoClose, null,
                                () => snap.SetCommandPaletteAutoClose(!autoClose)),
                            new("setting:autosync", settingsSection, t.Get("CommandPalette.SettingAutoSync"), t.Get("Settings.AutoSyncHint"),
                                AppIcons.Sync, null,
                                t.Get(preferences.AutomaticSync ? "CommandPalette.StatusOn" : "CommandPalette.StatusOff"),
                                preferences.AutomaticSync, null,
                                () => snap.SetAutomaticSync(!preferences.AutomaticSync)),
                            new("setting:theme", settingsSection, t.Get("CommandPalette.SettingTheme"), themeLabel,
                                AppIcons.Palette, null, themeLabel, false, null,
                                () => snap.SetAppearance(nextAppearance)),
                        };
                        foreach (var entry in settingEntries)
                        {
                            if (string.IsNullOrEmpty(filterText)
                                || CommandPaletteMatcher.MatchScore(filterText, entry.Title, entry.Subtitle, entry.StatusBadge) > 0)
                                rows.Add(entry);
                        }
                    }
                    else if (isCommandPrefix)
                    {
                        var matchedCommands = commands
                            .Select(cmd => (Command: cmd, Score: CommandPaletteMatcher.MatchScore(filterText, cmd.Title, cmd.Subtitle, cmd.Shortcut)))
                            .Where(entry => entry.Score > 0)
                            .OrderByDescending(entry => entry.Score)
                            .Take(12)
                            .ToArray();
                        foreach (var entry in matchedCommands)
                        {
                            var cmd = entry.Command;
                            rows.Add(new($"cmd:{cmd.Id}", commandsSection, cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null, false, null, cmd.Invoke));
                        }
                    }
                    else
                    {
                        var matchedCommands = commands
                            .Select(cmd => (Command: cmd, Score: CommandPaletteMatcher.MatchScore(filterText, cmd.Title, cmd.Subtitle, cmd.Shortcut)))
                            .Where(entry => entry.Score > 0)
                            .OrderByDescending(entry => entry.Score)
                            .Take(filterText.Length == 0 ? 7 : 5)
                            .ToArray();

                        void AddItems()
                        {
                            foreach (var item in matchedItems)
                            {
                                var subtitle = item.UserName ?? item.OrganizationName ?? ItemType(t, item.Type);
                                var targetItem = item;
                                rows.Add(new($"item:{item.Id:N}", itemsSection, item.Name, subtitle, ItemGlyph(item.Type), null, null, false, item,
                                    () => snap.OpenItemPopout(targetItem.Id, false)));
                            }
                        }
                        void AddCommands()
                        {
                            foreach (var entry in matchedCommands)
                            {
                                var cmd = entry.Command;
                                rows.Add(new($"cmd:{cmd.Id}", commandsSection, cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null, false, null, cmd.Invoke));
                            }
                        }

                        if (filterText.Length > 0) { AddItems(); AddCommands(); }
                        else { AddCommands(); AddItems(); }
                    }

                    var safeIndex = selectedIndex >= 0 && selectedIndex < rows.Count ? selectedIndex : -1;
                    var activeArray = rows.ToArray();
                    activeRowsRef.Current = activeArray;
                    selectedRef.Current = safeIndex;

                    var selectedRow = safeIndex >= 0 ? activeArray[safeIndex]
                        : (!string.IsNullOrWhiteSpace(query) && activeArray.Length > 0 ? activeArray[0] : null);
                    var selectedCopyItem = selectedRow?.Item is { RequiresMasterPassword: false, CanCopyPassword: true } ci ? ci : null;
                    quickCopySelectedRef.Current = selectedCopyItem is null ? null : () => CopyItemPassword(selectedCopyItem);

                    if (rowElementsRef.Current.Count > activeArray.Length)
                    {
                        var liveKeys = activeArray.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
                        foreach (var stale in rowElementsRef.Current.Keys.Where(k => !liveKeys.Contains(k)).ToArray())
                            rowElementsRef.Current.Remove(stale);
                    }

                    void ScrollSelectionIntoView(int targetIndex)
                    {
                        if (targetIndex < 0 || targetIndex >= activeRowsRef.Current.Length) return;
                        var key = activeRowsRef.Current[targetIndex].Key;
                        if (rowElementsRef.Current.TryGetValue(key, out var element))
                            element.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = true });
                    }

                    var searchBox = TextBox(query, value =>
                    {
                        setQuery(value);
                        setSelectedIndex(-1);
                    }, t.Get("CommandPalette.Placeholder"))
                        .FontSize(17)
                        .BorderThickness(0)
                        .VAlign(VerticalAlignment.Center)
                        .HAlign(HorizontalAlignment.Stretch)
                        .AutomationName(t.Get("CommandPalette.Title"))
                        .Ref(inputRef)
                        .Set(box =>
                        {
                            box.Background = TransparentBrush;
                            box.Padding = new Thickness(0, 8, 8, 8);
                            box.Resources["TextControlBackground"] = TransparentBrush;
                            box.Resources["TextControlBackgroundPointerOver"] = TransparentBrush;
                            box.Resources["TextControlBackgroundFocused"] = TransparentBrush;
                            box.Resources["TextControlBorderBrush"] = TransparentBrush;
                            box.Resources["TextControlBorderBrushPointerOver"] = TransparentBrush;
                            box.Resources["TextControlBorderBrushFocused"] = TransparentBrush;
                            box.Resources["TextControlElevationBorderBrush"] = TransparentBrush;
                            box.Resources["TextControlElevationBorderBrushFocused"] = TransparentBrush;
                            box.Resources["TextControlBorderThemeThickness"] = new Thickness(0);
                            box.Resources["TextControlBorderThemeThicknessFocused"] = new Thickness(0);
                        })
                        .OnMountAdd(el =>
                        {
                            if (el is not TextBox box) return;
                            box.PreviewKeyDown += (_, args) =>
                            {
                                var list = activeRowsRef.Current;
                                switch (args.Key)
                                {
                                    case VirtualKey.Down when list.Length > 0:
                                        args.Handled = true;
                                        var nextDown = selectedRef.Current < 0 ? 0 : (selectedRef.Current + 1) % list.Length;
                                        setSelectedIndex(nextDown);
                                        ScrollSelectionIntoView(nextDown);
                                        break;
                                    case VirtualKey.Up when list.Length > 0:
                                        args.Handled = true;
                                        var nextUp = selectedRef.Current < 0 ? list.Length - 1 : (selectedRef.Current - 1 + list.Length) % list.Length;
                                        setSelectedIndex(nextUp);
                                        ScrollSelectionIntoView(nextUp);
                                        break;
                                    case VirtualKey.Enter when list.Length > 0:
                                        if (selectedRef.Current >= 0 && selectedRef.Current < list.Length)
                                        {
                                            args.Handled = true;
                                            list[selectedRef.Current].Invoke();
                                        }
                                        else if (!string.IsNullOrWhiteSpace(queryRef.Current))
                                        {
                                            args.Handled = true;
                                            list[0].Invoke();
                                        }
                                        break;
                                    case VirtualKey.C when quickCopySelectedRef.Current is { } copySelected
                                        && box.SelectionLength == 0
                                        && Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control)
                                            .HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down):
                                        args.Handled = true;
                                        copySelected();
                                        break;
                                    case VirtualKey.Escape:
                                        args.Handled = true;
                                        handleEscapeRef.Current();
                                        break;
                                }
                            };
                        });

                    Element leadingControl = hasPrefix
                        ? ActionGlyph(t.Get("Accounts.Back"), AppIcons.Back, ClearQuery)
                            .VAlign(VerticalAlignment.Center).Margin(0, 0, 8, 0)
                        : Border(Glyph(AppIcons.Search, 16)
                            .Foreground(Theme.SecondaryText)
                            .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
                            .Width(32).Height(32).Margin(0, 0, 8, 0).VAlign(VerticalAlignment.Center);

                    headerBar = Border(Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                        leadingControl.Grid(row: 0, column: 0),
                        searchBox.Grid(row: 0, column: 1),
                        windowControls.Grid(row: 0, column: 2)))
                        .Height(TopBarHeight).Padding(12, 0, 12, 0)
                        .Set(border =>
                        {
                            border.Background = TransparentBrush;
                            CommandPaletteWindowDrag.Attach(border, appWindow);
                        });

                    Element RenderRow(PaletteRow row, int index)
                    {
                        var isSelected = index == safeIndex;
                        Element indicator = Border(null)
                            .Width(3).Height(18).CornerRadius(1.5)
                            .Opacity(isSelected ? 1 : 0)
                            .VAlign(VerticalAlignment.Center).Margin(0, 0, 8, 0).Grid(row: 0, column: 0);
                        if (isSelected) indicator = ((BorderElement)indicator).Background(Theme.Ref("AccentFillColorDefaultBrush"));

                        var iconTile = Border(
                            Glyph(row.Glyph, 15)
                                .Foreground(Theme.Ref(isSelected ? "AccentTextFillColorPrimaryBrush" : "TextFillColorPrimaryBrush"))
                                .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
                            .Width(32).Height(32).CornerRadius(6)
                            .Background(Theme.Ref("ControlFillColorDefaultBrush"))
                            .WithBorder(Theme.Ref("ControlStrokeColorDefaultBrush"))
                            .VAlign(VerticalAlignment.Center).Margin(0, 0, 12, 0).Grid(row: 0, column: 1);

                        Element? trailingButtons = null;
                        Element? rightTag = null;
                        if (row.Item is { } vaultItem)
                        {
                            trailingButtons = HStack(2,
                                !vaultItem.RequiresMasterPassword && vaultItem.UserName is { Length: > 0 } user
                                    ? ActionGlyph(t.Get("Vault.CopyUsername"), AppIcons.Person, () => CopyLocal(user))
                                    : null,
                                !vaultItem.RequiresMasterPassword && vaultItem.CanCopyPassword
                                    ? ActionGlyph(t.Get("Vault.CopyPassword"), AppIcons.Key, () => CopyItemPassword(vaultItem))
                                    : null,
                                !vaultItem.RequiresMasterPassword && vaultItem.HasTotp
                                    ? ActionGlyph(t.Get("Vault.CopyVerificationCode"), AppIcons.Timer, () => CopyTotp(vaultItem))
                                    : null)
                                .VAlign(VerticalAlignment.Center);
                        }
                        else if (!string.IsNullOrEmpty(row.StatusBadge))
                        {
                            var pill = Button(
                                Caption(row.StatusBadge)
                                    .FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                                    .VAlign(VerticalAlignment.Center),
                                null)
                                .Height(24).Padding(10, 0).CornerRadius(6)
                                .AutomationName(row.StatusBadge)
                                .IsHitTestVisible(false)
                                .IsTabStop(false)
                                .WithKey($"status:{row.Key}:{row.StatusAccent}");
                            rightTag = (row.StatusAccent ? pill.AccentButton() : pill)
                                .VAlign(VerticalAlignment.Center);
                        }
                        else if (!string.IsNullOrEmpty(row.Shortcut))
                        {
                            var parts = row.Shortcut.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                            rightTag = HStack(4, parts.Select(part => CompactKeycap(part).WithKey(part)).ToArray())
                                .VAlign(VerticalAlignment.Center);
                        }

                        var labelStack = VStack(1,
                            BodyStrong(row.Title).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis),
                            string.IsNullOrEmpty(row.Subtitle) ? null
                                : Caption(row.Subtitle).Foreground(Theme.SecondaryText)
                                    .TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis));

                        var mainButton = RowLabel(Button(
                            Grid(columns: [GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                                indicator,
                                iconTile,
                                labelStack.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2),
                                rightTag?.Margin(10, 0, 2, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 3)),
                            row.Invoke)
                            .CornerRadius(6).Padding(6, 0).BorderThickness(0)
                            .HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Stretch)
                            .HorizontalContentAlignment(HorizontalAlignment.Stretch)
                            .VerticalContentAlignment(VerticalAlignment.Center)
                            .AutomationName(string.IsNullOrEmpty(row.Subtitle) ? row.Title : $"{row.Title} · {row.Subtitle}"))
                            .Grid(row: 0, column: 0);

                        var rowGrid = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                            mainButton,
                            trailingButtons?.Margin(4, 0, 6, 0).Grid(row: 0, column: 1));

                        return HighlightVaultRow(
                            Border(rowGrid)
                                .Height(PaletteRowHeight)
                                .CornerRadius(6)
                                .Set(border => rowElementsRef.Current[row.Key] = border),
                            isSelected)
                            .WithKey(row.Key);
                    }

                    static Element SectionHeading(string title, bool first) => Caption(title)
                        .FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                        .Foreground(Theme.SecondaryText)
                        .Margin(12, first ? 6 : 12, 12, 4)
                        .WithKey($"section:{title}");

                    Element? generatedBanner = generatedPreview is null ? null : Surface(
                        Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                            VStack(2,
                                Caption(t.Get("CommandPalette.PasswordGeneratedCopied")).Foreground(Theme.SecondaryText),
                                new XamlHostElement(() => new ColoredPasswordView(),
                                    control => ((ColoredPasswordView)control).Update(generatedPreview, t.Get("Generator.GeneratedValue"))))
                                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                            HStack(2,
                                ActionGlyph(t.Get("Generator.Regenerate"), AppIcons.Refresh, TriggerQuickGenerate),
                                ActionGlyph(t.Get("Common.Copy"), AppIcons.Copy, () => CopyLocal(generatedPreview)),
                                ActionGlyph(t.Get("Common.Close"), AppIcons.Dismiss, () => setGeneratedPreview(null)))
                                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 }, 10)
                        .Margin(10, 8, 10, 2);

                    Element listArea;
                    if (isCodesPrefix && liveTotpItems is not null)
                    {
                        if (liveTotpItems.Length == 0)
                        {
                            listArea = EmptyState(AppIcons.Timer, t.Get("VerificationCodes.EmptyTitle"), t.Get("VerificationCodes.Empty"))
                                .VAlign(VerticalAlignment.Center).Padding(16);
                        }
                        else
                        {
                            var codeElements = new List<Element>(liveTotpItems.Length + 1)
                            {
                                SectionHeading(t.Get("Settings.VerificationCodes"), first: true),
                            };
                            foreach (var item in liveTotpItems)
                            {
                                codeElements.Add(VerificationCodeCard(t, session, item, CopyLocal, account,
                                    open: () => snap.OpenItemPopout(item.Id, false)).WithKey($"totp:{item.Id:N}"));
                            }
                            listArea = FadeScrollList(VStack(4, codeElements.ToArray())
                                .Padding(8, 2, 12, 8)).WithKey("palette-codes-scroll");
                        }
                    }
                    else if (rows.Count == 0)
                    {
                        listArea = VStack(6,
                            Glyph(AppIcons.Search, 22).Foreground(Theme.SecondaryText).HAlign(HorizontalAlignment.Center),
                            Description(t.Get("CommandPalette.NoResults")).HAlign(HorizontalAlignment.Center))
                            .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center).Padding(24);
                    }
                    else
                    {
                        var grouped = new List<Element>(rows.Count + 4);
                        string? lastSection = null;
                        for (var i = 0; i < rows.Count; i++)
                        {
                            var row = rows[i];
                            if (!string.Equals(lastSection, row.Section, StringComparison.Ordinal))
                            {
                                grouped.Add(SectionHeading(row.Section, first: lastSection is null));
                                lastSection = row.Section;
                            }
                            grouped.Add(RenderRow(row, i));
                        }
                        listArea = FadeScrollList(VStack(2, grouped.ToArray())
                            .Padding(8, 2, 12, 8)).WithKey("palette-rows-scroll");
                    }

                    bodyArea = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                        generatedBanner?.Grid(row: 0, column: 0),
                        listArea.Grid(row: 1, column: 0));

                    Element FooterModePill(string symbol, string label, bool isActive)
                    {
                        var content = HStack(4,
                            Caption(symbol).FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                                .Foreground(Theme.Ref(isActive ? "TextOnAccentFillColorPrimaryBrush" : "AccentTextFillColorPrimaryBrush")),
                            Caption(label)
                                .Foreground(Theme.Ref(isActive ? "TextOnAccentFillColorPrimaryBrush" : "TextFillColorSecondaryBrush")));
                        var btn = Button(content, () => TogglePrefix(symbol))
                            .Height(26).Padding(8, 0).CornerRadius(5)
                            .AutomationName($"{symbol} {label}")
                            .WithKey($"fprefix:{symbol}:{(isActive ? "on" : "off")}");
                        return isActive ? btn.AccentButton() : btn.SubtleButton();
                    }

                    var primaryLabel = selectedRow?.Item is not null
                        ? t.Get("CommandPalette.ActionOpen")
                        : t.Get("CommandPalette.ActionRun");
                    Action? primaryInvoke = selectedRow is not null ? selectedRow.Invoke : null;

                    var rightFooter = new List<Element>(5);
                    if (selectedCopyItem is not null)
                    {
                        rightFooter.Add(FooterAction(t.Get("Vault.CopyPassword"), ["Ctrl", "C"], () => CopyItemPassword(selectedCopyItem))
                            .WithKey("footer-copy-pwd"));
                        rightFooter.Add(FooterDivider().WithKey("footer-div-copy"));
                    }
                    rightFooter.Add(FooterAction(primaryLabel, ["Return"], primaryInvoke, enabled: primaryInvoke is not null)
                        .WithKey("footer-primary"));
                    rightFooter.Add(FooterDivider().WithKey("footer-div-close"));
                    rightFooter.Add(FooterAction(hasPrefix ? t.Get("Accounts.Back") : t.Get("Common.Close"), ["Esc"], HandleEscape)
                        .WithKey("footer-esc"));

                    footerBar = Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Star()],
                        HStack(4,
                            Border(Image(Logo).Width(16).Height(16).AccessibilityHidden().VAlign(VerticalAlignment.Center))
                                .Padding(0, 0, 4, 0).VAlign(VerticalAlignment.Center),
                            FooterDivider(),
                            FooterModePill(">", t.Get("CommandPalette.PrefixCommands"), isCommandPrefix),
                            hasCodes ? FooterModePill("@", t.Get("CommandPalette.PrefixCodes"), isCodesPrefix) : null,
                            FooterModePill("/", t.Get("CommandPalette.PrefixSettings"), isSettingsPrefix))
                            .HAlign(HorizontalAlignment.Left).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        HStack(4, rightFooter.ToArray()).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)))
                        .Height(FooterBarHeight).Padding(12, 0, 8, 0)
                        .Background(Theme.Ref(footerSurfaceBrush))
                        .Set(border => CommandPaletteWindowDrag.Attach(border, appWindow));
                }
            }

            var shell = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto, GridSize.Auto],
                headerBar.Grid(row: 0, column: 0).WithKey("palette-header"),
                Hairline().Grid(row: 1, column: 0).WithKey("palette-top-divider"),
                bodyArea.Grid(row: 2, column: 0).WithKey("palette-body"),
                Hairline().Grid(row: 3, column: 0).WithKey("palette-bottom-divider"),
                footerBar.Grid(row: 4, column: 0).WithKey("palette-footer"));

            var paletteContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                shell.Grid(row: 0, column: 0),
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
                    .Margin(12, 12, 12, FooterBarHeight + 10).Grid(row: 0, column: 0).WithKey($"palette-notice:{notice.Value.Id}"));

            var unlockedNow = snap.Unlocked && snap.Session is { IsUnlocked: true } && resolvedVault is not null;
            var canNewLogin = unlockedNow && !snap.Busy
                && (snap.Session!.CanWriteLegacyActions || snap.Session.CanCreatePersonalBlobItems
                    || resolvedVault!.Collections.Any(folder => folder.CanAddItems));

            var root = Border(ZoomViewport(paletteContent, preferences.ZoomPercent / 100d).WithKey("palette-content"))
                .RequestedTheme(preferences.Theme)
                .Set(control => DesktopAccelerators.Update(control,
                [
                    new(VirtualKey.Escape, HandleEscape, Control: false),
                    new(VirtualKey.W, CloseWindow),
                    new(VirtualKey.T, () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop), Shift: true),
                    new(VirtualKey.N, () => snap.OpenNewItemPopout(1), Enabled: canNewLogin),
                    new(VirtualKey.G, () => setMode(PaletteViewMode.Generator), Enabled: unlockedNow && mode != PaletteViewMode.Generator),
                    new(VirtualKey.F5, () =>
                    {
                        pendingSyncRef.Current = true;
                        sawSyncingRef.Current = snap.Syncing;
                        snap.Sync();
                        NotifyLocal(t.Get("Vault.Syncing"), InfoBarSeverity.Informational);
                    }, Control: false, Enabled: unlockedNow && !snap.Busy),
                    new(VirtualKey.L, () => { snap.Lock(); CloseWindow(); }, Enabled: unlockedNow),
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

    private sealed record PaletteCommand(string Id, string Title, string? Subtitle, string Glyph, string? Shortcut, Action Invoke);
}

internal static partial class CommandPaletteWindowDrag
{
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<UIElement, DragState> States = new();

    public static void Attach(UIElement element, AppWindow? appWindow)
    {
        if (appWindow is null) return;
        if (States.TryGetValue(element, out var existing))
        {
            existing.AppWindow = appWindow;
            return;
        }
        var state = new DragState { AppWindow = appWindow };
        States.Add(element, state);

        element.PointerPressed += (_, args) =>
        {
            try
            {
                var point = args.GetCurrentPoint(element);
                if (!point.Properties.IsLeftButtonPressed
                    && args.Pointer.PointerDeviceType != Microsoft.UI.Input.PointerDeviceType.Touch)
                    return;
                if (!GetCursorPos(out var cursor)) return;
                if (!element.CapturePointer(args.Pointer)) return;
                state.Dragging = true;
                state.PointerId = args.Pointer.PointerId;
                state.StartCursor = cursor;
                state.StartWindow = state.AppWindow.Position;
                args.Handled = true;
            }
            catch (Exception error)
            {
                state.Dragging = false;
                CrashGuard.Record(error, "CommandPaletteWindowDrag.Pressed");
            }
        };

        element.PointerMoved += (_, args) =>
        {
            if (!state.Dragging || args.Pointer.PointerId != state.PointerId) return;
            try
            {
                var point = args.GetCurrentPoint(element);
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse
                    && !point.Properties.IsLeftButtonPressed)
                {
                    EndDrag(element, state, args.Pointer);
                    return;
                }
                if (!GetCursorPos(out var cursor)) return;
                var nextX = state.StartWindow.X + (cursor.X - state.StartCursor.X);
                var nextY = state.StartWindow.Y + (cursor.Y - state.StartCursor.Y);
                state.AppWindow.Move(new Windows.Graphics.PointInt32(nextX, nextY));
                args.Handled = true;
            }
            catch (Exception error)
            {
                state.Dragging = false;
                CrashGuard.Record(error, "CommandPaletteWindowDrag.Moved");
            }
        };

        element.PointerReleased += (_, args) =>
        {
            if (!state.Dragging || args.Pointer.PointerId != state.PointerId) return;
            EndDrag(element, state, args.Pointer);
            args.Handled = true;
        };

        element.PointerCanceled += (_, args) =>
        {
            if (state.Dragging && args.Pointer.PointerId == state.PointerId)
                EndDrag(element, state, args.Pointer);
        };

        element.PointerCaptureLost += (_, _) => state.Dragging = false;
    }

    private static void EndDrag(UIElement element, DragState state, Microsoft.UI.Xaml.Input.Pointer pointer)
    {
        state.Dragging = false;
        try { element.ReleasePointerCapture(pointer); }
        catch (Exception error) when (error is InvalidOperationException or COMException) { }
    }

    private sealed class DragState
    {
        public required AppWindow AppWindow;
        public bool Dragging;
        public uint PointerId;
        public ScreenPoint StartCursor;
        public Windows.Graphics.PointInt32 StartWindow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ScreenPoint
    {
        public int X;
        public int Y;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out ScreenPoint point);
}
