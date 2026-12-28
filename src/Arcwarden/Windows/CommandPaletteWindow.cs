using System.Diagnostics;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private enum PaletteViewMode { Search, Generator }

    private sealed class CommandPaletteWindow(AuxWindowHub hub, int initialWidth, int initialHeight) : Component
    {
        private const double PaletteRowHeight = 52;

        private sealed record PaletteRow(
            string Key,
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
            var rowElementsRef = UseRef<Dictionary<string, FrameworkElement>>(new());
            var lastEpoch = UseRef<int?>(null);
            var alwaysOnTopRef = UseRef(false);
            var autoCloseRef = UseRef(true);
            var pendingSyncRef = UseRef(false);
            var sawSyncingRef = UseRef(false);
            var openedAtTickRef = UseRef(Stopwatch.GetTimestamp());
            var active = UseRef(true);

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
                    catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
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
                catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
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
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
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
                                    window.Show();
                                    ForegroundWindowHelper.ForceActivate(window.NativeWindow, alwaysOnTopRef.Current);
                                    FocusSearchBox();
                                }
                            }
                            else
                            {
                                CloseWindow();
                            }
                        });
                    }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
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
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
                };
            }, window ?? (object)"no-window");

            UseEffect(() =>
            {
                if (window is null) return;
                if (standby)
                {
                    try { window.NativeWindow.SystemBackdrop = null; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
                    return;
                }
                if (!showRequested.Current) return;
                window.NativeWindow.DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
                {
                    if (!active.Current || standbyRef.Current || !showRequested.Current) return;
                    showRequested.Current = false;
                    openedAtTickRef.Current = Stopwatch.GetTimestamp();
                    window.Show();
                    ForegroundWindowHelper.ForceActivate(window.NativeWindow, alwaysOnTopRef.Current);
                    FocusSearchBox();
                });
            }, window ?? (object)"no-window", standby);

            UseEffect(() =>
            {
                if (window is null) return () => { };
                return AttachWindowSizeMemory(window, 440, 380, initialWidth, initialHeight,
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
                return () => window.NativeWindow.Activated -= OnActivated;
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
            var filterText = (isCommandPrefix || isCodesPrefix || isSettingsPrefix)
                ? trimmedStart[1..].Trim()
                : query.Trim();

            var hasCodes = UseMemo(() =>
                resolvedVault?.Items.Any(item => item.HasTotp && !item.IsDeleted) == true,
                resolvedVault ?? (object)"no-vault");

            var matchedItems = UseMemo(() =>
                resolvedVault is null || isCommandPrefix || isCodesPrefix || isSettingsPrefix
                    ? []
                    : CommandPaletteMatcher.RankVaultItems(resolvedVault.Items, filterText, maxResults: filterText.Length == 0 ? 6 : 12),
                resolvedVault ?? (object)"no-vault", filterText, isCommandPrefix, isCodesPrefix, isSettingsPrefix);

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
                if (window?.AppWindow.Presenter is OverlappedPresenter presenter)
                {
                    presenter.IsAlwaysOnTop = alwaysOnTop;
                    presenter.IsMinimizable = false;
                    presenter.IsMaximizable = false;
                }
            }, alwaysOnTop, window ?? (object)"no-window");

            var appearance = snap?.Preferences.Appearance ?? Appearance.System;
            UseEffect(() =>
            {
                if (window is null || !AppWindowTitleBar.IsCustomizationSupported()) return;
                var dark = appearance == Appearance.Dark
                    || (appearance == Appearance.System && Application.Current.RequestedTheme == ApplicationTheme.Dark);
                window.AppWindow.TitleBar.PreferredTheme = dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
            }, window ?? (object)"no-window", appearance);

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

            void HandleEscape()
            {
                if (mode != PaletteViewMode.Search) GoBackToSearch();
                else CloseWindow();
            }

            void TogglePrefix(string prefix)
            {
                var trimmedStart = query.TrimStart();
                if (trimmedStart.StartsWith(prefix, StringComparison.Ordinal))
                    setQuery("");
                else
                    setQuery($"{prefix} ");
                setSelectedIndex(-1);
                FocusSearchBox(moveCaretToEnd: true);
            }

            var pinButton = PinWindowButton(t, alwaysOnTop, () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop));

            var titleBar = TitleBar(t.Get("CommandPalette.Title")).NoIcon().Tall().AutoRefreshDragRegions()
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

            Element mainContent;
            if (!snap.Unlocked || snap.Session is not { IsUnlocked: true } session || snap.Account is not { } account)
            {
                var subtitle = snap.Account is { } lockedAccount
                    ? $"{ProfileName(lockedAccount)} · {ServerLabel(t, lockedAccount)}"
                    : t.Get("CommandPalette.LockedHint");
                mainContent = VStack(14,
                    EmptyState("\uE72E", t.Get("CommandPalette.LockedTitle"), subtitle),
                    IconButton(t.Get("Unlock.UnlockVault"), "\uE785", () =>
                    {
                        snap.OpenMainWindow();
                        CloseWindow();
                    }).AccentButton().HAlign(HorizontalAlignment.Left))
                    .VAlign(VerticalAlignment.Center).Padding(18);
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
                    CrashGuard.Run("CommandPaletteWindow.GeneratePassword", async () =>
                    {
                        var generated = await snap.GeneratePasswordAsync();
                        if (string.IsNullOrEmpty(generated)) return;
                        window?.NativeWindow.DispatcherQueue.TryEnqueue(() =>
                        {
                            setGeneratedPreview(generated);
                            NotifyLocal(t.Get("CommandPalette.PasswordGeneratedCopied"), InfoBarSeverity.Success);
                        });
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
                    var generatorProps = (snap.CreateGeneratorProps()
                        ?? new GeneratorProps(t, CopyLocal, NotifyLocal, null, preferences.Theme, session,
                            () => hub.Current is { Unlocked: true }, session.GeneratorPolicy))
                        with { Copy = CopyLocal, Notify = NotifyLocal, ScrollPosition = null };

                    var subHeader = Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                        ActionGlyph(t.Get("Accounts.Back"), "\uE72B", GoBackToSearch).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        BodyStrong(t.Get("Generator.Generator")).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 };

                    mainContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                        subHeader.Margin(14, 4, 14, 4).Grid(row: 0, column: 0),
                        new ComponentElement(typeof(GeneratorPage), generatorProps)
                            .WithKey($"palette-gen:{session.AccountId:N}").Grid(row: 1, column: 0));
                }
                else
                {
                    var canCreateLogin = !snap.Busy
                        && (session.CanWriteLegacyActions || session.CanCreatePersonalBlobItems
                            || vault.Collections.Any(folder => folder.CanAddItems));

                    var commands = new List<PaletteCommand>();
                    if (canCreateLogin)
                        commands.Add(new("new-login", t.Get("Shortcuts.NewLogin"), t.Get("Window.OpenInNewWindow"), "\uE710", "Ctrl+N",
                            () => snap.OpenNewItemPopout(1)));
                    commands.Add(new("generate-copy", t.Get("CommandPalette.GenerateAndCopyPassword"), t.Get("Generator.Generator"),
                        "\uE8C8", null, TriggerQuickGenerate));
                    commands.Add(new("generator", t.Get("Generator.Generator"), t.Get("CommandPalette.QuickGeneratorHint"),
                        "\uE72C", "Ctrl+G", () => setMode(PaletteViewMode.Generator)));
                    if (hasCodes)
                        commands.Add(new("codes", t.Get("Settings.VerificationCodes"), t.Get("CommandPalette.QuickCodesHint"),
                            "\uE916", "@", () =>
                            {
                                setQuery("@ ");
                                setSelectedIndex(-1);
                                FocusSearchBox(moveCaretToEnd: true);
                            }));
                    if (!snap.Busy)
                        commands.Add(new("sync", t.Get("Shortcuts.SyncVault"), t.Get("Common.Vault"), "\uE895", "F5", TriggerSync));
                    commands.Add(new("lock", t.Get("Shortcuts.LockVault"), null, "\uE72E", "Ctrl+L", () =>
                    {
                        snap.Lock();
                        CloseWindow();
                    }));
                    if (snap.LockAll is { } lockAll)
                        commands.Add(new("lock-all", t.Get("Accounts.LockAllVaults"), null, "\uE72E", null, () =>
                        {
                            lockAll();
                            CloseWindow();
                        }));
                    foreach (var profile in preferences.Accounts)
                    {
                        if (profile.Id == account.Id) continue;
                        var targetId = profile.Id;
                        commands.Add(new($"switch:{targetId:N}", t.Format("CommandPalette.SwitchToAccount", ProfileName(profile)),
                            ServerLabel(t, profile), "\uE77B", null, () => snap.SelectAccount(targetId)));
                    }
                    commands.Add(new("open-main", t.Get("Tray.OpenArcwarden"), null, "\uE8A7", null, () =>
                    {
                        snap.OpenMainWindow();
                        CloseWindow();
                    }));

                    var rows = new List<PaletteRow>(18);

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
                            new("setting:pin", t.Get("CommandPalette.SettingAlwaysOnTop"), t.Get("Shortcuts.AlwaysOnTop"),
                                alwaysOnTop ? "\uE77A" : "\uE718", "Ctrl+Shift+T",
                                t.Get(alwaysOnTop ? "CommandPalette.StatusOn" : "CommandPalette.StatusOff"), alwaysOnTop, null,
                                () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop)),
                            new("setting:autoclose", t.Get("CommandPalette.SettingAutoClose"), t.Get("Settings.CommandPaletteAutoCloseHint"),
                                "\uE8BB", null,
                                t.Get(autoClose ? "CommandPalette.StatusOn" : "CommandPalette.StatusOff"), autoClose, null,
                                () => snap.SetCommandPaletteAutoClose(!autoClose)),
                            new("setting:autosync", t.Get("CommandPalette.SettingAutoSync"), t.Get("Settings.AutoSyncHint"),
                                "\uE895", null,
                                t.Get(preferences.AutomaticSync ? "CommandPalette.StatusOn" : "CommandPalette.StatusOff"),
                                preferences.AutomaticSync, null,
                                () => snap.SetAutomaticSync(!preferences.AutomaticSync)),
                            new("setting:theme", t.Get("CommandPalette.SettingTheme"), themeLabel,
                                "\uE790", null, themeLabel, false, null,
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
                            rows.Add(new($"cmd:{cmd.Id}", cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null, false, null, cmd.Invoke));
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
                                rows.Add(new($"item:{item.Id:N}", item.Name, subtitle, ItemGlyph(item.Type), null, null, false, item,
                                    () => snap.OpenItemPopout(targetItem.Id, false)));
                            }
                        }
                        void AddCommands()
                        {
                            foreach (var entry in matchedCommands)
                            {
                                var cmd = entry.Command;
                                rows.Add(new($"cmd:{cmd.Id}", cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null, false, null, cmd.Invoke));
                            }
                        }

                        if (filterText.Length > 0) { AddItems(); AddCommands(); }
                        else { AddCommands(); AddItems(); }
                    }

                    var safeIndex = selectedIndex >= 0 && selectedIndex < rows.Count ? selectedIndex : -1;
                    var activeArray = rows.ToArray();
                    activeRowsRef.Current = activeArray;
                    selectedRef.Current = safeIndex;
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
                        .CornerRadius(Radius)
                        .AutomationName(t.Get("CommandPalette.Title"))
                        .Ref(inputRef)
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
                                    case VirtualKey.Escape:
                                        args.Handled = true;
                                        CloseWindow();
                                        break;
                                }
                            };
                        });

                    Element PrefixChip(string symbol, string label, bool active)
                    {
                        var text = HStack(5,
                            Caption(symbol).FontWeight(Microsoft.UI.Text.FontWeights.SemiBold)
                                .Foreground(Theme.Ref(active ? "TextOnAccentFillColorPrimaryBrush" : "AccentTextFillColorPrimaryBrush")),
                            Caption(label)
                                .Foreground(Theme.Ref(active ? "TextOnAccentFillColorPrimaryBrush" : "TextFillColorSecondaryBrush")));
                        var btn = Button(text, () => TogglePrefix(symbol))
                            .Padding(9, 3).CornerRadius(6)
                            .AutomationName($"{symbol} {label}")
                            .WithKey($"prefix:{symbol}:{(active ? "on" : "off")}");
                        return active ? btn.AccentButton() : btn.SubtleButton();
                    }

                    var prefixBar = HStack(6,
                        PrefixChip(">", t.Get("CommandPalette.PrefixCommands"), isCommandPrefix),
                        hasCodes ? PrefixChip("@", t.Get("CommandPalette.PrefixCodes"), isCodesPrefix) : null,
                        PrefixChip("/", t.Get("CommandPalette.PrefixSettings"), isSettingsPrefix));

                    Element RenderRow(PaletteRow row, int index)
                    {
                        var active = index == safeIndex;
                        Element indicator = Border(null)
                            .Width(3).Height(18).CornerRadius(1.5)
                            .Opacity(active ? 1 : 0)
                            .VAlign(VerticalAlignment.Center).Margin(0, 0, 8, 0).Grid(row: 0, column: 0);
                        if (active) indicator = ((BorderElement)indicator).Background(Theme.Ref("AccentFillColorDefaultBrush"));

                        Element? trailingButtons = null;
                        Element? rightTag = null;
                        if (row.Item is { } vaultItem)
                        {
                            trailingButtons = HStack(2,
                                !vaultItem.RequiresMasterPassword && vaultItem.UserName is { Length: > 0 } user
                                    ? ActionGlyph(t.Get("Vault.CopyUsername"), "\uE77B", () => CopyLocal(user))
                                    : null,
                                !vaultItem.RequiresMasterPassword && vaultItem.CanCopyPassword
                                    ? ActionGlyph(t.Get("Vault.CopyPassword"), "\uE192", () => CopyItemPassword(vaultItem))
                                    : null,
                                !vaultItem.RequiresMasterPassword && vaultItem.HasTotp
                                    ? ActionGlyph(t.Get("Vault.CopyVerificationCode"), "\uE916", () => CopyTotp(vaultItem))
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
                            rightTag = HStack(4, parts.Select(part => KeycapBadge(part, accent: false).WithKey(part)).ToArray())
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
                                Glyph(row.Glyph, 16).VAlign(VerticalAlignment.Center).Margin(0, 0, 10, 0).Grid(row: 0, column: 1),
                                labelStack.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2),
                                rightTag?.Margin(10, 0, 2, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 3)),
                            row.Invoke)
                            .CornerRadius(Radius).Padding(8, 0).BorderThickness(0)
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
                                .CornerRadius(Radius)
                                .Set(border => rowElementsRef.Current[row.Key] = border),
                            active)
                            .WithKey(row.Key);
                    }

                    Element? generatedBanner = generatedPreview is null ? null : Surface(
                        Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                            VStack(2,
                                Caption(t.Get("CommandPalette.PasswordGeneratedCopied")).Foreground(Theme.SecondaryText),
                                new XamlHostElement(() => new ColoredPasswordView(),
                                    control => ((ColoredPasswordView)control).Update(generatedPreview, t.Get("Generator.GeneratedValue"))))
                                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                            HStack(2,
                                ActionGlyph(t.Get("Generator.Regenerate"), "\uE72C", TriggerQuickGenerate),
                                ActionGlyph(t.Get("Common.Copy"), "\uE8C8", () => CopyLocal(generatedPreview)),
                                ActionGlyph(t.Get("Common.Close"), "\uE711", () => setGeneratedPreview(null)))
                                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 }, 10);

                    Element listArea;
                    if (isCodesPrefix && liveTotpItems is not null)
                    {
                        listArea = liveTotpItems.Length == 0
                            ? EmptyState("\uE916", t.Get("VerificationCodes.EmptyTitle"), t.Get("VerificationCodes.Empty")).VAlign(VerticalAlignment.Top)
                            : FadeScrollList(VStack(4, liveTotpItems.Select(item =>
                                VerificationCodeCard(t, session, item, CopyLocal, account,
                                    open: () => snap.OpenItemPopout(item.Id, false)).WithKey($"totp:{item.Id:N}")).ToArray())
                                .Padding(0, 0, 8, 0)).WithKey("palette-codes-scroll");
                    }
                    else
                    {
                        listArea = rows.Count == 0
                            ? Surface(Description(t.Get("CommandPalette.NoResults")).HAlign(HorizontalAlignment.Center), 16)
                            : FadeScrollList(VStack(3, rows.Select(RenderRow).ToArray())
                                .Padding(0, 0, 8, 0)).WithKey("palette-rows-scroll");
                    }

                    mainContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto],
                        searchBox.Grid(row: 0, column: 0),
                        prefixBar.Margin(0, 6, 0, 0).Grid(row: 1, column: 0),
                        generatedBanner?.Margin(0, 8, 0, 0).Grid(row: 2, column: 0),
                        listArea.Margin(0, 8, 0, 8).Grid(row: 3, column: 0),
                        Caption(t.Get("CommandPalette.FooterHintPrefixes")).Foreground(Theme.SecondaryText).Grid(row: 4, column: 0))
                        .Padding(14, 4, 14, 12);
                }
            }

            var paletteContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                mainContent.Grid(row: 0, column: 0).WithKey("palette-body"),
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
                    .Margin(14).Grid(row: 0, column: 0).WithKey($"palette-notice:{notice.Value.Id}"));

            var unlockedNow = snap.Unlocked && snap.Session is { IsUnlocked: true } unlockedSession && resolvedVault is not null;
            var canNewLogin = unlockedNow && !snap.Busy
                && (snap.Session!.CanWriteLegacyActions || snap.Session.CanCreatePersonalBlobItems
                    || resolvedVault!.Collections.Any(folder => folder.CanAddItems));

            var root = Border(Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                titleBar.Grid(row: 0, column: 0).WithKey("palette-titlebar"),
                ZoomViewport(paletteContent, preferences.ZoomPercent / 100d)
                    .Grid(row: 1, column: 0).WithKey("palette-content")))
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
