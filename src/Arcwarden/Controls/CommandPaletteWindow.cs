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
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private enum PaletteViewMode { Search, ItemDetail, Generator, Codes }

    private sealed class CommandPaletteWindow(AuxWindowHub hub) : Component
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
            var window = UseWindow();
            var (_, setTick) = UseState(0);
            var tickRef = UseRef(0);
            var (mode, setMode) = UseState(PaletteViewMode.Search);
            var (detailItemId, setDetailItemId) = UseState<Guid?>(null);
            var (query, setQuery) = UseState("");
            var (codesQuery, setCodesQuery) = UseState("");
            var (selectedIndex, setSelectedIndex) = UseState(0);
            var (notice, setNotice) = UseState<(long Id, string Message, InfoBarSeverity Severity)?>(null);
            var noticeRef = UseRef<(long Id, string Message, InfoBarSeverity Severity)?>(null);
            noticeRef.Current = notice;
            var (generatedPreview, setGeneratedPreview) = UseState<string?>(null);
            var noticeId = UseRef(0L);
            var inputRef = this.UseElementRef<TextBox>();
            var activeRowsRef = UseRef<PaletteRow[]>([]);
            var selectedRef = UseRef(0);
            var rowElementsRef = UseRef<Dictionary<string, FrameworkElement>>(new());
            var lastEpoch = UseRef<int?>(null);

            void FocusSearchBox()
            {
                if (inputRef.Current is { } box)
                    box.DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low,
                        () => box.Focus(FocusState.Programmatic));
            }

            UseEffect(() =>
            {
                void OnChanged() => window?.NativeWindow.DispatcherQueue.TryEnqueue(() => setTick(++tickRef.Current));
                hub.Changed += OnChanged;
                return () => hub.Changed -= OnChanged;
            }, []);

            UseEffect(() =>
            {
                if (window is null) return () => { };
                void OnActivated(object sender, WindowActivatedEventArgs args)
                {
                    if (args.WindowActivationState != WindowActivationState.Deactivated)
                        FocusSearchBox();
                }
                window.NativeWindow.Activated += OnActivated;
                FocusSearchBox();
                return () => window.NativeWindow.Activated -= OnActivated;
            }, window ?? (object)"no-window");

            var snap = hub.Current;
            var activeSession = snap is { Unlocked: true, Session: { IsUnlocked: true } s } ? s : null;
            var resolvedVault = UseMemo(() =>
                activeSession is null ? null : snap!.Vault ?? activeSession.ReadItemsForDisplay(),
                snap?.Vault ?? (object)"on-demand", activeSession ?? (object)"locked", activeSession?.Revision ?? -1);
            if (snap is null)
                return Border(null).Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"));

            // Reset view cleanly on lock / account switch / security epoch change
            if (lastEpoch.Current != snap.SecurityEpoch || !snap.Unlocked)
            {
                if (lastEpoch.Current is not null && (lastEpoch.Current != snap.SecurityEpoch || !snap.Unlocked))
                {
                    if (mode != PaletteViewMode.Search) setMode(PaletteViewMode.Search);
                    if (detailItemId is not null) setDetailItemId(null);
                    if (generatedPreview is not null) setGeneratedPreview(null);
                }
                lastEpoch.Current = snap.SecurityEpoch;
            }

            var t = snap.Text;
            var preferences = snap.Preferences;
            var alwaysOnTop = preferences.CommandPaletteAlwaysOnTop;

            UseEffect(() =>
            {
                if (window?.AppWindow.Presenter is OverlappedPresenter presenter)
                    presenter.IsAlwaysOnTop = alwaysOnTop;
            }, alwaysOnTop, window ?? (object)"no-window");

            UseEffect(() =>
            {
                if (window is null || !AppWindowTitleBar.IsCustomizationSupported()) return;
                var dark = preferences.Appearance == Appearance.Dark
                    || (preferences.Appearance == Appearance.System && Application.Current.RequestedTheme == ApplicationTheme.Dark);
                window.AppWindow.TitleBar.PreferredTheme = dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
            }, window ?? (object)"no-window", preferences.Appearance);

            void CloseWindow()
            {
                try { window?.Close(); }
                catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
            }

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
                        if (noticeRef.Current?.Id == nextId) setNotice(null);
                    }), TaskScheduler.Default);
                }
            }

            void CopyLocal(string value)
            {
                snap.CopyField(value);
                NotifyLocal(t.Get("Vault.Copied"), InfoBarSeverity.Success);
            }

            void GoBackToSearch()
            {
                setMode(PaletteViewMode.Search);
                setDetailItemId(null);
                FocusSearchBox();
            }

            void HandleEscape()
            {
                if (mode != PaletteViewMode.Search) GoBackToSearch();
                else CloseWindow();
            }

            var pinButton = ActionGlyph(
                t.Get(alwaysOnTop ? "Window.UnpinAlwaysOnTop" : "Window.PinAlwaysOnTop"),
                alwaysOnTop ? "\uE840" : "\uE718",
                () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop))
                .Foreground(alwaysOnTop ? Theme.Ref("AccentTextFillColorPrimaryBrush") : Theme.Ref("TextFillColorPrimaryBrush"))
                .VAlign(VerticalAlignment.Center);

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

                if (mode == PaletteViewMode.ItemDetail && detailItemId is { } selectedId
                    && vault.Items.FirstOrDefault(item => item.Id == selectedId) is { } detailItem)
                {
                    var canEdit = !session.IsOffline && detailItem.Editable;
                    var subHeader = Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        ActionGlyph(t.Get("Accounts.Back"), "\uE72B", GoBackToSearch).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        BodyStrong(detailItem.Name).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis)
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                        HStack(4,
                            canEdit ? ActionGlyph(t.Get("Common.Edit"), "\uE70F", () => snap.OpenItemPopout(detailItem.Id, true)) : null,
                            ActionGlyph(t.Get("Window.OpenInNewWindow"), "\uE78B", () => snap.OpenItemPopout(detailItem.Id, false)))
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2)) with { ColumnSpacing = 8 };

                    var detailView = new ComponentElement(typeof(VaultItemDetailsPane), new VaultItemDetailsProps(
                        t, detailItem, vault, session, account, snap.Busy, CopyLocal, NotifyLocal,
                        Close: null,
                        Edit: () => snap.OpenItemPopout(detailItem.Id, true),
                        CloneItem: () => snap.OpenItemPopout(detailItem.Id, false),
                        Delete: () => snap.OpenItemPopout(detailItem.Id, false),
                        History: () => snap.OpenItemPopout(detailItem.Id, false),
                        Authorize: () => snap.OpenItemPopout(detailItem.Id, false),
                        Share: null,
                        Mutate: mutation => snap.Mutate(detailItem.Id, mutation, null),
                        Theme: preferences.Theme))
                        .WithKey($"palette-detail:{detailItem.Id:N}");

                    mainContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                        subHeader.Margin(0, 0, 0, 8).Grid(row: 0, column: 0),
                        detailView.Grid(row: 1, column: 0)).Padding(14, 4, 14, 14);
                }
                else if (mode == PaletteViewMode.Generator)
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
                else if (mode == PaletteViewMode.Codes)
                {
                    var totpItems = vault.Items
                        .Where(item => item.HasTotp && !item.IsDeleted)
                        .Where(item => string.IsNullOrWhiteSpace(codesQuery)
                            || CommandPaletteMatcher.MatchScore(codesQuery.Trim(), item.Name, item.UserName, item.Website) > 0)
                        .ToArray();

                    var subHeader = Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                        ActionGlyph(t.Get("Accounts.Back"), "\uE72B", GoBackToSearch).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        BodyStrong(t.Get("Settings.VerificationCodes")).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 };

                    var codeFilterBox = TextBox(codesQuery, setCodesQuery, t.Get("Common.SearchVault"))
                        .CornerRadius(Radius).AutomationName(t.Get("Settings.VerificationCodes"));

                    Element codesList = totpItems.Length == 0
                        ? EmptyState("\uE916", t.Get("VerificationCodes.EmptyTitle"), t.Get("VerificationCodes.Empty")).VAlign(VerticalAlignment.Top)
                        : ScrollView(VStack(4, totpItems.Select(item =>
                            VerificationCodeCard(t, session, item, CopyLocal, account,
                                open: () => snap.OpenItemPopout(item.Id, false)).WithKey(item.Id.ToString("N"))).ToArray()));

                    mainContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Auto, GridSize.Star()],
                        subHeader.Grid(row: 0, column: 0),
                        codeFilterBox.Margin(0, 8, 0, 8).Grid(row: 1, column: 0),
                        codesList.Grid(row: 2, column: 0)).Padding(14, 4, 14, 14);
                }
                else
                {
                    // Search View: All actions execute in-place or in standalone Pop-out windows!
                    var canCreateLogin = !snap.Busy && !session.IsOffline
                        && (session.CanWriteLegacyActions || session.CanCreatePersonalBlobItems
                            || vault.Collections.Any(folder => folder.CanAddItems));
                    var hasCodes = vault.Items.Any(item => item.HasTotp && !item.IsDeleted);

                    var commands = new List<PaletteCommand>();
                    if (canCreateLogin)
                        commands.Add(new("new-login", t.Get("Shortcuts.NewLogin"), t.Get("Window.OpenInNewWindow"), "\uE710", null,
                            () => snap.OpenNewItemPopout(1)));
                    commands.Add(new("generate-copy", t.Get("CommandPalette.GenerateAndCopyPassword"), t.Get("Generator.Generator"),
                        "\uE8C8", null, TriggerQuickGenerate));
                    commands.Add(new("generator", t.Get("Generator.Generator"), t.Get("CommandPalette.QuickGeneratorHint"),
                        "\uE72C", null, () => setMode(PaletteViewMode.Generator)));
                    if (hasCodes)
                        commands.Add(new("codes", t.Get("Settings.VerificationCodes"), t.Get("CommandPalette.QuickCodesHint"),
                            "\uE916", null, () => { setCodesQuery(""); setMode(PaletteViewMode.Codes); }));
                    if (!snap.Busy)
                        commands.Add(new("sync", t.Get("Shortcuts.SyncVault"), t.Get("Common.Vault"), "\uE895", null, () =>
                        {
                            snap.Sync();
                            NotifyLocal(t.Get("Vault.Syncing"), InfoBarSeverity.Informational);
                        }));
                    commands.Add(new("lock", t.Get("Shortcuts.LockVault"), null, "\uE72E", null, () =>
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

                    var trimmed = query.Trim();
                    var matchedCommands = commands
                        .Select(cmd => (Command: cmd, Score: CommandPaletteMatcher.MatchScore(trimmed, cmd.Title, cmd.Subtitle, cmd.Shortcut)))
                        .Where(entry => entry.Score > 0)
                        .OrderByDescending(entry => entry.Score)
                        .Take(trimmed.Length == 0 ? 7 : 5)
                        .ToArray();

                    var matchedItems = CommandPaletteMatcher.RankVaultItems(vault.Items, trimmed, maxResults: trimmed.Length == 0 ? 6 : 12);

                    var rows = new List<PaletteRow>(18);
                    void AddItems()
                    {
                        foreach (var item in matchedItems)
                        {
                            var subtitle = item.UserName ?? item.OrganizationName ?? ItemType(t, item.Type);
                            var targetItem = item;
                            rows.Add(new($"item:{item.Id:N}", item.Name, subtitle, ItemGlyph(item.Type), null, item, () =>
                            {
                                setDetailItemId(targetItem.Id);
                                setMode(PaletteViewMode.ItemDetail);
                            }));
                        }
                    }
                    void AddCommands()
                    {
                        foreach (var entry in matchedCommands)
                        {
                            var cmd = entry.Command;
                            rows.Add(new($"cmd:{cmd.Id}", cmd.Title, cmd.Subtitle, cmd.Glyph, cmd.Shortcut, null, cmd.Invoke));
                        }
                    }

                    if (trimmed.Length > 0) { AddItems(); AddCommands(); }
                    else { AddCommands(); AddItems(); }

                    var safeIndex = rows.Count == 0 ? 0 : Math.Clamp(selectedIndex, 0, rows.Count - 1);
                    var activeArray = rows.ToArray();
                    activeRowsRef.Current = activeArray;
                    selectedRef.Current = safeIndex;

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
                        setSelectedIndex(0);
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
                                        var nextDown = (selectedRef.Current + 1) % list.Length;
                                        setSelectedIndex(nextDown);
                                        ScrollSelectionIntoView(nextDown);
                                        break;
                                    case VirtualKey.Up when list.Length > 0:
                                        args.Handled = true;
                                        var nextUp = (selectedRef.Current - 1 + list.Length) % list.Length;
                                        setSelectedIndex(nextUp);
                                        ScrollSelectionIntoView(nextUp);
                                        break;
                                    case VirtualKey.Enter when list.Length > 0:
                                        args.Handled = true;
                                        var idx = Math.Clamp(selectedRef.Current, 0, list.Length - 1);
                                        list[idx].Invoke();
                                        break;
                                    case VirtualKey.Escape:
                                        args.Handled = true;
                                        CloseWindow();
                                        break;
                                }
                            };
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
                                    : null,
                                ActionGlyph(t.Get("Window.OpenInNewWindow"), "\uE78B", () => snap.OpenItemPopout(vaultItem.Id, false)))
                                .VAlign(VerticalAlignment.Center);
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

                    Element listArea = rows.Count == 0
                        ? Surface(Description(t.Get("CommandPalette.NoResults")).HAlign(HorizontalAlignment.Center), 16)
                        : ScrollView(VStack(3, rows.Select(RenderRow).ToArray()).Padding(0, 0, 8, 0));

                    mainContent = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto],
                        searchBox.Grid(row: 0, column: 0),
                        generatedBanner?.Margin(0, 8, 0, 0).Grid(row: 1, column: 0),
                        listArea.Margin(0, 10, 0, 8).Grid(row: 2, column: 0),
                        Caption(t.Get("CommandPalette.FooterHint")).Foreground(Theme.SecondaryText).Grid(row: 3, column: 0))
                        .Padding(14, 4, 14, 12);
                }
            }

            var root = Border(Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                titleBar.Grid(row: 0, column: 0).WithKey("palette-titlebar"),
                Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                    mainContent.Grid(row: 0, column: 0).WithKey("palette-body"),
                    notice is null ? null : Border((InfoBar(message: notice.Value.Message).Closed(() => setNotice(null)) with
                        { IsOpen = true, IsClosable = true, Severity = notice.Value.Severity })
                        .CornerRadius(Radius)
                        .Set(control => control.IsIconVisible = notice.Value.Severity != InfoBarSeverity.Informational))
                        .CornerRadius(Radius).Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"))
                        .MaxWidth(420).HAlign(HorizontalAlignment.Right).VAlign(VerticalAlignment.Bottom)
                        .Margin(14).Grid(row: 0, column: 0).WithKey($"palette-notice:{notice.Value.Id}"))
                    .Grid(row: 1, column: 0).WithKey("palette-content")))
                .RequestedTheme(preferences.Theme)
                .Set(control => DesktopAccelerators.Update(control,
                [
                    new(VirtualKey.Escape, HandleEscape, Control: false),
                    new(VirtualKey.W, CloseWindow),
                    new(VirtualKey.T, () => snap.SetCommandPaletteAlwaysOnTop(!alwaysOnTop), Shift: true),
                ]));

            return root.Backdrop(preferences.WindowBackdrop).Background(Theme.Ref(preferences.Material == Material.Solid
                ? "SolidBackgroundFillColorBaseBrush" : "SubtleFillColorTransparentBrush"));
        }
    }

    private sealed record PaletteCommand(string Id, string Title, string? Subtitle, string Glyph, string? Shortcut, Action Invoke);
}
