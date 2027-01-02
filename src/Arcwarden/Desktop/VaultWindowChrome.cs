using System.Runtime.CompilerServices;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private void CancelTrayReclaim()
    {
        TrayMemory.CancelBackgroundTrim();
        var pending = Interlocked.Exchange(ref _trayReclaim, null);
        if (pending is null) return;
        pending.Cancel();
        pending.Dispose();
    }

    private void ScheduleTrayReclaim()
    {
        var next = new CancellationTokenSource();
        var token = next.Token;
        var previous = Interlocked.Exchange(ref _trayReclaim, next);
        if (previous is not null)
        {
            previous.Cancel();
            previous.Dispose();
        }
        _ = TrayMemory.ReclaimAsync(token);
    }

    private SessionTimeoutPolicy TimeoutPolicyFor(VaultSession? session)
    {
        var policy = session?.SecurityPolicy.Timeout ?? default;
        if (policy.Limit != SessionTimeoutSettings.WhenSystemLocks || _signals is not { HasSessionLockMonitor: false } signals)
            return policy;
        // The official desktop client falls back to the sleep event when lock notifications are unavailable.
        return signals.HasPowerMonitor ? policy with { Limit = SessionTimeoutSettings.WhenSystemSleeps }
            : new(1, policy.RequiredAction, FixedDuration: true);
    }

    private static async Task ReclaimAfterLargeCacheWriteAsync(CancellationToken cancellation)
    {
        // A completed cache write can leave large temporary buffers on an otherwise idle heap.
        const long LargeHeap = 64L * 1024 * 1024;
        if (GC.GetTotalMemory(forceFullCollection: false) < LargeHeap) return;
        var generation = GC.MaxGeneration;
        var collections = GC.CollectionCount(generation);
        await Task.Delay(TimeSpan.FromSeconds(2), cancellation).ConfigureAwait(false);
        if (!cancellation.IsCancellationRequested && GC.CollectionCount(generation) == collections
            && GC.GetTotalMemory(forceFullCollection: false) >= LargeHeap)
            GC.Collect(generation, GCCollectionMode.Optimized, blocking: false);
    }

    private static Element Header(UiText t, AccountProfile? account, AccountProfile[] profiles,
        IReadOnlyDictionary<Guid, string> accountStatuses, Action login, Action? manage, Action? devices,
        Action? showFingerprint, Action<Guid> select, Action? lockAll, Action togglePane,
        ElementRef<Microsoft.UI.Xaml.Controls.Button> accountTrigger, AppWindow? appWindow,
        Preferences preferences, Action? openCommandPalette = null)
    {
        Element accountButton = IconButton(t.Get("Common.SignIn"), AppIcons.Person, login);
        if (account is { } active)
        {
            var switchLabel = t.Get("Vault.SwitchAccount");
            void CloseThen(Action action)
            {
                if (accountTrigger.Current is { } anchor)
                    (anchor.Flyout ?? FlyoutBase.GetAttachedFlyout(anchor))?.Hide();
                action();
            }

            var accounts = profiles.OrderByDescending(profile => profile.Id == active.Id).Select(profile =>
            {
                var selected = profile.Id == active.Id;
                var name = profile.DisplayName ?? profile.Email.Split('@', 2)[0];
                var status = t.Get(accountStatuses[profile.Id]);
                var server = ServerLabel(t, profile);
                Element indicator = Border(null)
                    .Width(3).Height(20).CornerRadius(1.5)
                    .Opacity(selected ? 1 : 0)
                    .VAlign(VerticalAlignment.Center).Margin(-4, 0, 8, 0).Grid(row: 0, column: 0);
                if (selected) indicator = ((BorderElement)indicator).Background(Theme.Ref("AccentFillColorDefaultBrush"));
                var accountButtonItem = Button(Grid(columns: [GridSize.Auto, GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        indicator,
                        Avatar(profile, 32).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                        VStack(3, BodyStrong(name).TextTrimming(TextTrimming.CharacterEllipsis),
                                Caption(server).Foreground(Theme.SecondaryText).TextTrimming(TextTrimming.CharacterEllipsis))
                            .Margin(10, 0).Grid(row: 0, column: 2),
                        Caption(status).Foreground(Theme.SecondaryText)
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 3)),
                        () => CloseThen(() => { if (!selected) select(profile.Id); }))
                    .SubtleButton().CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch)
                    .HorizontalContentAlignment(HorizontalAlignment.Stretch)
                    .AutomationName($"{ProfileName(profile)} · {server} · {status}");
                return selected ? accountButtonItem.Background(Theme.Ref("SubtleFillColorSecondaryBrush")) : accountButtonItem;
            }).ToArray();
            static ButtonElement AccountMenuAction(string label, string glyph, Action onClick) =>
                IconButton(label, glyph, onClick).SubtleButton()
                    .HAlign(HorizontalAlignment.Stretch)
                    .HorizontalContentAlignment(HorizontalAlignment.Left);
            accountButton = Flyout(
                Button(Avatar(active, 28)).Padding(4).CornerRadius(Radius).SubtleButton().Ref(accountTrigger)
                    .AutomationName($"{switchLabel}, {ProfileName(active)}").ToolTip(switchLabel)
                    .Set(anchor =>
                    {
                        if ((anchor.Flyout ?? FlyoutBase.GetAttachedFlyout(anchor)) is Microsoft.UI.Xaml.Controls.Flyout flyout)
                            ApplyAccountMenuMaterial(flyout, preferences);
                    }),
                VStack(4, Caption(switchLabel).Foreground(Theme.SecondaryText).Margin(6, 0),
                    ScrollView(VStack(2, accounts)).MaxHeight(300),
                    Border(null).Height(1).Background(Theme.Ref("DividerStrokeColorDefaultBrush")).Margin(4, 2),
                    AccountMenuAction(t.Get("Accounts.AddAccount"), AppIcons.Add, () => CloseThen(login)),
                    lockAll is null ? null : AccountMenuAction(t.Get("Accounts.LockAllVaults"), AppIcons.Lock, () => CloseThen(lockAll)),
                    devices is null ? null : AccountMenuAction(t.Get("DeviceLogin.Devices"), AppIcons.Desktop, () => CloseThen(devices)),
                    showFingerprint is null ? null : AccountMenuAction(t.Get("Accounts.FingerprintPhrase"), AppIcons.Fingerprint, () => CloseThen(showFingerprint)),
                    manage is null ? null : AccountMenuAction(t.Get("Accounts.ManageAction"), AppIcons.Settings, () => CloseThen(manage))).Width(265))
                with { Placement = FlyoutPlacementMode.BottomEdgeAlignedRight };
        }

        // Avoid WinUI 3.3 TitleBar.IconSource: TitleBar::UpdateIcon subscribes a raw-`this`
        // InputNonClientPointerSource.WindowRectChanged handler that ~TitleBar() never revokes,
        // causing 0xC0000005 on window drag after any TitleBar unmount (e.g. tray hide/restore).
        // Rendering the app icon in LeftHeader with NoIcon() keeps the exact visual slot safely.
        return TitleBar("Arcwarden").NoIcon().Tall().AutoRefreshDragRegions()
            .PaneToggleButtonVisible(true).PaneToggleRequested(togglePane)
            .Set(control =>
            {
                control.Resources["TitleBarMinDragRegionWidth"] = 4d;
                control.Resources["TitleBarPaneToggleButtonWidth"] = CompactSidebarButtonWidth;
            })
            .OnMountAdd(element =>
            {
                var titleBar = (TitleBar)element;
                AlignTitleBarPaneButton(titleBar);
                titleBar.Unloaded += static (sender, _) =>
                {
                    if (sender is TitleBar bar && bar.IconSource is not null)
                        bar.IconSource = null;
                };
            })
            .LeftHeader(Border(Image(Logo).Width(20).Height(20).AccessibilityHidden().VAlign(VerticalAlignment.Center))
                .Margin(6, 0, 10, 0).VAlign(VerticalAlignment.Center).IsDragRegion(true))
            .RightHeader(Border(HStack(4,
                    openCommandPalette is null ? null
                        : ActionGlyph(t.Get("CommandPalette.Title"), AppIcons.Flash, openCommandPalette)
                            .ToolTip(t.Get("CommandPalette.Tooltip"))
                            .VAlign(VerticalAlignment.Center)
                            .WithKey("command-palette-trigger"),
                    accountButton.VAlign(VerticalAlignment.Center).WithKey("account-trigger")))
                .IsDragRegion(false).HAlign(HorizontalAlignment.Right)
                .Set(anchor => CaptionInsets.Attach(anchor, appWindow)));
    }

    private sealed class CaptionInsets
    {
        private static readonly ConditionalWeakTable<Border, CaptionInsets> Guards = new();
        private readonly Border _anchor;
        private AppWindow? _window;
        private Grid? _layoutRoot;
        private bool _waitingForLayout;
        private bool _applyQueued;

        public static void Attach(Border anchor, AppWindow? window) =>
            Guards.GetValue(anchor, static element => new CaptionInsets(element)).Bind(window);

        private CaptionInsets(Border anchor)
        {
            _anchor = anchor;
            anchor.Loaded += (_, _) => EnsureApplied();
            anchor.SizeChanged += (_, _) => QueueApply();
            anchor.Unloaded += (_, _) => Detach();
        }

        private void QueueApply()
        {
            if (_applyQueued || !_anchor.IsLoaded) return;
            _applyQueued = true;
            _anchor.DispatcherQueue.TryEnqueue(() =>
            {
                _applyQueued = false;
                if (_anchor.IsLoaded) Apply();
            });
        }

        private void Bind(AppWindow? window)
        {
            if (!ReferenceEquals(_window, window))
            {
                if (_window is not null)
                {
                    try { _window.Changed -= OnWindowChanged; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                }
                _window = window;
                if (_window is not null && _anchor.IsLoaded)
                {
                    try { _window.Changed += OnWindowChanged; }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                }
            }
            EnsureApplied();
        }

        private void EnsureApplied()
        {
            if (!_anchor.IsLoaded) return;
            if (_window is not null)
            {
                try
                {
                    _window.Changed -= OnWindowChanged;
                    _window.Changed += OnWindowChanged;
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }
            if (Apply() || _waitingForLayout) return;
            _waitingForLayout = true;
            _anchor.LayoutUpdated += OnFirstLayout;
        }

        private void OnFirstLayout(object? sender, object args)
        {
            if (!_anchor.IsLoaded || Apply())
            {
                _waitingForLayout = false;
                _anchor.LayoutUpdated -= OnFirstLayout;
            }
        }

        private void OnWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
        {
            if (args.DidSizeChange || args.DidPresenterChange) QueueApply();
        }

        private bool Apply()
        {
            // The template presenter can be projected as a base type in Native AOT.
            if (_window is null || !_anchor.IsLoaded || _anchor.XamlRoot is not { } xaml) return false;
            if (_layoutRoot is null)
            {
                if (VisualTreeHelper.GetParent(_anchor) is not { } header
                    || VisualTreeHelper.GetParent(header) is not Grid { Name: "PART_LayoutRoot" } layout
                    || layout.ColumnDefinitions.Count < 3) return false;
                _layoutRoot = layout;
            }
            double inset;
            try { inset = _window.TitleBar.RightInset / xaml.RasterizationScale; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException)
            { return false; }
            if (inset <= 0) inset = 144;
            // AppWindow reports physical pixels; the TitleBar template measures in DIPs.
            var padding = _layoutRoot.ColumnDefinitions[^1];
            if (!padding.Width.IsAbsolute || Math.Abs(padding.Width.Value - inset) > 0.5)
                padding.Width = new GridLength(inset);
            return true;
        }

        private void Detach()
        {
            if (_waitingForLayout)
            {
                _waitingForLayout = false;
                _anchor.LayoutUpdated -= OnFirstLayout;
            }
            if (_window is not null)
            {
                try { _window.Changed -= OnWindowChanged; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }
            _layoutRoot = null;
        }
    }

    private static ButtonElement IconButton(string label, string glyph, Action? action = null) =>
        Button(HStack(ActionSpacing, Glyph(glyph), ActionLabel(label)), action)
            .AutomationName(label).CornerRadius(Radius);

    private static Element BusyRing() => ProgressRing().Width(16).Height(16).IsActive(true).AccessibilityHidden();

    private static Element Tile(string glyph, double size) => Border(Glyph(glyph, size < 45 ? 16 : 23)
        .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
        .Width(size).Height(size).CornerRadius(Radius).Background(Theme.ControlFillSecondary);

    private static TextBlockElement Description(string text) => Body(text).TextWrapping().Foreground(Theme.SecondaryText);

    private static Element Surface(Element content, double padding = 20) => Border(content)
        .Padding(padding).CornerRadius(Radius).Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));

    private static Element EmptyState(string glyph, string? title, string message) =>
        Surface(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
            Tile(glyph, 40).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            (title is null
                ? (Element)Description(message).VAlign(VerticalAlignment.Center)
                : VStack(4,
                    BodyStrong(title).TextWrapping(),
                    Description(message)).VAlign(VerticalAlignment.Center))
                .Grid(row: 0, column: 1)) with { ColumnSpacing = 14 });
}
