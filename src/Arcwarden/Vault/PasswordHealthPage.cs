using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private static readonly PasswordExposureClient SharedExposureClient = new();

    private sealed record PasswordHealthProps(UiText Text, VaultSession Session, AccountProfile Account, VaultItems Vault,
        int Revision, PageScrollPosition ScrollPosition, Action<Guid> OpenItem);

    private enum PasswordHealthFilter { All, Weak, Reused, Unsecured, Exposed }

    private sealed record PasswordHealthRow(VaultItem Item, int StrengthScore, int ReuseCount,
        bool IsWeak, bool IsReused, bool IsUnsecured, bool IsExposed);

    private sealed class PasswordHealthPage : Component<PasswordHealthProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var (localState, setLocalState) = UseState<(int Revision, VaultPasswordHealthReport Report)?>(null);
            var (filter, setFilter) = UseState(PasswordHealthFilter.All);
            var (exposureState, setExposureState) = UseState<(int Revision, VaultPasswordExposureReport Report)?>(null);
            var (exposureProgress, setExposureProgress) = UseState<VaultPasswordExposureScanProgress?>(null);
            var (exposureBusy, setExposureBusy) = UseState(false);
            var exposureRequest = UseRef<CancellationTokenSource?>(null);
            var canView = props.Session.CanViewPasswordHealth;
            var offline = props.Session.IsOffline;

            UseEffect(() =>
            {
                CancelExposureScan();
                setExposureBusy(false);
                setExposureProgress(null);
                if (!canView)
                {
                    setLocalState(null);
                    setExposureState(null);
                    return () => { };
                }

                var cachedExposure = props.Session.CachedPasswordExposureReport(props.Revision);
                setExposureState(cachedExposure is null ? null : (props.Revision, cachedExposure));

                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = ScanLocalAsync();
                return () =>
                {
                    source.Cancel();
                    source.Dispose();
                    CancelExposureScan();
                };

                async Task ScanLocalAsync()
                {
                    try
                    {
                        var report = await props.Session.ScanPasswordHealthAsync(props.Revision, cancellation).ConfigureAwait(false);
                        if (report is null || cancellation.IsCancellationRequested) return;
                        TrayMemory.ScheduleIdleReclaim();
                        dispatcher.TryEnqueue(() =>
                        {
                            if (!cancellation.IsCancellationRequested && props.Session.Revision == props.Revision)
                                setLocalState((props.Revision, report));
                        });
                    }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                }
            }, props.Session, props.Revision, canView);

            void CancelExposureScan()
            {
                if (exposureRequest.Current is not { } pending) return;
                exposureRequest.Current = null;
                pending.Cancel();
                pending.Dispose();
            }

            var report = localState is { } currentLocal && currentLocal.Revision == props.Revision ? currentLocal.Report : null;
            var exposure = exposureState is { } currentExposure && currentExposure.Revision == props.Revision ? currentExposure.Report : null;

            async void StartExposureScan()
            {
                if (!canView || offline || exposureBusy || report is not { CheckedCount: > 0 }
                    || props.Session.Revision != props.Revision) return;
                CancelExposureScan();
                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                exposureRequest.Current = source;
                setExposureBusy(true);
                setExposureProgress(new(0, report.CheckedCount, 0, 0));
                var progress = new Progress<VaultPasswordExposureScanProgress>(update =>
                {
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!source.IsCancellationRequested && ReferenceEquals(exposureRequest.Current, source))
                            setExposureProgress(update);
                    });
                });
                try
                {
                    var result = await props.Session.ScanPasswordExposuresAsync(props.Revision, SharedExposureClient,
                        progress, source.Token).ConfigureAwait(false);
                    if (result is null || source.IsCancellationRequested) return;
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!source.IsCancellationRequested && props.Session.Revision == props.Revision)
                            setExposureState((props.Revision, result));
                    });
                }
                catch (OperationCanceledException) when (source.IsCancellationRequested) { }
                catch (Exception error) when (error is HttpRequestException or IOException or BitwardenException
                    or CryptographicException or FormatException) { }
                finally
                {
                    dispatcher.TryEnqueue(() =>
                    {
                        if (ReferenceEquals(exposureRequest.Current, source))
                        {
                            exposureRequest.Current = null;
                            source.Dispose();
                        }
                        setExposureBusy(false);
                        setExposureProgress(null);
                    });
                }
            }

            if (!canView)
            {
                return VStack(16,
                    VStack(6,
                        Title(t.Get("PasswordHealth.Title")),
                        Description(t.Get("PasswordHealth.Hint"))),
                    Surface(HStack(14,
                        Tile("\uEA18", 40).VAlign(VerticalAlignment.Top),
                        VStack(4,
                            BodyStrong(t.Get("PasswordHealth.PremiumRequiredTitle")).TextWrapping(),
                            Description(t.Get("PasswordHealth.PremiumRequired")).TextWrapping())))).Padding(PagePadding);
            }

            var allRows = UseMemo(() => BuildRows(props.Vault, report, exposure, t.Culture),
                props.Vault, report ?? (object)"no-report", exposure ?? (object)"no-exposure", t.Culture);
            var weakCount = allRows.Count(row => row.IsWeak);
            var reusedCount = allRows.Count(row => row.IsReused);
            var unsecuredCount = allRows.Count(row => row.IsUnsecured);
            var exposedCount = allRows.Count(row => row.IsExposed);
            var filtered = filter switch
            {
                PasswordHealthFilter.Weak => allRows.Where(row => row.IsWeak).ToArray(),
                PasswordHealthFilter.Reused => allRows.Where(row => row.IsReused).ToArray(),
                PasswordHealthFilter.Unsecured => allRows.Where(row => row.IsUnsecured).ToArray(),
                PasswordHealthFilter.Exposed => allRows.Where(row => row.IsExposed).ToArray(),
                _ => allRows,
            };

            Element FilterChip(PasswordHealthFilter mode, string label, string glyph)
            {
                var selected = filter == mode;
                return Button(HStack(6, Glyph(glyph, 14), Body(label)), () => setFilter(mode))
                    .CornerRadius(Radius).AutomationName(label)
                    .BorderBrush(Theme.Ref(selected ? "AccentFillColorDefaultBrush" : "ControlStrokeColorDefaultBrush"))
                    .ItemStatus(t.Get(selected ? "Vault.FilterOn" : "Vault.FilterOff"));
            }

            var summaryParts = new List<string>();
            if (report is not null)
            {
                summaryParts.Add(t.Format("PasswordHealth.SummaryChecked", report.CheckedCount));
                if (report.ExcludedCount > 0)
                    summaryParts.Add(t.Format("PasswordHealth.SummaryExcluded", report.ExcludedCount));
            }
            if (exposure is { FailedCount: > 0 })
                summaryParts.Add(t.Format("PasswordHealth.ExposurePartialFailure", exposure.FailedCount));
            else if (exposure is { FailedCount: 0, ExposedIds.Count: 0 })
                summaryParts.Add(t.Get("PasswordHealth.NoExposuresFound"));

            var exposedLabel = exposure is null
                ? t.Get("PasswordHealth.FilterExposedUnchecked")
                : t.Format("PasswordHealth.FilterExposed", exposedCount);

            var header = VStack(12,
                VStack(6,
                    Title(t.Get("PasswordHealth.Title")),
                    Description(t.Get("PasswordHealth.Hint"))),
                WrapActions(
                    FilterChip(PasswordHealthFilter.All, t.Format("PasswordHealth.FilterAll", allRows.Length), "\uEA18"),
                    FilterChip(PasswordHealthFilter.Weak, t.Format("PasswordHealth.FilterWeak", weakCount), "\uE7BA"),
                    FilterChip(PasswordHealthFilter.Reused, t.Format("PasswordHealth.FilterReused", reusedCount), "\uE8C8"),
                    FilterChip(PasswordHealthFilter.Unsecured, t.Format("PasswordHealth.FilterUnsecured", unsecuredCount), "\uE774"),
                    FilterChip(PasswordHealthFilter.Exposed, exposedLabel, "\uE730")),
                WrapActions(
                    exposureBusy
                        ? HStack(8,
                            BusyRing().VAlign(VerticalAlignment.Center),
                            Description(t.Format("PasswordHealth.ExposureProgress",
                                exposureProgress?.Checked ?? 0, exposureProgress?.Total ?? report?.CheckedCount ?? 0))
                                .VAlign(VerticalAlignment.Center),
                            Button(t.Get("Common.Cancel"), CancelExposureScan).CornerRadius(Radius))
                        : IconButton(t.Get(exposure is null ? "PasswordHealth.CheckBreaches" : "PasswordHealth.RecheckBreaches"),
                            "\uE730", StartExposureScan)
                            .IsEnabled(!offline && report is { CheckedCount: > 0 })
                            .ToolTip(t.Get(offline ? "Vault.OfflineMode" : "Vault.CheckPasswordExposureHint")),
                    summaryParts.Count == 0 ? null
                        : Caption(string.Join(" · ", summaryParts)).Foreground(Theme.SecondaryText)
                            .TextWrapping().VAlign(VerticalAlignment.Center)));

            Element body;
            if (report is null)
            {
                body = HStack(8, BusyRing(), Description(t.Get("PasswordHealth.Scanning")))
                    .VAlign(VerticalAlignment.Top).Margin(0, 16, 0, 0);
            }
            else if (filtered.Length == 0)
            {
                var emptyTitle = filter == PasswordHealthFilter.Exposed && exposure is null
                    ? t.Get("PasswordHealth.ExposedPromptTitle")
                    : allRows.Length == 0 ? t.Get("PasswordHealth.AllClearTitle")
                    : t.Get("PasswordHealth.NoMatchingIssuesTitle");
                var emptyHint = filter == PasswordHealthFilter.Exposed && exposure is null
                    ? t.Get("PasswordHealth.ExposedPrompt")
                    : allRows.Length == 0 ? t.Get("PasswordHealth.AllClear")
                    : t.Get("PasswordHealth.NoMatchingIssues");
                var emptyGlyph = filter == PasswordHealthFilter.Exposed && exposure is null ? "\uE730" : "\uE73E";
                body = Surface(HStack(14,
                    Tile(emptyGlyph, 40).VAlign(VerticalAlignment.Top),
                    VStack(4,
                        BodyStrong(emptyTitle).TextWrapping(),
                        Description(emptyHint).TextWrapping())))
                    .VAlign(VerticalAlignment.Top).Margin(0, 16, 0, 0);
            }
            else
            {
                body = VaultListViewport(LazyVStack(filtered, row => row.Item.Id.ToString("N"),
                    (row, _) => IssueCard(t, props, row)), props.ScrollPosition).Margin(0, 16, 0, 0);
            }

            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                header.Grid(row: 0, column: 0),
                body.Grid(row: 1, column: 0)).Padding(PagePadding);
        }

        private static PasswordHealthRow[] BuildRows(VaultItems vault, VaultPasswordHealthReport? report,
            VaultPasswordExposureReport? exposure, System.Globalization.CultureInfo culture)
        {
            if (report is null) return [];
            var itemsById = vault.Items.ToDictionary(item => item.Id);
            var ids = new HashSet<Guid>();
            foreach (var weak in report.WeakItems) ids.Add(weak.Id);
            foreach (var reused in report.ReusedItems) ids.Add(reused.Id);
            foreach (var unsecured in report.UnsecuredItems) ids.Add(unsecured.Id);
            if (exposure is not null)
            {
                foreach (var exposedId in exposure.ExposedIds) ids.Add(exposedId);
            }

            var comparer = StringComparer.Create(culture, ignoreCase: true);
            var rows = new List<PasswordHealthRow>(ids.Count);
            foreach (var id in ids)
            {
                if (!itemsById.TryGetValue(id, out var item) || item.IsDeleted) continue;
                var info = report.ItemsById.GetValueOrDefault(id);
                var isWeak = info?.IsWeak == true;
                var isReused = info?.IsReused == true;
                var isUnsecured = info?.IsUnsecured == true;
                var isExposed = exposure?.ExposedIds.Contains(id) == true;
                if (!isWeak && !isReused && !isUnsecured && !isExposed) continue;
                rows.Add(new(item, info?.StrengthScore ?? 4, info?.ReuseCount ?? 1, isWeak, isReused, isUnsecured, isExposed));
            }

            rows.Sort((left, right) =>
            {
                var exposedCmp = right.IsExposed.CompareTo(left.IsExposed);
                if (exposedCmp != 0) return exposedCmp;
                var severityLeft = (left.IsWeak ? 4 : 0) + (left.IsReused ? 2 : 0) + (left.IsUnsecured ? 1 : 0);
                var severityRight = (right.IsWeak ? 4 : 0) + (right.IsReused ? 2 : 0) + (right.IsUnsecured ? 1 : 0);
                var severityCmp = severityRight.CompareTo(severityLeft);
                if (severityCmp != 0) return severityCmp;
                var scoreCmp = left.StrengthScore.CompareTo(right.StrengthScore);
                if (scoreCmp != 0) return scoreCmp;
                var reuseCmp = right.ReuseCount.CompareTo(left.ReuseCount);
                if (reuseCmp != 0) return reuseCmp;
                return comparer.Compare(left.Item.Name, right.Item.Name);
            });
            return rows.ToArray();
        }

        private static Element IssueCard(UiText t, PasswordHealthProps props, PasswordHealthRow row)
        {
            var item = row.Item;
            var icon = IconFor(props.Account, item, 32).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0);
            var tooltip = item.UserName is { Length: > 0 } user ? $"{item.Name}\n{user}" : item.Name;
            var name = BodyStrong(item.Name).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(tooltip);
            var title = RowLabel(Button(name, () => props.OpenItem(item.Id))
                .CornerRadius(Radius).Padding(4, 3).AutomationName(item.Name).HAlign(HorizontalAlignment.Stretch)
                .HorizontalContentAlignment(HorizontalAlignment.Left));

            var target = item.Website is { Length: > 0 } website
                ? PasswordChangeTarget.FromWebsites((VaultWebsite[])[new VaultWebsite(website)]).FirstOrDefault()
                : null;

            var badges = WrapActions(
                row.IsExposed ? HealthBadge(t.Get("PasswordHealth.TagExposed"), critical: true) : null,
                row.IsWeak ? HealthBadge(t.Get("PasswordHealth.TagWeak"), critical: false) : null,
                row.IsReused ? HealthBadge(t.Format("PasswordHealth.TagReused", row.ReuseCount), critical: false) : null,
                row.IsUnsecured ? HealthBadge(t.Get("PasswordHealth.TagUnsecured"), critical: false) : null);

            var grid = Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto, GridSize.Auto], rows: [GridSize.Auto],
                icon,
                VStack(4,
                    title,
                    item.UserName is { Length: > 0 } username
                        ? Caption(username).Foreground(Theme.SecondaryText).TextWrapping(TextWrapping.NoWrap)
                            .TextTrimming(TextTrimming.CharacterEllipsis).Margin(4, 0, 0, 0)
                        : null,
                    badges.Margin(4, 2, 0, 0))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                target is null ? null : ActionGlyph(t.Get("Vault.ChangePassword"), "\uE8A7", () =>
                {
                    if (props.Session.Revision == props.Revision && props.Session.CanCheckLoginPassword(item.Id))
                        OpenWebsite(target.Change);
                }).ToolTip($"{t.Get("Vault.ChangePassword")} ({target.Home.Authority})").VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2),
                ActionGlyph(t.Get("PasswordHealth.OpenItem"), "\uE8AD", () => props.OpenItem(item.Id))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 3)) with { ColumnSpacing = 8 };

            return Surface(HighlightVaultRow(Border(grid).Padding(14).CornerRadius(Radius)), 0).Margin(0, 0, 4, 8);
        }

        private static Element HealthBadge(string label, bool critical) =>
            Border(Caption(label).Foreground(Theme.Ref(critical ? "SystemFillColorCriticalBrush" : "SystemFillColorCautionBrush")))
                .Padding(8, 2).CornerRadius(4)
                .Background(Theme.Ref(critical ? "SystemFillColorCriticalBackgroundBrush" : "SystemFillColorCautionBackgroundBrush"));
    }
}
