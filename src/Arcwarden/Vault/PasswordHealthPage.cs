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
        int Revision, PageScrollPosition ScrollPosition, Action<Guid, bool> OpenPopout);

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
            var previousFilter = UseRef(filter);
            var tabSlideDirection = UseRef(0);
            var tabSlideVersion = UseRef(0);
            var lastAnimatedVersion = UseRef(0);
            if (filter != previousFilter.Current)
            {
                tabSlideDirection.Current = (int)filter > (int)previousFilter.Current ? 1 : -1;
                previousFilter.Current = filter;
                tabSlideVersion.Current++;
            }
            var (exposureState, setExposureState) = UseState<(int Revision, VaultPasswordExposureReport Report)?>(null);
            var (exposureProgress, setExposureProgress) = UseState<VaultPasswordExposureScanProgress?>(null);
            var (exposureBusy, setExposureBusy) = UseState(false);
            var exposureRequest = UseRef<CancellationTokenSource?>(null);
            var active = UseRef(true);
            UseEffect(() => () => active.Current = false, []);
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
                        dispatcher?.TryEnqueue(() =>
                        {
                            if (active.Current && !cancellation.IsCancellationRequested && props.Session.Revision == props.Revision)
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
            var allRows = UseMemo(() => canView ? BuildRows(props.Vault, report, exposure, t.Culture) : [],
                canView, props.Vault, report ?? (object)"no-report", exposure ?? (object)"no-exposure", t.Culture);

            async void StartExposureScan()
            {
                if (!canView || offline || exposureBusy || report is not { CheckedCount: > 0 }
                    || props.Session.Revision != props.Revision) return;
                CancelExposureScan();
                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                var token = source.Token;
                exposureRequest.Current = source;
                setExposureBusy(true);
                setExposureProgress(new(0, report.CheckedCount, 0, 0));
                var progress = new Progress<VaultPasswordExposureScanProgress>(update =>
                {
                    dispatcher?.TryEnqueue(() =>
                    {
                        if (active.Current && !token.IsCancellationRequested && ReferenceEquals(exposureRequest.Current, source))
                            setExposureProgress(update);
                    });
                });
                try
                {
                    var result = await props.Session.ScanPasswordExposuresAsync(props.Revision, SharedExposureClient,
                        progress, token).ConfigureAwait(false);
                    if (result is null || token.IsCancellationRequested) return;
                    dispatcher?.TryEnqueue(() =>
                    {
                        if (active.Current && !token.IsCancellationRequested && props.Session.Revision == props.Revision)
                            setExposureState((props.Revision, result));
                    });
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                catch (Exception error) when (error is HttpRequestException or IOException or BitwardenException
                    or CryptographicException or FormatException) { }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "PasswordHealthPage.StartExposureScan");
                }
                finally
                {
                    dispatcher?.TryEnqueue(() =>
                    {
                        var isCurrent = ReferenceEquals(exposureRequest.Current, source);
                        if (isCurrent)
                        {
                            exposureRequest.Current = null;
                            source.Dispose();
                        }
                        if (active.Current && (isCurrent || exposureRequest.Current is null))
                        {
                            setExposureBusy(false);
                            setExposureProgress(null);
                        }
                    });
                }
            }

            if (!canView)
            {
                return VStack(16,
                    Title(t.Get("PasswordHealth.Title")),
                    EmptyState(AppIcons.Shield, t.Get("PasswordHealth.PremiumRequiredTitle"),
                        t.Get("PasswordHealth.PremiumRequired"))).Padding(PagePadding);
            }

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

            var summaryParts = new List<string>();
            if (report is not null)
            {
                if (report.CheckedCount == 0)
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

            Element breachCommand;
            if (exposureBusy)
            {
                breachCommand = HStack(8,
                    BusyRing().VAlign(VerticalAlignment.Center),
                    Caption(t.Format("PasswordHealth.ExposureProgress",
                        exposureProgress?.Checked ?? 0, exposureProgress?.Total ?? report?.CheckedCount ?? 0))
                        .Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center),
                    Button(t.Get("Common.Cancel"), CancelExposureScan).CornerRadius(Radius));
            }
            else
            {
                var checkButton = IconButton(
                    t.Get(exposure is null ? "PasswordHealth.CheckBreaches" : "PasswordHealth.RecheckBreaches"),
                    exposure is null ? AppIcons.ShieldError : AppIcons.Sync,
                    StartExposureScan)
                    .IsEnabled(!offline && report is { CheckedCount: > 0 })
                    .ToolTip(t.Get(offline ? "Vault.OfflineMode" : "Vault.CheckPasswordExposureHint"));
                breachCommand = exposure is null ? checkButton.AccentButton() : checkButton;
            }

            var titleRow = TrailingActionRow(null,
                VStack(4,
                    Title(t.Get("PasswordHealth.Title")),
                    summaryParts.Count == 0 ? null
                        : Caption(string.Join(" · ", summaryParts)).Foreground(Theme.SecondaryText).TextWrapping()),
                breachCommand, stackBelow: 480);

            var scoreCard = report is not { CheckedCount: > 0 } ? null
                : BuildScoreCard(t, PasswordHealthScore.Compute(report.CheckedCount, allRows.Length,
                    weakCount, reusedCount, unsecuredCount, exposedCount), exposure is not null, filter, setFilter);

            var filterTabs = TabStrip(
                [
                    (t.Format("PasswordHealth.FilterAll", allRows.Length), AppIcons.Shield),
                    (t.Format("PasswordHealth.FilterWeak", weakCount), AppIcons.Warning),
                    (t.Format("PasswordHealth.FilterReused", reusedCount), AppIcons.Copy),
                    (t.Format("PasswordHealth.FilterUnsecured", unsecuredCount), AppIcons.Globe),
                    (exposedLabel, AppIcons.ShieldError),
                ],
                selectedIndex: (int)filter,
                onSelected: index => setFilter((PasswordHealthFilter)index));

            var header = VStack(14, titleRow, scoreCard, filterTabs);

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
                var emptyGlyph = filter == PasswordHealthFilter.Exposed && exposure is null ? AppIcons.ShieldError : AppIcons.Checkmark;
                body = EmptyState(emptyGlyph, emptyTitle, emptyHint)
                    .VAlign(VerticalAlignment.Top).Margin(0, 16, 0, 0);
            }
            else
            {
                body = VaultListViewport(LazyVStack(filtered, row => row.Item.Id.ToString("N"),
                    (row, _) => IssueCard(t, props, row)), props.ScrollPosition).Margin(0, 16, 0, 0);
            }

            var animatedBody = Border(body).Set(host =>
            {
                if (lastAnimatedVersion.Current != tabSlideVersion.Current)
                {
                    lastAnimatedVersion.Current = tabSlideVersion.Current;
                    PanelMotion.PlayTabSlide(host, tabSlideDirection.Current);
                }
            });

            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                header.Grid(row: 0, column: 0),
                animatedBody.Grid(row: 1, column: 0)).Padding(PagePadding);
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
            var canQuickEdit = item.Editable;
            var name = BodyStrong(item.Name).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(tooltip);
            var title = RowLabel(Button(name, () => props.OpenPopout(item.Id, canQuickEdit))
                .CornerRadius(Radius).Padding(4, 3).AutomationName(item.Name).HAlign(HorizontalAlignment.Stretch)
                .HorizontalContentAlignment(HorizontalAlignment.Left));

            var website = WebsiteUri(item.Website);

            var badges = WrapActions(
                row.IsExposed ? HealthBadge(t.Get("PasswordHealth.TagExposed"), critical: true) : null,
                row.IsWeak ? HealthBadge(t.Get("PasswordHealth.TagWeak"), critical: false) : null,
                row.IsReused ? HealthBadge(t.Format("PasswordHealth.TagReused", row.ReuseCount), critical: false) : null,
                row.IsUnsecured ? HealthBadge(t.Get("PasswordHealth.TagUnsecured"), critical: false) : null);

            var trailing = HStack(4,
                website is null ? null : ActionGlyph(t.Get("Vault.OpenWebsite"), AppIcons.OpenExternal, () => OpenWebsite(website))
                    .ToolTip($"{t.Get("Vault.OpenWebsite")} ({website.Authority})"),
                ActionGlyph(
                    t.Get(canQuickEdit ? "Common.Edit" : "Vault.ViewItemShort"),
                    canQuickEdit ? AppIcons.Edit : AppIcons.Eye,
                    () => props.OpenPopout(item.Id, canQuickEdit)))
                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2);

            var grid = Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                icon,
                VStack(4,
                    title,
                    item.UserName is { Length: > 0 } username
                        ? Caption(username).Foreground(Theme.SecondaryText).TextWrapping(TextWrapping.NoWrap)
                            .TextTrimming(TextTrimming.CharacterEllipsis).Margin(4, 0, 0, 0)
                        : null,
                    badges.Margin(4, 2, 0, 0))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                trailing) with { ColumnSpacing = 8 };

            return Surface(HighlightVaultRow(Border(grid).Padding(14).CornerRadius(Radius)), 0).Margin(0, 0, 4, 8);
        }

        private static Element BuildScoreCard(UiText t, PasswordHealthSummary summary, bool exposureChecked,
            PasswordHealthFilter activeFilter, Action<PasswordHealthFilter> setFilter)
        {
            var ringBrush = summary.Grade switch
            {
                PasswordHealthGrade.Excellent => "SystemFillColorSuccessBrush",
                PasswordHealthGrade.Good => "AccentTextFillColorPrimaryBrush",
                PasswordHealthGrade.Fair => "SystemFillColorCautionBrush",
                _ => "SystemFillColorCriticalBrush",
            };
            var gradeText = t.Get(summary.Grade switch
            {
                PasswordHealthGrade.Excellent => "PasswordHealth.GradeExcellent",
                PasswordHealthGrade.Good => "PasswordHealth.GradeGood",
                PasswordHealthGrade.Fair => "PasswordHealth.GradeFair",
                _ => "PasswordHealth.GradeNeedsAttention",
            });
            var subtitle = summary.IssueItemCount == 0
                ? t.Format("PasswordHealth.ScoreSubtitleClean", summary.CheckedCount)
                : t.Format("PasswordHealth.ScoreSubtitleIssues", summary.CheckedCount, summary.IssueItemCount);

            const double ringSize = 52;
            var ring = Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                Border(null).Width(ringSize - 4).Height(ringSize - 4).CornerRadius(ringSize / 2)
                    .WithBorder(Theme.Ref("ControlStrokeColorDefaultBrush"), 3)
                    .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center).AccessibilityHidden(),
                ProgressRing(summary.Score).IsActive(true).Width(ringSize).Height(ringSize)
                    .Foreground(Theme.Ref(ringBrush)).AccessibilityHidden(),
                BodyStrong(summary.Score.ToString()).HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center)
                    .AutomationName($"{t.Get("PasswordHealth.ScoreTitle")}: {summary.Score}"))
                .Width(ringSize).Height(ringSize).VAlign(VerticalAlignment.Center);

            Element MetricPill(string label, string countText, bool hasIssue, bool critical, PasswordHealthFilter target)
            {
                var selected = activeFilter == target;
                var countBrush = !hasIssue ? "TextFillColorSecondaryBrush"
                    : critical ? "SystemFillColorCriticalBrush" : "SystemFillColorCautionBrush";
                var button = Button(VStack(1,
                    BodyStrong(countText).Foreground(Theme.Ref(countBrush)).HAlign(HorizontalAlignment.Center),
                    Caption(label).Foreground(Theme.SecondaryText).HAlign(HorizontalAlignment.Center)),
                    () => setFilter(target))
                    .SubtleButton().CornerRadius(Radius).Padding(12, 6)
                    .AutomationName($"{label}: {countText}");
                return selected ? button.Background(Theme.Ref("SubtleFillColorSecondaryBrush")) : button;
            }

            var metrics = WrapActions(
                MetricPill(t.Get("PasswordHealth.MetricWeak"), summary.WeakCount.ToString(), summary.WeakCount > 0, false, PasswordHealthFilter.Weak),
                MetricPill(t.Get("PasswordHealth.MetricReused"), summary.ReusedCount.ToString(), summary.ReusedCount > 0, false, PasswordHealthFilter.Reused),
                MetricPill(t.Get("PasswordHealth.MetricUnsecured"), summary.UnsecuredCount.ToString(), summary.UnsecuredCount > 0, false, PasswordHealthFilter.Unsecured),
                MetricPill(t.Get("PasswordHealth.MetricExposed"), exposureChecked ? summary.ExposedCount.ToString() : "—",
                    exposureChecked && summary.ExposedCount > 0, true, PasswordHealthFilter.Exposed));

            var overview = Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                ring.Grid(row: 0, column: 0),
                VStack(3,
                    BodyStrong(gradeText).TextWrapping(),
                    Caption(subtitle).Foreground(Theme.SecondaryText).TextWrapping())
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 14 };

            return Surface(TrailingActionRow(null, overview, metrics, stackBelow: 620), 14);
        }

        private static Element HealthBadge(string label, bool critical) =>
            Border(Caption(label).Foreground(Theme.Ref(critical ? "SystemFillColorCriticalBrush" : "SystemFillColorCautionBrush")))
                .Padding(8, 2).CornerRadius(4)
                .Background(Theme.Ref(critical ? "SystemFillColorCriticalBackgroundBrush" : "SystemFillColorCautionBackgroundBrush"));
    }
}
