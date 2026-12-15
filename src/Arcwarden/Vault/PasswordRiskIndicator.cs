using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record PasswordRiskProps(UiText Text, VaultSession Session, Guid ItemId, int Revision, Action? Edit,
        bool AutomaticExposureCheck, IReadOnlyList<VaultWebsite> Websites);

    private enum ExposureStatus { Ready, Checking, Exposed, NoMatch, Failed }

    private sealed class PasswordRiskIndicator : Component<PasswordRiskProps>
    {
        private static readonly PasswordExposureClient ExposureClient = new();

        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var (localResult, setLocalResult) = UseState<(int Revision, LoginPasswordRisk Risk)?>(null);
            var (request, setRequest) = UseState<(int Revision, int Attempt)?>(null);
            var (exposureResult, setExposureResult) = UseState<(int Revision, int Attempt, ExposureStatus Status)?>(null);
            var (selectedSite, selectSite) = UseState(0);
            var attempt = request is { } manual && manual.Revision == props.Revision ? manual.Attempt : 0;
            var offline = props.Session.IsOffline;
            var shouldCheck = !offline && (props.AutomaticExposureCheck || attempt > 0);
            var exposure = !shouldCheck ? ExposureStatus.Ready
                : exposureResult is { } answer && answer.Revision == props.Revision && answer.Attempt == attempt ? answer.Status
                : ExposureStatus.Checking;
            var localRisk = localResult is { } local && local.Revision == props.Revision ? local.Risk : LoginPasswordRisk.None;
            var targets = UseMemo(() => PasswordChangeTarget.FromWebsites(props.Websites), props.Websites);
            var target = targets.Length == 0 ? null : targets[Math.Min(selectedSite, targets.Length - 1)];

            UseEffect(() =>
            {
                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = CheckLocalAsync();
                return () =>
                {
                    source.Cancel();
                    source.Dispose();
                };

                async Task CheckLocalAsync()
                {
                    try
                    {
                        var risk = await props.Session.CheckLoginPasswordAsync(props.ItemId, props.Revision, cancellation).ConfigureAwait(false);
                        if (risk is null || cancellation.IsCancellationRequested) return;
                        dispatcher.TryEnqueue(() =>
                        {
                            if (!cancellation.IsCancellationRequested && props.Session.Revision == props.Revision)
                                setLocalResult((props.Revision, risk.Value));
                        });
                    }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                }
            }, props.Session, props.ItemId, props.Revision);

            UseEffect(() =>
            {
                if (!shouldCheck) return () => { };
                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = CheckExposureAsync();
                return () =>
                {
                    source.Cancel();
                    source.Dispose();
                };

                async Task CheckExposureAsync()
                {
                    ExposureStatus status;
                    try
                    {
                        var exposed = await props.Session.CheckLoginPasswordExposureAsync(props.ItemId, props.Revision,
                            ExposureClient, cancellation).ConfigureAwait(false);
                        status = exposed switch { true => ExposureStatus.Exposed, false => ExposureStatus.NoMatch, _ => ExposureStatus.Ready };
                    }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested
                        || props.Session.Revision != props.Revision || !props.Session.IsUnlocked) { return; }
                    catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException
                        or BitwardenException or CryptographicException or FormatException)
                    {
                        status = ExposureStatus.Failed;
                    }
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!cancellation.IsCancellationRequested && props.Session.Revision == props.Revision)
                            setExposureResult((props.Revision, attempt, status));
                    });
                }
            }, props.Session, props.ItemId, props.Revision, shouldCheck, attempt);

            var warning = exposure == ExposureStatus.Exposed ? t.Get("Vault.PasswordExposureFound") : localRisk switch
            {
                LoginPasswordRisk.None => null,
                LoginPasswordRisk.Weak => t.Get("Vault.WeakPassword"),
                LoginPasswordRisk.Reused => t.Get("Vault.ReusedPassword"),
                _ => t.Get("Vault.WeakAndReusedPassword"),
            };
            var lookupStatus = exposure switch
            {
                ExposureStatus.Checking => t.Get("Vault.CheckingPasswordExposure"),
                ExposureStatus.NoMatch when attempt > 0 => t.Get("Vault.NoKnownPasswordExposure"),
                ExposureStatus.Failed => t.Get("Vault.PasswordExposureFailed"),
                _ => null,
            };
            var showLookup = !offline && exposure is ExposureStatus.Ready or ExposureStatus.Failed;
            if (warning is null && lookupStatus is null && !showLookup) return Description("").IsVisible(false);

            return VStack(8,
                warning is null ? null : Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    Glyph("\uE7BA", 15).VAlign(VerticalAlignment.Center).Margin(0, 0, 8, 0).Grid(row: 0, column: 0),
                    Description(warning).TextWrapping().VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)),
                warning is null || props.Edit is null ? null : VStack(6,
                    targets.Length > 1 ? Choice(t.Get("Vault.PasswordChangeWebsite"),
                        targets.Select(site => site.Home.Authority).ToArray(), selectedSite, index =>
                        {
                            if (index >= 0 && index < targets.Length) selectSite(index);
                        }).HAlign(HorizontalAlignment.Left) : null,
                    HStack(6,
                        target is null ? null : Button(t.Get("Vault.ChangePassword"), () => Navigate(target.Change))
                            .ToolTip(target.Home.Authority),
                        target is null ? null : ActionGlyph(t.Get("Vault.OpenPasswordChangeWebsite"), "\uE8A7", () => Navigate(target.Home)),
                        Button(t.Get("Common.Edit"), props.Edit))),
                lookupStatus is null ? null : Description(lookupStatus).TextWrapping(),
                showLookup ? Button(t.Get("Vault.CheckPasswordExposure"), () =>
                {
                    if (!props.Session.IsOffline && props.Session.Revision == props.Revision)
                        setRequest((props.Revision, attempt + 1));
                }).HAlign(HorizontalAlignment.Left).ToolTip(t.Get("Vault.CheckPasswordExposureHint")) : null);

            void Navigate(Uri website)
            {
                if (props.Session.Revision == props.Revision && props.Session.CanCheckLoginPassword(props.ItemId)) OpenWebsite(website);
            }
        }
    }
}
