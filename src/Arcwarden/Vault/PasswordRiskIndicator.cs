using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record LoginPasswordDetailProps(UiText Text, string Label, VaultSession Session, Guid ItemId,
        int Revision, bool AutomaticExposureCheck, Func<string?> Read, Action<string> Copy,
        Action<string, InfoBarSeverity> Notify);

    private enum ExposureStatus { Ready, Checking, Exposed, NoMatch, Failed }

    private sealed class LoginPasswordDetailField : Component<LoginPasswordDetailProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var (revealed, setRevealed) = UseState<string?>(null);
            var (localResult, setLocalResult) = UseState<(int Revision, LoginPasswordRisk Risk)?>(null);
            var (request, setRequest) = UseState<(int Revision, int Attempt)?>(null);
            var (exposureResult, setExposureResult) = UseState<(int Revision, int Attempt, ExposureStatus Status)?>(null);
            var attempt = request is { } manual && manual.Revision == props.Revision ? manual.Attempt : 0;
            var offline = props.Session.IsOffline;
            var shouldCheck = !offline && (props.AutomaticExposureCheck || attempt > 0);
            var exposure = !shouldCheck ? ExposureStatus.Ready
                : exposureResult is { } answer && answer.Revision == props.Revision && answer.Attempt == attempt ? answer.Status
                : ExposureStatus.Checking;
            var localRisk = localResult is { } local && local.Revision == props.Revision ? local.Risk : LoginPasswordRisk.None;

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
                    catch (Exception error) { CrashGuard.Record(error, "PasswordRiskIndicator.CheckLocal"); }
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
                            SharedExposureClient, cancellation).ConfigureAwait(false);
                        status = exposed switch { true => ExposureStatus.Exposed, false => ExposureStatus.NoMatch, _ => ExposureStatus.Ready };
                    }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested
                        || props.Session.Revision != props.Revision || !props.Session.IsUnlocked) { return; }
                    catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException
                        or BitwardenException or CryptographicException or FormatException)
                    {
                        status = ExposureStatus.Failed;
                    }
                    catch (Exception error)
                    {
                        CrashGuard.Record(error, "PasswordRiskIndicator.CheckExposure");
                        status = ExposureStatus.Failed;
                    }
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!cancellation.IsCancellationRequested && props.Session.Revision == props.Revision)
                            setExposureResult((props.Revision, attempt, status));
                    });
                }
            }, props.Session, props.ItemId, props.Revision, shouldCheck, attempt);

            string? Read()
            {
                try
                {
                    if (props.Read() is { } value) return value;
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                props.Notify(t.Get("Vault.CouldNotReadThisField"), InfoBarSeverity.Error);
                return null;
            }

            Element exposureAction = exposure == ExposureStatus.Checking
                ? Border(BusyRing()).Width(ActionGlyphSize).Height(ActionGlyphSize)
                    .ToolTip(t.Get("Vault.CheckingPasswordExposure"))
                : ActionGlyph(t.Get("PasswordHealth.CheckBreaches"), AppIcons.ShieldError, () =>
                {
                    if (!props.Session.IsOffline && props.Session.Revision == props.Revision)
                        setRequest((props.Revision, attempt + 1));
                })
                .IsEnabled(!offline)
                .Foreground(exposure == ExposureStatus.Exposed
                    ? Theme.Ref("SystemFillColorCriticalBrush")
                    : Theme.Ref("TextFillColorPrimaryBrush"));

            var field = DetailField(props.Label, revealed ?? SecretMask, HStack(2,
                SecretVisibility(t, revealed is not null, () => setRevealed(revealed is null ? Read() : null)),
                exposureAction,
                ActionGlyph(t.Get("Common.Copy"), AppIcons.Copy, () =>
                {
                    if (Read() is { } value) props.Copy(value);
                })));

            var warning = exposure == ExposureStatus.Exposed ? t.Get("Vault.PasswordExposureFound") : localRisk switch
            {
                LoginPasswordRisk.None => null,
                LoginPasswordRisk.Weak => t.Get("Vault.WeakPassword"),
                LoginPasswordRisk.Reused => t.Get("Vault.ReusedPassword"),
                _ => t.Get("Vault.WeakAndReusedPassword"),
            };
            var warningBrush = exposure == ExposureStatus.Exposed
                ? "SystemFillColorCriticalBrush"
                : "SystemFillColorCautionBrush";
            var warningGlyph = exposure == ExposureStatus.Exposed ? AppIcons.ShieldError : AppIcons.Warning;

            var (statusGlyph, statusText, statusBrush) = exposure switch
            {
                ExposureStatus.Checking => (null, t.Get("Vault.CheckingPasswordExposure"), (string?)null),
                ExposureStatus.NoMatch when attempt > 0 => (AppIcons.Checkmark, t.Get("Vault.NoKnownPasswordExposure"), "SystemFillColorSuccessBrush"),
                ExposureStatus.Failed => (AppIcons.ErrorCircle, t.Get("Vault.PasswordExposureFailed"), "SystemFillColorCautionBrush"),
                _ => (null, null, null),
            };

            if (warning is null && statusText is null) return field;

            return VStack(4,
                field,
                warning is null ? null : StatusLine(warningGlyph, warning, warningBrush),
                statusText is null ? null : StatusLine(statusGlyph, statusText, statusBrush));

            static Element StatusLine(string? glyph, string text, string? brushKey)
            {
                var caption = Caption(text).TextWrapping();
                var styledText = brushKey is null
                    ? caption.Foreground(Theme.SecondaryText)
                    : caption.Foreground(Theme.Ref(brushKey));
                if (glyph is null) return styledText;
                var icon = Caption(glyph).Set(tb =>
                {
                    tb.FontFamily = IconFont;
                    tb.FontSize = 12;
                }).VAlign(VerticalAlignment.Center);
                var styledIcon = brushKey is null
                    ? icon.Foreground(Theme.SecondaryText)
                    : icon.Foreground(Theme.Ref(brushKey));
                return Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    styledIcon.Grid(row: 0, column: 0),
                    styledText.Grid(row: 0, column: 1)) with { ColumnSpacing = 6 };
            }
        }
    }
}
