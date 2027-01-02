using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record ItemShareProps(UiText Text, VaultSession Session, VaultItem Item,
        Action<string> Copy, Action<string, InfoBarSeverity> Notify, ElementTheme Theme, Action Close);

    private sealed class ItemShareDialog : Component<ItemShareProps>
    {
        private static readonly int[] ExpiryHours = [1, 24, 48, 72, 168, 336, 720];

        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var (recipients, setRecipients) = UseState("");
            var (expiry, setExpiry) = UseState(4);
            var (oneTime, setOneTime) = UseState(false);
            var (links, setLinks) = UseState<SendEntry[]?>(null);
            var (revoke, setRevoke) = UseState<Guid?>(null);
            var (busy, setBusy) = UseState(false);
            var pending = UseRef(false);
            var lifetime = UseRef<CancellationTokenSource?>(null);
            var recipientsInput = this.UseElementRef<TextBox>();

            UseEffect(() =>
            {
                var source = new CancellationTokenSource();
                lifetime.Current = source;
                _ = Run(Refresh);
                return () =>
                {
                    lifetime.Current = null;
                    source.Cancel();
                    source.Dispose();
                };
            }, []);

            async Task Run(Func<CancellationToken, Task> operation)
            {
                if (pending.Current || lifetime.Current is not { } source) return;
                var cancellation = source.Token;
                pending.Current = true;
                setBusy(true);
                try { await operation(cancellation); }
                catch (Exception error) when (error is SendInputException or SendPolicyException or VaultInputException or BitwardenException or CryptographicException
                    or HttpRequestException or IOException or FormatException or OperationCanceledException)
                {
                    if (!cancellation.IsCancellationRequested)
                        p.Notify(error is SendPolicyException
                            ? t.Get("Send.PolicyRejected")
                            : error is SendInputException ? t.Get("Sharing.InvalidShareInput")
                            : t.Get("Sharing.SharingFailed"), InfoBarSeverity.Error);
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "ItemShareDialog.Run");
                    if (!cancellation.IsCancellationRequested)
                        p.Notify(t.Get("Sharing.SharingFailed"), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = false;
                    if (!cancellation.IsCancellationRequested) setBusy(false);
                }
            }

            async Task Refresh(CancellationToken cancellation)
            {
                var entries = await p.Session.ListItemSendsAsync(p.Item.Id, cancellation);
                if (!cancellation.IsCancellationRequested)
                    setLinks(entries.Where(link => !link.Inactive).OrderBy(link => link.ExpiresAt ?? link.DeletesAt).ToArray());
            }

            async Task Create(CancellationToken cancellation)
            {
                var addresses = recipientsInput.Current?.Text ?? recipients;
                if (string.IsNullOrWhiteSpace(addresses)) return;
                var created = await p.Session.ShareItemAsync(p.Item.Id, p.Item.Modified, addresses,
                    TimeSpan.FromHours(ExpiryHours[expiry]), oneTime, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setLinks((links ?? []).Append(created.Entry).OrderBy(link => link.ExpiresAt ?? link.DeletesAt).ToArray());
                setRecipients("");
                p.Copy(created.Link);
            }

            async Task CopyLink(Guid id, CancellationToken cancellation)
            {
                var link = await p.Session.SendLinkAsync(id, cancellation);
                if (!cancellation.IsCancellationRequested) p.Copy(link);
            }

            async Task Revoke(Guid id, CancellationToken cancellation)
            {
                await p.Session.DeleteSendAsync(id, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setLinks(links?.Where(link => link.Id != id).ToArray());
                setRevoke(null);
                p.Notify(t.Get("Sharing.ShareLinkRevoked"), InfoBarSeverity.Success);
            }

            string FormatHours(int hours) => hours >= 24 && hours % 24 == 0
                ? (hours / 24 == 1 ? t.Get("Sharing.LifetimeDaysOne") : t.Format("Sharing.LifetimeDays", hours / 24))
                : (hours == 1 ? t.Get("Sharing.LifetimeHoursOne") : t.Format("Sharing.LifetimeHours", hours));

            var policy = p.Session.GetSendRestrictions();
            var policyHours = p.Session.ItemSharePolicyHours;
            var activeLinks = (links ?? []).Select(link =>
            {
                var end = (link.ExpiresAt ?? link.DeletesAt)?.ToLocalTime().ToString("g");
                return Surface(VStack(6, BodyStrong(link.Recipients ?? link.Name).TextWrapping(),
                    end is null ? null : Description(t.Format("Sharing.Expiration", end)),
                    revoke == link.Id
                        ? HStack(8, Button(t.Get("Sharing.ConfirmRevoke"), () => _ = Run(token => Revoke(link.Id, token)))
                                .AutomationName(t.Get("Sharing.ConfirmRevoke")).CornerRadius(Radius).IsEnabled(!busy),
                            Button(t.Get("Common.Cancel"), () => setRevoke(null))
                                .AutomationName(t.Get("Common.Cancel")).CornerRadius(Radius).IsEnabled(!busy))
                        : HStack(8, IconButton(t.Get("Sharing.CopyLink"), AppIcons.Copy, () => _ = Run(token => CopyLink(link.Id, token)))
                                .IsEnabled(!busy && policy.AllowsType(2)),
                            IconButton(t.Get("Sharing.Revoke"), AppIcons.Delete, () => setRevoke(link.Id)).IsEnabled(!busy))))
                    .WithKey(link.Id.ToString("N"));
            }).ToArray();
            var content = FadeScrollList(VStack(12,
                BodyStrong(p.Item.Name).TextWrapping(),
                Description(t.Get("Sharing.VerifiedRecipientsHint")),
                TextBox(recipients, setRecipients, header: t.Get("Sharing.RecipientEmailsCommaSeparated"))
                    .Ref(recipientsInput).CornerRadius(Radius).IsEnabled(!busy)
                    .Set(control => { control.MaxLength = 2500; EnterToSubmit.Bind(control, () => _ = Run(Create)); }),
                policy.RecipientDomains is { Length: > 0 } domains
                    ? Description(t.Format("Send.PolicyDomains", domains)).TextWrapping() : null,
                policyHours is { } hours
                    ? Description(t.Format("Sharing.OrganizationLifetime", FormatHours(hours)))
                    : ComboBox(ExpiryHours.Select(FormatHours).ToArray(), expiry, value =>
                        { if (value >= 0 && value < ExpiryHours.Length) setExpiry(value); })
                        .Header(t.Get("Sharing.LinkExpiresAfter")).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(oneTime, setOneTime, t.Get("Sharing.OneTimeShare")).IsEnabled(!busy),
                HStack(8, IconButton(t.Get("Sharing.CopyShareLink"), AppIcons.Copy, () => _ = Run(Create))
                        .AccentButton().IsEnabled(!busy && policy.AllowsType(2) && !string.IsNullOrWhiteSpace(recipients)),
                    busy ? BusyRing() : null),
                HStack(8, Subtitle(t.Get("Sharing.ActiveLinks")).VAlign(VerticalAlignment.Center),
                    ActionGlyph(t.Get("Sharing.RefreshLinks"), AppIcons.Refresh, () => _ = Run(Refresh)).IsEnabled(!busy)),
                links is { Length: 0 } ? Description(t.Get("Sharing.ThisItemHasNoActiveLinks")) : null,
                VStack(8, activeLinks)), maxHeight: 480);
            return DialogChrome.Create(t, t.Get("Sharing.ShareViaLink"), content, p.Theme)
                .Closed(_ => p.Close());
        }
    }
}
