using System.Security.Cryptography;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record ItemShareProps(VaultProps Vault, VaultItem Item, Action Close);

    private sealed class ItemShareDialog : Component<ItemShareProps>
    {
        private static readonly int[] ExpiryHours = [1, 24, 48, 72, 168, 336, 720];

        public override Element Render()
        {
            var p = Props;
            var vault = p.Vault;
            var t = vault.Text;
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
                catch (Exception error) when (error is SendInputException or VaultInputException or BitwardenException or CryptographicException
                    or HttpRequestException or FormatException or OperationCanceledException)
                {
                    if (!cancellation.IsCancellationRequested)
                        vault.Notify(error is SendInputException
                            ? t.Choose("请检查接收者邮箱和链接有效期。", "Check the recipient emails and link expiration.")
                            : t.Choose("无法完成分享操作。请检查项目权限、账户策略和服务器版本。",
                                "The sharing operation failed. Check item permissions, account policy, and server version."), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = false;
                    if (!cancellation.IsCancellationRequested) setBusy(false);
                }
            }

            async Task Refresh(CancellationToken cancellation)
            {
                var entries = await vault.Session.ListItemSendsAsync(p.Item.Id, cancellation);
                if (!cancellation.IsCancellationRequested)
                    setLinks(entries.Where(link => !link.Inactive).OrderBy(link => link.ExpiresAt ?? link.DeletesAt).ToArray());
            }

            async Task Create(CancellationToken cancellation)
            {
                var addresses = recipientsInput.Current?.Text ?? recipients;
                if (string.IsNullOrWhiteSpace(addresses)) return;
                var created = await vault.Session.ShareItemAsync(p.Item.Id, p.Item.Modified, addresses,
                    TimeSpan.FromHours(ExpiryHours[expiry]), oneTime, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setLinks((links ?? []).Append(created.Entry).OrderBy(link => link.ExpiresAt ?? link.DeletesAt).ToArray());
                setRecipients("");
                vault.Copy(created.Link);
            }

            async Task CopyLink(Guid id, CancellationToken cancellation)
            {
                var link = await vault.Session.SendLinkAsync(id, cancellation);
                if (!cancellation.IsCancellationRequested) vault.Copy(link);
            }

            async Task Revoke(Guid id, CancellationToken cancellation)
            {
                await vault.Session.DeleteSendAsync(id, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setLinks(links?.Where(link => link.Id != id).ToArray());
                setRevoke(null);
                vault.Notify(t.Choose("已撤销分享链接。", "Share link revoked."), InfoBarSeverity.Success);
            }

            string FormatHours(int hours) => hours >= 24 && hours % 24 == 0
                ? t.Choose($"{hours / 24} 天", hours == 24 ? "1 day" : $"{hours / 24} days")
                : t.Choose($"{hours} 小时", hours == 1 ? "1 hour" : $"{hours} hours");

            var policyHours = vault.Session.ItemSharePolicyHours;
            var activeLinks = (links ?? []).Select(link =>
            {
                var end = (link.ExpiresAt ?? link.DeletesAt)?.ToLocalTime().ToString("g");
                return Surface(VStack(6, BodyStrong(link.Recipients ?? link.Name).TextWrapping(),
                    end is null ? null : Description(t.Choose($"到期时间 {end}", $"Expires {end}")),
                    revoke == link.Id
                        ? HStack(8, Button(t.Choose("确认撤销", "Confirm revoke"), () => _ = Run(token => Revoke(link.Id, token)))
                                .AutomationName(t.Choose("确认撤销", "Confirm revoke")).CornerRadius(Radius).IsEnabled(!busy),
                            Button(t.Choose("取消", "Cancel"), () => setRevoke(null))
                                .AutomationName(t.Choose("取消", "Cancel")).CornerRadius(Radius).IsEnabled(!busy))
                        : HStack(8, IconButton(t.Choose("复制链接", "Copy link"), "\uE8C8", () => _ = Run(token => CopyLink(link.Id, token)))
                                .IsEnabled(!busy),
                            IconButton(t.Choose("撤销", "Revoke"), "\uE74D", () => setRevoke(link.Id)).IsEnabled(!busy))))
                    .WithKey(link.Id.ToString("N"));
            }).ToArray();
            var content = ScrollView(VStack(12,
                BodyStrong(p.Item.Name).TextWrapping(),
                Description(t.Choose("接收者需验证邮箱才能查看项目副本。副本不包含附件、通行密钥或密码历史。",
                    "Recipients verify their email to view a copy of this item. Attachments, passkeys, and password history are excluded.")),
                TextBox(recipients, setRecipients, header: t.Choose("接收者邮箱（逗号分隔）", "Recipient emails (comma separated)"))
                    .Ref(recipientsInput).CornerRadius(Radius).IsEnabled(!busy)
                    .Set(control => { control.MaxLength = 2500; EnterToSubmit.Bind(control, () => _ = Run(Create)); }),
                policyHours is { } hours
                    ? Description(t.Choose($"组织规定链接有效期为 {FormatHours(hours)}。", $"Your organization sets the link lifetime to {FormatHours(hours)}."))
                    : ComboBox(ExpiryHours.Select(FormatHours).ToArray(), expiry, value =>
                        { if (value >= 0 && value < ExpiryHours.Length) setExpiry(value); })
                        .Header(t.Choose("链接有效期", "Link expires after")).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(oneTime, setOneTime, t.Choose("仅可访问一次", "One-time share")).IsEnabled(!busy),
                HStack(8, IconButton(t.Choose("复制分享链接", "Copy share link"), "\uE8C8", () => _ = Run(Create))
                        .AccentButton().IsEnabled(!busy && !string.IsNullOrWhiteSpace(recipients)), busy ? BusyRing() : null),
                HStack(8, Subtitle(t.Choose("有效链接", "Active links")).VAlign(VerticalAlignment.Center),
                    ActionGlyph(t.Choose("刷新链接", "Refresh links"), "\uE72C", () => _ = Run(Refresh)).IsEnabled(!busy)),
                links is { Length: 0 } ? Description(t.Choose("此项目没有有效链接。", "This item has no active links.")) : null,
                VStack(8, activeLinks))).MaxHeight(480);
            return (ContentDialog(t.Choose("通过链接分享", "Share via link"), content, "").Closed(_ => p.Close()) with
            {
                IsOpen = true,
                CloseButtonText = t.Choose("完成", "Done"),
                DefaultButton = ContentDialogButton.None,
            }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = vault.Generator.Theme);
        }
    }
}
