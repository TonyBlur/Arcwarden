using System.Security.Cryptography;
using Bytewarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private static Element CodesPage(UiText t, VaultSession session, AccountProfile account, VaultItems vault, Action<string> copy)
    {
        var items = vault.Items.Where(item => item.HasTotp).ToArray();
        return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
            VStack(6,
                Title(t.Choose("动态验证码", "Verification codes")),
                Description(t.Choose("查看和复制密码库里的动态验证码。", "View and copy verification codes from your vault.")))
                .Grid(row: 0, column: 0),
            LazyVStack(items, item => item.Id.ToString("N"),
                (item, _) => VerificationCodeCard(t, session, item, copy, account).Margin(0, 0, 4, 8))
                .Margin(0, 16, 0, 0).Grid(row: 1, column: 0)).Padding(24);
    }

    private static Element VerificationCodeCard(UiText t, VaultSession session, VaultItem item, Action<string> copy,
        AccountProfile? account = null) =>
        Surface(new ComponentElement(typeof(VaultTotp), new TotpProps(t, session, session.Revision, item, copy, account))
            .WithKey($"{session.AccountId:N}:{item.Id:N}"), 14);

    private sealed record TotpProps(UiText Text, VaultSession Session, int Revision, VaultItem Item, Action<string> Copy,
        AccountProfile? Account);

    private sealed class VaultTotp : Component<TotpProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var (now, setNow) = UseState(DateTimeOffset.UtcNow);
            var current = UseRef<(int Revision, long Expires, TotpCode Code)?>(null);
            UseEffect(() =>
            {
                var timer = DispatcherQueue.GetForCurrentThread().CreateTimer();
                timer.IsRepeating = false;
                void Schedule(DateTimeOffset time)
                {
                    var untilNextSecond = 1000 - time.ToUnixTimeMilliseconds() % 1000;
                    timer.Interval = TimeSpan.FromMilliseconds(Math.Max(15, untilNextSecond));
                    timer.Start();
                }
                timer.Tick += (_, _) =>
                {
                    var time = DateTimeOffset.UtcNow;
                    setNow(time);
                    Schedule(time);
                };
                Schedule(DateTimeOffset.UtcNow);
                return timer.Stop;
            });

            TotpCode? Read(DateTimeOffset time)
            {
                try { return props.Session.ReadTotp(props.Item.Id, time); }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                { return null; }
            }

            var seconds = now.ToUnixTimeSeconds();
            if (current.Current is not { } sample || sample.Revision != props.Revision
                || seconds >= sample.Expires || seconds < sample.Expires - sample.Code.Period)
            {
                current.Current = Read(now) is { } next
                    ? (props.Revision, seconds + next.SecondsRemaining, next)
                    : null;
            }

            var label = props.Account is null ? t.Choose("动态验证码（TOTP）", "Verification code (TOTP)") : props.Item.Name;
            var caption = VStack(2, BodyStrong(label).TextTrimming(TextTrimming.CharacterEllipsis),
                props.Account is not null && props.Item.UserName is { Length: > 0 } user
                    ? Caption(user).Foreground(Theme.SecondaryText).TextTrimming(TextTrimming.CharacterEllipsis) : null);
            if (current.Current is not { } active)
                return VStack(6, caption, Description(t.Choose("无法读取验证码。", "Verification code is unavailable.")));

            var remaining = (int)(active.Expires - seconds);
            return Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                props.Account is { } account ? IconFor(account, props.Item, 40).Margin(0, 0, 12, 0)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0) : null,
                VStack(4, caption, Subtitle(active.Code.Value).Set(control =>
                    control.FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas")))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                HStack(6, CountdownRing(t, remaining, active.Code.Period),
                    ActionGlyph(t.Choose("复制验证码", "Copy verification code"), "\uE8C8", () =>
                    {
                        if (Read(DateTimeOffset.UtcNow) is { } code) props.Copy(code.Value);
                    }).VAlign(VerticalAlignment.Center)).Margin(6, 0, 0, 0)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2));
        }
    }

    private static Element CountdownRing(UiText t, int remaining, int period)
    {
        const double size = 32;
        var label = t.Choose($"剩余 {remaining} 秒", $"{remaining} seconds remaining");
        return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
            Border(null).Width(size - 2).Height(size - 2).CornerRadius(size / 2)
                .WithBorder(Theme.Ref("ControlStrokeColorDefaultBrush"), 2)
                .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center).AccessibilityHidden(),
            ProgressRing(100d * remaining / period).IsActive(true).Width(size).Height(size)
                .AccessibilityHidden(),
            Caption(remaining.ToString()).HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center)
                .AutomationName(label)).Width(size).Height(size).ToolTip(label);
    }
}
