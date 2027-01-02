using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record CodesPageProps(UiText Text, VaultSession Session, AccountProfile Account, VaultItems Vault,
        PageScrollPosition ScrollPosition, Action<string> Copy, Action<string, InfoBarSeverity> Notify,
        ElementTheme Theme, Action<Guid> Open);

    private sealed class VerificationCodesPageView : Component<CodesPageProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var (qrItem, setQrItem) = UseState<(string Name, string Uri)?>(null);
            UseEffect(() => setQrItem(null), p.Session.AccountId, p.Session.Revision);

            var items = p.Vault.Items.Where(item => item.HasTotp && !item.IsDeleted).ToArray();
            void ShowQr(VaultItem item)
            {
                try
                {
                    if (p.Session.ReadTotpUri(item.Id) is { } uri) setQrItem((item.Name, uri));
                    else p.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                {
                    p.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                }
            }

            Element content = items.Length == 0
                ? EmptyState(AppIcons.Timer, t.Get("VerificationCodes.EmptyTitle"), t.Get("VerificationCodes.Empty"))
                    .VAlign(VerticalAlignment.Top)
                : VaultListViewport(LazyVStack(items, item => item.Id.ToString("N"),
                    (item, _) => VerificationCodeCard(t, p.Session, item, p.Copy, p.Account, () => p.Open(item.Id),
                        showQr: item.CanReadSensitive ? () => ShowQr(item) : null)), p.ScrollPosition);
            var page = Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                Title(t.Get("Settings.VerificationCodes"))
                    .Grid(row: 0, column: 0),
                content.Margin(0, 16, 0, 0).Grid(row: 1, column: 0)).Padding(PagePadding);
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                page,
                qrItem is not { } activeQr ? null : QrCodeDialog.Create(t, t.Get("QrCode.TotpTitle"), activeQr.Name, t.Get("QrCode.TotpHint"),
                    activeQr.Uri, t.Get("QrCode.CopySetupUri"), p.Copy, p.Theme, () => setQrItem(null),
                    canShow: () => p.Session.IsUnlocked));
        }
    }

    private static Element CodesPage(UiText t, VaultSession session, AccountProfile account, VaultItems vault, PageScrollPosition scrollPosition,
        Action<string> copy, Action<string, InfoBarSeverity> notify, ElementTheme theme, Action<Guid> open) =>
        new ComponentElement(typeof(VerificationCodesPageView),
            new CodesPageProps(t, session, account, vault, scrollPosition, copy, notify, theme, open))
            .WithKey(session.AccountId.ToString("N"));

    private static Element VerificationCodeCard(UiText t, VaultSession session, VaultItem item, Action<string> copy,
        AccountProfile? account = null, Action? open = null, Action? showQr = null) =>
        new ComponentElement(typeof(VaultTotp), new TotpProps(t, session, session.Revision, item, copy, account, open, showQr))
            .WithKey($"{session.AccountId:N}:{item.Id:N}");

    private sealed record TotpProps(UiText Text, VaultSession Session, int Revision, VaultItem Item, Action<string> Copy,
        AccountProfile? Account, Action? Open, Action? ShowQr = null);

    private sealed class VaultTotp : Component<TotpProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var (now, setNow) = UseState(DateTimeOffset.UtcNow);
            var current = UseRef<(int Revision, long Expires, TotpCode Code)?>(null);
            var window = UseWindow();
            UseEffect(() => window is null ? () => { } : TotpClock.For(window.NativeWindow).Subscribe(setNow),
                window ?? (object)"no-window");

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

            var icon = UseMemo(() => (props.Account is { } account ? IconFor(account, props.Item, 32) : Tile(AppIcons.Timer, 32))
                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                props.Account ?? (object)"no-account", props.Item.Website ?? "", props.Item.Type,
                props.Item.CanLoadWebsiteIcon, props.Item.IsDeleted);
            var label = props.Account is null ? t.Get("VerificationCodes.Code") : props.Item.Name;
            var tooltip = props.Account is not null && props.Item.UserName is { Length: > 0 } user
                ? $"{label}\n{user}" : label;
            var name = BodyStrong(label).TextWrapping(TextWrapping.NoWrap).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(tooltip);
            var title = props.Open is null ? (Element)name : RowLabel(Button(name, props.Open)
                .CornerRadius(Radius).Padding(4, 5).AutomationName(label).HAlign(HorizontalAlignment.Stretch)
                .HorizontalContentAlignment(HorizontalAlignment.Left));
            var active = current.Current;
            var row = Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto, GridSize.Auto, GridSize.Auto], rows: [GridSize.Auto],
                icon,
                VStack(2, title, active is null
                    ? Description(props.Item.RequiresMasterPassword
                        ? t.Get("VerificationCodes.RePromptForCode")
                        : t.Get("Vault.VerificationCodeIsUnavailable")) : null)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                active is { } countdown ? CountdownRing(t, (uint)(countdown.Expires - seconds), countdown.Code.Period)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2) : null,
                active is { } value ? BodyStrong(value.Code.Value).FontSize(18).Set(control =>
                        control.FontFamily = MonoFont)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 3) : null,
                active is null ? null : HStack(2,
                    props.ShowQr is null ? null : ActionGlyph(t.Get("QrCode.ShowQrCode"), AppIcons.QrCode, props.ShowQr),
                    ActionGlyph(t.Get("Vault.CopyVerificationCode"), AppIcons.Copy, () =>
                    {
                        if (Read(DateTimeOffset.UtcNow) is { } code) props.Copy(code.Value);
                    })).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 4)) with { ColumnSpacing = 8 };
            var card = Surface(HighlightVaultRow(Border(row).Padding(14).CornerRadius(Radius)), 0);
            return props.Account is null ? card : card.Margin(0, 0, 4, 8);
        }
    }

    private sealed class TotpClock
    {
        private static readonly ConditionalWeakTable<Window, TotpClock> Clocks = new();
        private readonly AppWindow _window;
        private readonly DispatcherQueueTimer _timer;
        private Action<DateTimeOffset>? _tick;

        private TotpClock(Window window)
        {
            _window = window.AppWindow;
            _timer = window.DispatcherQueue.CreateTimer();
            _timer.IsRepeating = false;
            _timer.Tick += (_, _) => PublishAndSchedule();
        }

        internal static TotpClock For(Window window) => Clocks.GetValue(window, static item => new(item));

        internal Action Subscribe(Action<DateTimeOffset> tick)
        {
            if (_tick is null)
            {
                try { _window.Changed += OnWindowChanged; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }
            _tick += tick;
            var now = DateTimeOffset.UtcNow;
            tick(now);
            if (!_timer.IsRunning && IsVisible) Schedule(now);
            return () =>
            {
                _tick -= tick;
                if (_tick is not null) return;
                try { _window.Changed -= OnWindowChanged; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                _timer.Stop();
            };
        }

        private bool IsVisible
        {
            get
            {
                try
                {
                    return _window.IsVisible
                        && _window.Presenter is not OverlappedPresenter { State: OverlappedPresenterState.Minimized };
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException)
                {
                    return false;
                }
            }
        }

        private void OnWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
        {
            if (!IsVisible) _timer.Stop();
            else if (!_timer.IsRunning) PublishAndSchedule();
        }

        private void PublishAndSchedule()
        {
            if (_tick is null || !IsVisible) return;
            var now = DateTimeOffset.UtcNow;
            _tick(now);
            if (_tick is not null) Schedule(now);
        }

        private void Schedule(DateTimeOffset now)
        {
            var untilNextSecond = 1000 - now.ToUnixTimeMilliseconds() % 1000;
            _timer.Interval = TimeSpan.FromMilliseconds(Math.Max(15, untilNextSecond));
            _timer.Start();
        }
    }

    private static Element CountdownRing(UiText t, uint remaining, uint period)
    {
        const double size = 32;
        var label = t.Format("VerificationCodes.SecondsRemaining", remaining);
        return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
            Border(null).Width(size - 2).Height(size - 2).CornerRadius(size / 2)
                .WithBorder(Theme.Ref("ControlStrokeColorDefaultBrush"), 2)
                .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center).AccessibilityHidden(),
            ProgressRing(100d * remaining / period).IsActive(true).Width(size).Height(size)
                .AccessibilityHidden(),
            Caption(remaining.ToString()).TextTrimming(TextTrimming.CharacterEllipsis).HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center)
                .AutomationName(label)).Width(size).Height(size).ToolTip(label);
    }
}
