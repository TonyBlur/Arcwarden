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
    private const string DeviceRequests = "device-login-requests";

    private sealed record DeviceLoginProps(UiText Text, AccountProfile Account, VaultSession Session, Guid DeviceId, int Revision,
        PageScrollPosition ScrollPosition, Action Back, Func<bool> IsCurrent, Action<string, InfoBarSeverity> Notify,
        Action<Guid> RemoveNotification);

    private sealed class DeviceLoginPage : Component<DeviceLoginProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var (requests, setRequests) = UseState<DeviceLoginRequest[]?>(null);
            var (devices, setDevices) = UseState<AccountDevice[]?>(null);
            var (devicesFailed, setDevicesFailed) = UseState(false);
            var (loadingDevices, setLoadingDevices) = UseState(false);
            var fetchingDevices = UseRef(false);
            var scroll = this.UseElementRef<ScrollViewer>();
            var (reviewed, review) = UseState<DeviceLoginRequest?>(null);
            var (fingerprintMatched, setFingerprintMatched) = UseState(false);
            var (busy, setBusy) = UseState(false);
            var (loadFailed, setLoadFailed) = UseState(false);
            var running = UseRef(false);
            var lifetime = UseMemo(() => new CancellationTokenSource(), []);
            var token = UseMemo(() => lifetime.Token, lifetime);
            var offline = p.Session.IsOffline;
            bool Current() => !token.IsCancellationRequested && p.IsCurrent();
            UseEffect(() => () =>
            {
                lifetime.Cancel();
                lifetime.Dispose();
            }, lifetime);

            async Task LoadDevicesAsync()
            {
                if (!Current() || fetchingDevices.Current || p.Session.IsOffline) return;
                fetchingDevices.Current = true;
                setLoadingDevices(true);
                try
                {
                    var latest = await p.Session.ReadAccountDevicesAsync(p.DeviceId, token);
                    if (!Current()) return;
                    setDevices(latest);
                    setDevicesFailed(false);
                }
                catch (Exception error) when (IsRequestError(error))
                {
                    if (!Current()) return;
                    setDevices(null);
                    setDevicesFailed(true);
                }
                finally
                {
                    fetchingDevices.Current = false;
                    if (Current()) setLoadingDevices(false);
                }
            }

            void SelectRequest(DeviceLoginRequest request)
            {
                if (!Current() || running.Current) return;
                review(request);
                setFingerprintMatched(false);
                scroll.Current?.ChangeView(0, 0, null);
            }

            async Task RunAsync(DeviceLoginRequest? request = null, bool approve = false)
            {
                if (!Current() || running.Current || p.Session.IsOffline) return;
                running.Current = true;
                setBusy(true);
                setLoadFailed(false);
                try
                {
                    if (request is not null)
                    {
                        try
                        {
                            await p.Session.RespondToDeviceLoginAsync(request, p.DeviceId, approve, token);
                            if (Current())
                            {
                                p.RemoveNotification(request.Id);
                                p.Notify(t.Get(approve ? "DeviceLogin.Approved" : "DeviceLogin.Denied"), InfoBarSeverity.Success);
                            }
                        }
                        catch (Exception error) when (IsRequestError(error))
                        {
                            if (Current()) p.Notify(t.Get("DeviceLogin.ResponseUnconfirmed"), InfoBarSeverity.Error);
                        }
                        if (!Current()) return;
                        review(null);
                        setFingerprintMatched(false);
                    }
                    var latest = await p.Session.ReadDeviceLoginRequestsAsync(token);
                    if (!Current()) return;
                    setRequests(latest);
                    if (reviewed is not null && !latest.Contains(reviewed))
                    {
                        review(null);
                        setFingerprintMatched(false);
                    }
                }
                catch (Exception error) when (IsRequestError(error))
                {
                    if (Current())
                    {
                        setRequests(null);
                        setLoadFailed(true);
                        review(null);
                        setFingerprintMatched(false);
                    }
                }
                finally
                {
                    running.Current = false;
                    if (Current())
                    {
                        setBusy(false);
                        if (request is not null) _ = LoadDevicesAsync();
                    }
                }
            }

            Task RefreshAsync() => Task.WhenAll(RunAsync(), LoadDevicesAsync());
            UseEffect(() => { _ = RefreshAsync(); }, p.Revision, offline);

            var title = t.Get("DeviceLogin.Devices");
            var header = TrailingActionRow(ActionGlyph(t.Get("DeviceLogin.Back"), AppIcons.Back, p.Back),
                Title(title).TextWrapping(), IconButton(t.Get("Common.Refresh"), AppIcons.Sync, () => _ = RefreshAsync())
                    .IsEnabled(!busy && !loadingDevices && !offline), stackBelow: 320);
            Element list = offline
                ? EmptyState(AppIcons.WifiOff, null, t.Get("Vault.OperationNeedsConnection"))
                : loadFailed ? EmptyState(AppIcons.Warning, null, t.Get("DeviceLogin.LoadFailed"))
                : requests is not { Length: > 0 }
                    ? busy
                        ? Surface(HStack(8, BusyRing(), Description(t.Get("DeviceLogin.Checking"))))
                        : EmptyState(AppIcons.Desktop, null, t.Get("DeviceLogin.None"))
                    : VStack(6, requests.Select(request =>
                        SettingsLinkRow(AppIcons.OpenExternal, Device(request), RequestMetadata(request),
                            t.Format("DeviceLogin.ReviewDevice", Device(request)), () => SelectRequest(request))
                            .IsEnabled(!busy).WithKey(request.Id.ToString("N"))).ToArray());

            Element? details = null;
            if (!offline && reviewed is { } selection && requests?.Contains(selection) == true)
            {
                var phrase = selection.Fingerprint(p.Account.Email, EffWords.Value);
                details = Surface(VStack(12,
                    Subtitle(Device(selection)),
                    Description(RequestMetadata(selection)),
                    BodyStrong(t.Get("DeviceLogin.Fingerprint")),
                    BodyStrong(phrase).TextWrapping(),
                    Description(t.Get("DeviceLogin.FingerprintHint")),
                    CheckBox(fingerprintMatched, setFingerprintMatched, t.Get("DeviceLogin.FingerprintMatched")).IsEnabled(!busy),
                    WrapActions(
                        Button(t.Get("DeviceLogin.Deny"), () => _ = RunAsync(selection)).CornerRadius(Radius).IsEnabled(!busy),
                        Button(HStack(8, busy ? BusyRing() : null, Body(t.Get("DeviceLogin.Confirm"))),
                            () => { if (fingerprintMatched) _ = RunAsync(selection, approve: true); })
                            .AutomationName(t.Get("DeviceLogin.Confirm")).AccentButton()
                            .CornerRadius(Radius).IsEnabled(!busy && fingerprintMatched))
                        .HAlign(HorizontalAlignment.Right)));
            }

            var devicesList = offline ? null
                : devices is { Length: > 0 } ? VStack(6, devices.Select(DeviceRow).ToArray())
                : loadingDevices || !devicesFailed && devices is null
                    ? Surface(HStack(8, BusyRing(), Description(t.Get("DeviceLogin.LoadingDevices"))))
                    : EmptyState(devicesFailed ? AppIcons.Warning : AppIcons.Desktop, null,
                        t.Get(devicesFailed ? "DeviceLogin.DevicesLoadFailed" : "DeviceLogin.NoDevices"));

            return ToolPage(VStack(16, header, Subtitle(t.Get("DeviceLogin.Title")), list, details,
                    offline ? null : Subtitle(t.Get("DeviceLogin.SignedInDevices")), devicesList))
                .Ref(scroll).Set(control => p.ScrollPosition.Attach(control, ready: !offline && (requests is not null || devices is not null)));

            Element DeviceRow(AccountDevice device)
            {
                var (glyph, label) = DeviceLabel(t, device);
                var knownRequest = device.PendingRequest is { } id ? requests?.FirstOrDefault(item => item.Id == id) : null;
                var metadata = new List<string>(3);
                if (!device.IsCurrent && device.PendingRequest is not null)
                    metadata.Add(t.Get("DeviceLogin.RequestPending"));
                metadata.Add(t.Format("DeviceLogin.FirstLogin", LocalDate(device.FirstLogin)));
                if (device.LastActive is { } activity)
                    metadata.Add(t.Format("DeviceLogin.LastActive", LocalDate(activity)));

                var description = string.Join('\n', metadata);
                var currentSession = device.IsCurrent
                    ? BodyStrong(t.Get("DeviceLogin.CurrentSession")).Foreground(Theme.Ref("AccentTextFillColorPrimaryBrush"))
                        .VAlign(VerticalAlignment.Center)
                    : null;
                if (knownRequest is not null)
                    return SettingsLinkRow(glyph, label, description, t.Format("DeviceLogin.ReviewDevice", label),
                        () => SelectRequest(knownRequest), currentSession).IsEnabled(!busy).WithKey(device.Id);

                var icon = Glyph(glyph, 20).VAlign(VerticalAlignment.Center);
                var summary = VStack(3, BodyStrong(label).TextWrapping(), Description(description));
                return Surface(currentSession is null
                    ? Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                        icon.Grid(row: 0, column: 0), summary.Grid(row: 0, column: 1)) with { ColumnSpacing = 16 }
                    : TrailingActionRow(icon, summary, currentSession, stackBelow: 0) with { ColumnSpacing = 16 }, 16).WithKey(device.Id);
            }

            string LocalDate(DateTimeOffset? time) => time is { } date
                ? date.LocalDateTime.ToString("g", t.Culture) : t.Get("DeviceLogin.ActivityUnavailable");

            string Device(DeviceLoginRequest request) => request.DeviceType ?? t.Get("DeviceLogin.UnknownDevice");

            string RequestMetadata(DeviceLoginRequest request) => request.Address is { } address
                ? t.Format("DeviceLogin.RequestMetadata", request.Created.LocalDateTime.ToString("g", t.Culture), address)
                : request.Created.LocalDateTime.ToString("g", t.Culture);
        }

        private static (string Glyph, string Label) DeviceLabel(UiText t, AccountDevice device)
        {
            var desktop = device.Type switch { 6 => "Windows", 7 => "macOS", 8 => "Linux", 16 => "Windows UWP", _ => null };
            if (desktop is not null) return (AppIcons.Desktop, t.Format("DeviceLogin.DeviceDesktop", desktop));

            var mobile = device.Type switch { 0 => "Android", 1 => "iOS", 15 => "Android (Amazon)", _ => null };
            if (mobile is not null) return (AppIcons.Phone, mobile);

            var browser = device.Type switch
            {
                2 or 9 => "Chrome", 3 or 10 => "Firefox", 4 or 11 => "Opera", 5 or 12 => "Edge",
                13 => "Internet Explorer", 17 or 20 => "Safari", 18 or 19 => "Vivaldi",
                26 or 27 => "DuckDuckGo", _ => null,
            };
            if (browser is not null)
                return (AppIcons.Globe, t.Format(device.Type is 2 or 3 or 4 or 5 or 19 or 20 or 27
                    ? "DeviceLogin.DeviceExtension" : "DeviceLogin.DeviceWebVault", browser));
            if (device.Type == 14) return (AppIcons.Globe, t.Get("DeviceLogin.WebVault"));

            var cli = device.Type switch { 23 => "Windows", 24 => "macOS", 25 => "Linux", _ => null };
            if (cli is not null) return (AppIcons.Console, t.Format("DeviceLogin.DeviceCli", cli));
            if (device.Type == 21) return (AppIcons.Console, t.Get("DeviceLogin.DeviceSdk"));
            if (device.Type == 22) return (AppIcons.Desktop, t.Get("DeviceLogin.DeviceServer"));
            return (AppIcons.Desktop, device.Name ?? t.Get("DeviceLogin.UnknownDevice"));
        }

        internal static bool IsRequestError(Exception error) => error is HttpRequestException or VaultInputException
            or BitwardenException or CryptographicException or IOException or OperationCanceledException;
    }
}
