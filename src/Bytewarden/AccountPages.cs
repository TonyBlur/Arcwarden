using Bytewarden.Core;
using System.Security.Cryptography;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private static string ProfileName(AccountProfile account) =>
        string.IsNullOrWhiteSpace(account.DisplayName) ? account.Email : account.DisplayName;

    private static Element Avatar(AccountProfile account, double size)
    {
        var picture = AccountAvatar.Open(account.AvatarId);
        return PersonPicture().DisplayName(ProfileName(account)).Width(size).Height(size)
            .Set(control => control.ProfilePicture = picture).AccessibilityHidden();
    }

    private static string ServerLabel(UiText t, AccountProfile profile) => profile.Server switch
    {
        AccountServer.UnitedStates => "bitwarden.com",
        AccountServer.Europe => "bitwarden.eu",
        _ => new Uri(profile.Endpoints?.WebVault ?? profile.ServerUrl).Authority,
    };

    private static Element VaultPage(UiText t, AccountProfile? account, Action login, Action? hello, Action? pin, bool busy) =>
        CenteredPage(Surface(VStack(15,
            Tile("\uE72E", 48).HAlign(HorizontalAlignment.Left),
            Title(account is null ? t.Choose("密码库", "Vault") : t.Choose("密码库已锁定", "Vault locked")),
            account is null
                ? Description(t.Choose("添加一个 Bitwarden 或自托管账户以设置密码库连接。",
                    "Add a Bitwarden or self-hosted account to set up your vault connection."))
                : VStack(5, BodyStrong(ProfileName(account)).TextWrapping(), Description(ServerLabel(t, account))),
            VStack(8,
                hello is null && pin is null ? null : HStack(8,
                    hello is null ? null : IconButton(t.Choose("使用 Windows Hello 解锁", "Unlock with Windows Hello"), HelloGlyph, hello)
                        .IsEnabled(!busy).AccentButton(),
                    pin is null ? null : IconButton(t.Choose("使用 PIN 解锁", "Unlock with PIN"), PinGlyph, pin)
                        .IsEnabled(!busy)),
                IconButton(account is null ? t.Choose("登录", "Sign in") : t.Choose("使用主密码", "Use master password"), "\uE192", login)
                    .IsEnabled(!busy).HAlign(HorizontalAlignment.Left))))
            .Width(480));

    private static Element AccountsPage(UiText t, Preferences preferences, Action add,
        Action<Guid> select, Action<Guid> remove, Action<Guid, string?, Guid?, bool> edit, Action<string, InfoBarSeverity> notify)
    {
        var heading = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            Title(t.Choose("账户", "Accounts")).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            IconButton(t.Choose("添加账户", "Add account"), "\uE710", add).AccentButton().Grid(row: 0, column: 1));
        var accounts = preferences.Accounts.Select(profile =>
        {
            var active = profile.Id == preferences.ActiveAccountId;
            var card = Surface(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                HStack(12, Avatar(profile, 40), VStack(4, BodyStrong(ProfileName(profile)).TextWrapping(),
                    Description(profile.DisplayName is null ? ServerLabel(t, profile) : $"{profile.Email} · {ServerLabel(t, profile)}")))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                HStack(8,
                    active ? Caption(t.Choose("当前账户", "Current account")).VAlign(VerticalAlignment.Center)
                        : Button(t.Choose("切换", "Switch"), () => select(profile.Id)).CornerRadius(Radius)
                            .AutomationName(t.Choose($"切换到 {profile.Email}", $"Switch to {profile.Email}")),
                    new ComponentElement(typeof(ProfileEditor), new ProfileEditorProps(t, profile, edit, notify)),
                    IconButton(t.Choose("注销", "Sign out"), "\uF3B1", () => remove(profile.Id)).SubtleButton()
                        .AutomationName(t.Choose($"注销 {profile.Email}", $"Sign out of {profile.Email}")))
                    .VAlign(VerticalAlignment.Center).Margin(12, 0, 0, 0).Grid(row: 0, column: 1)));
            return card.WithKey(profile.Id.ToString());
        }).ToArray();

        return ScrollView(VStack(16, heading,
            Description(t.Choose("账户配置保存在此设备。你可以在这里管理配置，或使用窗口右上角的菜单切换账户。",
                "Account profiles are stored on this device. Manage them here or switch accounts from the menu in the upper right.")),
            accounts.Length == 0
                ? Surface(Description(t.Choose("尚未添加账户。", "No accounts added.")))
                : VStack(10, accounts))
            .Padding(24));
    }

    private sealed record ProfileEditorProps(UiText Text, AccountProfile Profile, Action<Guid, string?, Guid?, bool> Edit,
        Action<string, InfoBarSeverity> Notify);

    private sealed class ProfileEditor : Component<ProfileEditorProps>
    {
        public override Element Render()
        {
            var (name, setName) = UseState(Props.Profile.DisplayName ?? "");
            var (picking, setPicking) = UseState(false);
            var (open, setOpen) = UseState(false);
            var window = UseWindow();
            var t = Props.Text;
            var profile = Props.Profile;

            async void PickAvatar()
            {
                if (window is null || picking) return;
                setPicking(true);
                try
                {
                    if (await AccountAvatar.PickAsync(window.AppWindow.Id) is { } id)
                        Props.Edit(profile.Id, null, id, true);
                }
                catch (Exception problem) when (problem is IOException or UnauthorizedAccessException or ArgumentException
                    or System.Runtime.InteropServices.COMException)
                {
                    Props.Notify(t.Choose("无法读取该图片，请选择有效的 PNG 或 JPEG。", "Could not read the image. Choose a valid PNG or JPEG."),
                        InfoBarSeverity.Error);
                }
                finally { setPicking(false); }
            }

            var trimmed = name.Trim();
            void SaveName()
            {
                if (trimmed != (profile.DisplayName ?? ""))
                    Props.Edit(profile.Id, trimmed.Length == 0 ? null : trimmed, null, false);
            }
            var appearance = VStack(10,
                Avatar(profile, 48).HAlign(HorizontalAlignment.Left),
                TextBox(name, setName, header: t.Choose("账户名称", "Account name")).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 80; EnterToSubmit.Bind(control, SaveName); }),
                HStack(8,
                    Button(t.Choose("保存名称", "Save name"), SaveName)
                        .AutomationName(t.Choose("保存名称", "Save name")).IsEnabled(trimmed != (profile.DisplayName ?? "")).CornerRadius(Radius),
                    Button(t.Choose("选择头像", "Choose avatar"), PickAvatar)
                        .AutomationName(t.Choose("选择头像", "Choose avatar")).IsEnabled(!picking).CornerRadius(Radius),
                    profile.AvatarId is null ? null : Button(t.Choose("移除头像", "Remove avatar"),
                        () => Props.Edit(profile.Id, null, null, true)).AutomationName(t.Choose("移除头像", "Remove avatar"))
                        .IsEnabled(!picking).CornerRadius(Radius)));
            return VStack(
                IconButton(t.Choose("编辑", "Edit"), "\uE70F", () =>
                    {
                        setName(profile.DisplayName ?? "");
                        setOpen(true);
                    }).HAlign(HorizontalAlignment.Right),
                open ? (ContentDialog(t.Choose("编辑账户外观", "Edit account appearance"), appearance, "")
                    .Closed(_ => setOpen(false)) with { IsOpen = true, CloseButtonText = t.Choose("完成", "Done") }) : null);
        }
    }

    private static Element CenteredPage(Element content) => new ComponentElement(typeof(CenteredForm), content);

    private sealed class CenteredForm : Component<Element>
    {
        public override Element Render()
        {
            var (height, setHeight) = UseState(0d);
            return ScrollView(Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                    Props.Margin(20).HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
                .MinHeight(height).HAlign(HorizontalAlignment.Stretch))
                .OnSizeChanged((_, args) => setHeight(args.NewSize.Height));
        }
    }

    private sealed record LoginProps(UiText Text, AccountProfile? Account, string? RememberedEmail,
        Func<string, AccountServer, string, ServerOverrides?, string, VerificationCode?, bool, CancellationToken, Task> SignIn, Action Back,
        Action<string, InfoBarSeverity> Notify);

    private sealed class LoginPage : Component<LoginProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var (email, setEmail) = UseState(Props.Account?.Email ?? Props.RememberedEmail ?? "");
            var (server, setServer) = UseState(Props.Account?.Server ?? AccountServer.UnitedStates);
            var (selfHosted, setSelfHosted) = UseState(Props.Account?.ServerUrl ?? "");
            var (custom, setCustom) = UseState(Props.Account?.Endpoints ?? new ServerOverrides());
            var (remember, setRemember) = UseState(Props.RememberedEmail is not null);
            var (credentials, setCredentials) = UseState(Props.Account is not null);
            var (challenge, setChallenge) = UseState<BitwardenProblem?>(null);
            var (provider, setProvider) = UseState<int?>(null);
            var (code, setCode) = UseState("");
            var (busy, setBusy) = UseState(false);
            var password = this.UseElementRef<PasswordBox>();
            var activeRequest = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => activeRequest.Current?.Cancel());

            void ReportError(string message) => Props.Notify(message, InfoBarSeverity.Error);

            string? ValidatedUrl(out ServerOverrides? endpoints)
            {
                endpoints = null;
                if (!AccountProfile.IsEmailValid(email))
                {
                    ReportError(t.Choose("请输入有效的电子邮箱地址。", "Enter a valid email address."));
                    return null;
                }
                if (server == AccountServer.SelfHosted && !custom.TryNormalize(out endpoints))
                {
                    ReportError(t.Choose("自定义服务地址必须是有效的 HTTPS 地址。", "Custom service URLs must use valid HTTPS addresses."));
                    return null;
                }
                var baseAddress = string.IsNullOrWhiteSpace(selfHosted) ? endpoints?.WebVault ?? "" : selfHosted;
                if (AccountProfile.GetServerUrl(server, baseAddress) is not { } url)
                {
                    ReportError(t.Choose("请输入有效的 HTTPS 服务器地址。", "Enter a valid HTTPS server address."));
                    return null;
                }
                return url;
            }

            void Continue()
            {
                if (ValidatedUrl(out _) is null) return;
                Props.Notify("", InfoBarSeverity.Informational);
                setCredentials(true);
            }

            void Back()
            {
                if (!credentials) { Props.Back(); return; }
                setCredentials(false);
                setChallenge(null);
                setProvider(null);
                setCode("");
                Props.Notify("", InfoBarSeverity.Informational);
            }

            async void Submit()
            {
                if (activeRequest.Current is not null || password.Current is not { } field || ValidatedUrl(out var endpoints) is not { } url)
                    return;
                if (field.Password.Length == 0 || (challenge is not null && string.IsNullOrWhiteSpace(code)))
                {
                    ReportError(t.Choose("请填写主密码及所需的验证码。", "Enter your master password and any required verification code."));
                    return;
                }
                using var request = new CancellationTokenSource();
                activeRequest.Current = request;
                setBusy(true);
                var secret = field.Password;
                field.Password = "";
                Props.Notify("", InfoBarSeverity.Informational);
                try
                {
                    await Props.SignIn(email.Trim(), server, url, endpoints, secret, challenge is null ? null : new(code.Trim(), provider),
                        remember, request.Token);
                }
                catch (BitwardenException problem) when (problem.Problem is BitwardenProblem.TwoFactorRequired or BitwardenProblem.NewDeviceRequired)
                {
                    if (!request.IsCancellationRequested)
                    {
                        setChallenge(problem.Problem);
                        setProvider(problem.Provider);
                        setCode("");
                        Props.Notify(SignInError(t, problem), InfoBarSeverity.Informational);
                    }
                }
                catch (Exception problem) when (problem is BitwardenException or HttpRequestException or CryptographicException
                    or FormatException or OperationCanceledException)
                {
                    if (!request.IsCancellationRequested) ReportError(SignInError(t, problem));
                }
                finally
                {
                    secret = "";
                    activeRequest.Current = null;
                    if (!request.IsCancellationRequested) setBusy(false);
                }
            }

            var serverLabels = new[] { "bitwarden.com", "bitwarden.eu", t.Choose("自托管", "Self-hosted") };
            var form = credentials ? VStack(12,
                BodyStrong(email.Trim()).TextWrapping(),
                Description(server == AccountServer.SelfHosted ? (custom.WebVault ?? selfHosted).Trim() : serverLabels[(int)server]),
                PasswordBox().Header(t.Choose("主密码", "Master password")).AutomationName(t.Choose("主密码", "Master password"))
                    .MaxLength(1024).CornerRadius(Radius).Ref(password)
                    .Set(control => EnterToSubmit.Bind(control, Submit)).IsEnabled(!busy),
                challenge is { } step ? Description(SignInError(t, new BitwardenException(step))) : null,
                challenge is null ? null : TextBox(code, setCode, header: challenge == BitwardenProblem.NewDeviceRequired || provider == 1
                    ? t.Choose("邮件验证码", "Email verification code")
                    : t.Choose("身份验证器验证码", "Authenticator code")).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 64; EnterToSubmit.Bind(control, Submit); }).IsEnabled(!busy))
                : VStack(12,
                    TextBox(email, setEmail, header: t.Choose("电子邮箱地址", "Email address")).CornerRadius(Radius)
                        .Set(control => { control.MaxLength = 254; control.IsSpellCheckEnabled = false; EnterToSubmit.Bind(control, Continue); }),
                    CheckBox(remember, setRemember, t.Choose("记住电子邮箱", "Remember email")));
            var label = credentials ? (busy ? t.Choose("正在登录…", "Signing in…") : t.Choose("登录", "Sign in")) :
                t.Choose("继续", "Continue");

            return CenteredPage(Surface(VStack(18,
                IconButton(t.Choose("返回", "Back"), "\uE72B", Back).SubtleButton().IsEnabled(!busy)
                    .HAlign(HorizontalAlignment.Left),
                Title(credentials ? t.Choose("输入主密码", "Enter master password") : t.Choose("登录", "Sign in")),
                form,
                Button(HStack(8, busy ? BusyRing() : null, Body(label)), credentials ? Submit : Continue)
                    .AutomationName(label).AccentButton().CornerRadius(Radius).IsEnabled(!busy)
                    .Height(42).HAlign(HorizontalAlignment.Stretch),
                credentials ? null : VStack(10,
                    ComboBox(serverLabels, (int)server, index =>
                    {
                        if (Enum.IsDefined((AccountServer)index)) setServer((AccountServer)index);
                    }).Header(t.Choose("正在访问", "Signing in on")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
                    server == AccountServer.SelfHosted
                        ? VStack(10, Endpoint(t.Choose("服务器地址", "Server address"), selfHosted, setSelfHosted),
                            Expander(t.Choose("自定义环境", "Custom environment"), VStack(8,
                                Description(t.Choose("留空时使用服务器地址对应的默认服务。", "Leave a field blank to use the default endpoint for the server.")),
                                Endpoint(t.Choose("网页密码库地址", "Web vault URL"), custom.WebVault, value => setCustom(custom with { WebVault = value })),
                                Endpoint(t.Choose("API 地址", "API URL"), custom.Api, value => setCustom(custom with { Api = value })),
                                Endpoint(t.Choose("身份验证地址", "Identity URL"), custom.Identity, value => setCustom(custom with { Identity = value })),
                                Endpoint(t.Choose("图标服务地址", "Icons URL"), custom.Icons, value => setCustom(custom with { Icons = value }))))
                                .HAlign(HorizontalAlignment.Stretch).Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch))
                        : null)), 24).Width(440));

            Element Endpoint(string label, string? value, Action<string> change) =>
                TextBox(value ?? "", change, "https://", label).AutomationName(label).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 2048; EnterToSubmit.Bind(control, Continue); });
        }
    }

    private static string SignInError(UiText t, Exception error) => error is BitwardenException problem ? problem.Problem switch
    {
        BitwardenProblem.SignInRejected => t.Choose("服务器拒绝了登录。请检查账户、主密码或验证码。", "The server rejected sign-in. Check the account, master password, or code."),
        BitwardenProblem.TwoFactorRequired => t.Choose("需要两步验证。请再次输入主密码和验证码。", "Two-step verification is required. Enter the master password again and add the code."),
        BitwardenProblem.NewDeviceRequired => t.Choose("这是新设备。请检查邮件，并输入主密码和验证码。", "Verify this new device. Check your email, then enter the master password and code."),
        BitwardenProblem.UnsupportedKdf => t.Choose("此账户的密钥派生设置超出当前支持范围。", "This account uses unsupported key derivation settings."),
        BitwardenProblem.UnsupportedEncryption => t.Choose("此账户使用了此版本尚未支持的密码库加密格式。", "This version does not support the account’s vault encryption format."),
        BitwardenProblem.UnsupportedSignIn => t.Choose("此账户要求的登录方式或操作目前不受支持。", "The required sign-in method or account action is not supported."),
        BitwardenProblem.SessionExpired => t.Choose("会话已过期或密码库密钥已更新，请重新登录。", "The session expired or the vault key changed. Sign in again."),
        BitwardenProblem.Offline => t.Choose("离线模式下无法执行此操作，请连接服务器后同步。", "This operation is unavailable offline. Reconnect and sync."),
        _ => t.Choose("服务器响应与 Bitwarden 协议不符。", "The server returned an unexpected Bitwarden response."),
    } : error is CryptographicException or FormatException
        ? t.Choose("无法验证或解密密码库密钥。", "Could not verify or decrypt the vault key.")
        : t.Choose("无法连接服务器。请检查服务器地址和网络。", "Could not reach the server. Check the server address and connection.");
}
