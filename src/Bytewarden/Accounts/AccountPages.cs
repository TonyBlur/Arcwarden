using Bytewarden.Core;
using System.Security.Cryptography;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Bytewarden.UiStyle;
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
            Title(account is null ? t.Get("Common.Vault") : t.Get("Accounts.VaultLocked")),
            account is null
                ? Description(t.Get("Accounts.AddAccountHint"))
                : VStack(5, BodyStrong(ProfileName(account)).TextWrapping(), Description(ServerLabel(t, account))),
            VStack(8,
                hello is null ? null : UnlockOption(t.Get("Accounts.UnlockWithWindowsHello"), HelloGlyph, hello, busy),
                pin is null ? null : UnlockOption(t.Get("Accounts.UnlockWithPIN"), PinGlyph, pin, busy),
                IconButton(account is null ? t.Get("Common.SignIn") : t.Get("Accounts.UseMasterPassword"), "\uE192", login)
                    .Height(42).HorizontalContentAlignment(HorizontalAlignment.Center).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy))))
            .MaxWidth(480));

    private static Element AccountsPage(UiText t, Preferences preferences, Action add,
        Action<Guid> select, Action<Guid> remove, Action<Guid, string?, Guid?, bool> edit, Action<string, InfoBarSeverity> notify)
    {
        var heading = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            Title(t.Get("Accounts.Accounts")).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            IconButton(t.Get("Accounts.AddAccount"), "\uE710", add).AccentButton().Grid(row: 0, column: 1));
        var accounts = preferences.Accounts.Select(profile =>
        {
            var active = profile.Id == preferences.ActiveAccountId;
            var card = Surface(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                HStack(12, Avatar(profile, 40), VStack(4, BodyStrong(ProfileName(profile)).TextWrapping(),
                    Description(profile.DisplayName is null ? ServerLabel(t, profile) : $"{profile.Email} · {ServerLabel(t, profile)}")))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                HStack(8,
                    active ? Caption(t.Get("Accounts.CurrentAccount")).VAlign(VerticalAlignment.Center)
                        : Button(t.Get("Accounts.Switch"), () => select(profile.Id)).CornerRadius(Radius)
                            .AutomationName(t.Format("Accounts.SwitchTo", profile.Email)),
                    new ComponentElement(typeof(ProfileEditor), new ProfileEditorProps(t, profile, edit, notify, preferences.Theme)),
                    IconButton(t.Get("Accounts.SignOut"), "\uF3B1", () => remove(profile.Id)).SubtleButton()
                        .AutomationName(t.Format("Accounts.SignOutOf", profile.Email)))
                    .VAlign(VerticalAlignment.Center).Margin(12, 0, 0, 0).Grid(row: 0, column: 1)));
            return card.WithKey(profile.Id.ToString());
        }).ToArray();

        return ScrollView(VStack(16, heading,
            Description(t.Get("Accounts.AccountStorageHint")),
            accounts.Length == 0
                ? Surface(Description(t.Get("Accounts.NoAccountsAdded")))
                : VStack(10, accounts))
            .Padding(24));
    }

    private sealed record ProfileEditorProps(UiText Text, AccountProfile Profile, Action<Guid, string?, Guid?, bool> Edit,
        Action<string, InfoBarSeverity> Notify, ElementTheme Theme);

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
                    Props.Notify(t.Get("Accounts.AvatarReadFailed"),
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
                TextBox(name, setName, header: t.Get("Accounts.AccountName")).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 80; EnterToSubmit.Bind(control, SaveName); }),
                HStack(8,
                    Button(t.Get("Accounts.SaveName"), SaveName)
                        .AutomationName(t.Get("Accounts.SaveName")).IsEnabled(trimmed != (profile.DisplayName ?? "")).CornerRadius(Radius),
                    Button(t.Get("Accounts.ChooseAvatar"), PickAvatar)
                        .AutomationName(t.Get("Accounts.ChooseAvatar")).IsEnabled(!picking).CornerRadius(Radius),
                    profile.AvatarId is null ? null : Button(t.Get("Accounts.RemoveAvatar"),
                        () => Props.Edit(profile.Id, null, null, true)).AutomationName(t.Get("Accounts.RemoveAvatar"))
                        .IsEnabled(!picking).CornerRadius(Radius)));
            return VStack(
                IconButton(t.Get("Common.Edit"), "\uE70F", () =>
                    {
                        setName(profile.DisplayName ?? "");
                        setOpen(true);
                    }).HAlign(HorizontalAlignment.Right),
                open ? DialogChrome.Create(t, t.Get("Accounts.EditAccountAppearance"), appearance,
                    Props.Theme).Closed(_ => setOpen(false)) : null);
        }
    }

    private static Element CenteredPage(Element content) => new ComponentElement(typeof(CenteredForm), content);

    private sealed class CenteredForm : Component<Element>
    {
        public override Element Render()
        {
            var (height, setHeight) = UseState(0d);
            return ScrollView(Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                    Props.Margin(20).HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Center))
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
                    ReportError(t.Get("Accounts.EnterAValidEmailAddress"));
                    return null;
                }
                if (server == AccountServer.SelfHosted && !custom.TryNormalize(out endpoints))
                {
                    ReportError(t.Get("Accounts.InvalidCustomServiceUrls"));
                    return null;
                }
                var baseAddress = string.IsNullOrWhiteSpace(selfHosted) ? endpoints?.WebVault ?? "" : selfHosted;
                if (AccountProfile.GetServerUrl(server, baseAddress) is not { } url)
                {
                    ReportError(t.Get("Accounts.EnterAValidHTTPSServerAddress"));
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
                    ReportError(t.Get("Accounts.SignInCredentialsHint"));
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

            var serverLabels = new[] { "bitwarden.com", "bitwarden.eu", t.Get("Accounts.SelfHosted") };
            var form = credentials ? VStack(12,
                BodyStrong(email.Trim()).TextWrapping(),
                Description(server == AccountServer.SelfHosted ? (custom.WebVault ?? selfHosted).Trim() : serverLabels[(int)server]),
                PasswordBox().Header(t.Get("Common.MasterPassword")).AutomationName(t.Get("Common.MasterPassword"))
                    .MaxLength(1024).CornerRadius(Radius).Ref(password)
                    .Set(control => EnterToSubmit.Bind(control, Submit)).IsEnabled(!busy),
                challenge is { } step ? Description(SignInError(t, new BitwardenException(step))) : null,
                challenge is null ? null : TextBox(code, setCode, header: challenge == BitwardenProblem.NewDeviceRequired || provider == 1
                    ? t.Get("Accounts.EmailVerificationCode")
                    : t.Get("Accounts.AuthenticatorCode")).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 64; EnterToSubmit.Bind(control, Submit); }).IsEnabled(!busy))
                : VStack(12,
                    TextBox(email, setEmail, header: t.Get("Common.EmailAddress")).CornerRadius(Radius)
                        .Set(control => { control.MaxLength = 254; control.IsSpellCheckEnabled = false; EnterToSubmit.Bind(control, Continue); }),
                    CheckBox(remember, setRemember, t.Get("Accounts.RememberEmail")));
            var label = credentials ? (busy ? t.Get("Accounts.SigningIn") : t.Get("Common.SignIn")) :
                t.Get("Common.Continue");

            return CenteredPage(Surface(VStack(18,
                IconButton(t.Get("Accounts.Back"), "\uE72B", Back).SubtleButton().IsEnabled(!busy)
                    .HAlign(HorizontalAlignment.Left),
                Title(credentials ? t.Get("Accounts.EnterMasterPassword") : t.Get("Common.SignIn")),
                form,
                Button(HStack(8, busy ? BusyRing() : null, Body(label)), credentials ? Submit : Continue)
                    .AutomationName(label).AccentButton().CornerRadius(Radius).IsEnabled(!busy)
                    .Height(42).HAlign(HorizontalAlignment.Stretch),
                credentials ? null : VStack(10,
                    ComboBox(serverLabels, (int)server, index =>
                    {
                        if (Enum.IsDefined((AccountServer)index)) setServer((AccountServer)index);
                    }).Header(t.Get("Accounts.SigningInOn")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
                    server == AccountServer.SelfHosted
                        ? VStack(10, Endpoint(t.Get("Accounts.ServerAddress"), selfHosted, setSelfHosted),
                            Expander(t.Get("Accounts.CustomEnvironment"), VStack(8,
                                Description(t.Get("Accounts.DefaultEndpointHint")),
                                Endpoint(t.Get("Accounts.WebVaultURL"), custom.WebVault, value => setCustom(custom with { WebVault = value })),
                                Endpoint(t.Get("Accounts.APIURL"), custom.Api, value => setCustom(custom with { Api = value })),
                                Endpoint(t.Get("Accounts.IdentityURL"), custom.Identity, value => setCustom(custom with { Identity = value })),
                                Endpoint(t.Get("Accounts.IconsURL"), custom.Icons, value => setCustom(custom with { Icons = value }))))
                                .HAlign(HorizontalAlignment.Stretch).Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch))
                        : null)), 24).MaxWidth(440));

            Element Endpoint(string label, string? value, Action<string> change) =>
                TextBox(value ?? "", change, "https://", label).AutomationName(label).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 2048; EnterToSubmit.Bind(control, Continue); });
        }
    }

    private static string SignInError(UiText t, Exception error) => error is BitwardenException problem ? problem.Problem switch
    {
        BitwardenProblem.SignInRejected => t.Get("Accounts.SignInRejected"),
        BitwardenProblem.TwoFactorRequired => t.Get("Accounts.TwoStepVerificationRequired"),
        BitwardenProblem.NewDeviceRequired => t.Get("Accounts.DeviceVerificationRequired"),
        BitwardenProblem.UnsupportedKdf => t.Get("Accounts.UnsupportedKeyDerivation"),
        BitwardenProblem.UnsupportedEncryption => t.Get("Accounts.UnsupportedVaultEncryption"),
        BitwardenProblem.UnsupportedSignIn => t.Get("Accounts.UnsupportedSignIn"),
        BitwardenProblem.SessionExpired => t.Get("Accounts.SessionExpired"),
        BitwardenProblem.Offline => t.Get("Accounts.OfflineOperationUnavailable"),
        _ => t.Get("Accounts.UnexpectedServerResponse"),
    } : error is CryptographicException or FormatException
        ? t.Get("Accounts.CouldNotVerifyOrDecryptTheVaultKey")
        : t.Get("Accounts.ServerUnreachable");
}
