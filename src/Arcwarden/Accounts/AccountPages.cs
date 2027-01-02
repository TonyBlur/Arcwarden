using Arcwarden.Core;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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

    private static Element VaultPage(UiText t, AccountProfile? account, Action login, Action create, Action? hello, Action? pin, bool busy) =>
        CenteredPage(Surface(VStack(15,
            Tile(AppIcons.Lock, 48).HAlign(HorizontalAlignment.Left),
            Title(t.Get(account is null ? "Common.Vault"
                : hello is not null || pin is not null ? "Accounts.VaultLocked" : "Common.SignIn")),
            account is null
                ? Description(t.Get("Accounts.AddAccountHint"))
                : VStack(5, BodyStrong(ProfileName(account)).TextWrapping(), Description(ServerLabel(t, account))),
            VStack(8,
                hello is null ? null : UnlockOption(t.Get("Accounts.UnlockWithWindowsHello"), HelloGlyph, hello, busy),
                pin is null ? null : UnlockOption(t.Get("Accounts.UnlockWithPIN"), PinGlyph, pin, busy),
                IconButton(t.Get(account is null ? "Common.SignIn" : "Unlock.SignInAgain"), AppIcons.Key, login)
                    .Height(42).HorizontalContentAlignment(HorizontalAlignment.Center).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy),
                account is null ? CreateAccountButton(t, create, !busy) : null)))
            .MaxWidth(480));

    private static Element AccountsPage(UiText t, Preferences preferences, PageScrollPosition scrollPosition,
        IReadOnlyDictionary<Guid, string> accountStatuses, Action add, Action<Guid> select, Action<Guid> remove,
        Action<Guid, string?, Guid?, bool> edit, Action<string, InfoBarSeverity> notify)
    {
        var heading = TrailingActionRow(null, Title(t.Get("Common.ManageAccounts")).TextWrapping(),
            IconButton(t.Get("Accounts.AddAccount"), AppIcons.Add, add).AccentButton(), stackBelow: 320);
        var accounts = preferences.Accounts.Select(profile =>
        {
            var active = profile.Id == preferences.ActiveAccountId;
            var card = Surface(TrailingActionRow(Avatar(profile, 40),
                VStack(4, BodyStrong(ProfileName(profile)).TextWrapping(),
                    Description(string.IsNullOrWhiteSpace(profile.DisplayName) ? ServerLabel(t, profile)
                        : $"{profile.Email} · {ServerLabel(t, profile)}"),
                    Caption(t.Get(accountStatuses[profile.Id])).Foreground(Theme.SecondaryText)),
                WrapActions(
                    active ? Caption(t.Get("Accounts.CurrentAccount")).VAlign(VerticalAlignment.Center)
                        : Button(t.Get("Accounts.Switch"), () => select(profile.Id)).CornerRadius(Radius)
                            .AutomationName(t.Format("Accounts.SwitchTo", profile.Email)),
                    new ComponentElement(typeof(ProfileEditor), new ProfileEditorProps(t, profile, edit, notify, preferences.Theme)),
                    IconButton(t.Get("Accounts.SignOut"), AppIcons.Exit, () => remove(profile.Id)).SubtleButton()
                        .AutomationName(t.Format("Accounts.SignOutOf", profile.Email))), stackBelow: 560));
            return card.WithKey(profile.Id.ToString());
        }).ToArray();

        return ToolPage(VStack(16, heading,
            Description(t.Get("Accounts.AccountStorageHint")),
            accounts.Length == 0
                ? EmptyState(AppIcons.Person, null, t.Get("Accounts.NoAccountsAdded"))
                : VStack(10, accounts))).Set(control => scrollPosition.Attach(control));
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
            var mounted = UseRef(true);
            UseEffect(() => () => mounted.Current = false, []);
            var window = UseWindow();
            var t = Props.Text;
            var profile = Props.Profile;

            async void PickAvatar()
            {
                if (window is null || picking || !mounted.Current) return;
                setPicking(true);
                try
                {
                    if (await AccountAvatar.PickAsync(window.AppWindow.Id) is { } id)
                    {
                        if (!mounted.Current)
                        {
                            AccountAvatar.Remove(id);
                            return;
                        }
                        Props.Edit(profile.Id, null, id, true);
                    }
                }
                catch (Exception problem) when (problem is IOException or UnauthorizedAccessException or ArgumentException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (mounted.Current)
                        Props.Notify(t.Get("Accounts.AvatarReadFailed"), InfoBarSeverity.Error);
                }
                catch (Exception problem)
                {
                    CrashGuard.Record(problem, "AccountPages.PickAvatar");
                    if (mounted.Current)
                        Props.Notify(t.Get("Accounts.AvatarReadFailed"), InfoBarSeverity.Error);
                }
                finally { if (mounted.Current) setPicking(false); }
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
                WrapActions(
                    Button(t.Get("Accounts.SaveName"), SaveName)
                        .AutomationName(t.Get("Accounts.SaveName")).IsEnabled(trimmed != (profile.DisplayName ?? "")).CornerRadius(Radius),
                    Button(t.Get("Accounts.ChooseAvatar"), PickAvatar)
                        .AutomationName(t.Get("Accounts.ChooseAvatar")).IsEnabled(!picking).CornerRadius(Radius),
                    profile.AvatarId is null ? null : Button(t.Get("Accounts.RemoveAvatar"),
                        () => Props.Edit(profile.Id, null, null, true)).AutomationName(t.Get("Accounts.RemoveAvatar"))
                        .IsEnabled(!picking).CornerRadius(Radius)));
            return VStack(
                IconButton(t.Get("Common.Edit"), AppIcons.Edit, () =>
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
            var active = UseRef(true);
            UseEffect(() => () => active.Current = false, []);
            return (ScrollViewer(Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                    Props.Margin(20).HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Center))
                .MinHeight(height).HAlign(HorizontalAlignment.Stretch)) with
            {
                HorizontalScrollMode = ScrollMode.Disabled,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            }).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                .OnSizeChanged((sender, args) =>
                {
                    var next = Math.Round(args.NewSize.Height);
                    if (Math.Abs(next - height) >= 1 && sender is FrameworkElement element)
                        element.DispatcherQueue?.TryEnqueue(() => { if (active.Current) setHeight(next); });
                });
        }
    }

    private sealed record LoginProps(UiText Text, AccountProfile? Account, string? RememberedEmail, ElementTheme Theme,
        BitwardenClient Client, Guid DeviceId, bool StartRegistration,
        Func<string, AccountServer, string, ServerOverrides?, string?, VerificationCode?, bool, CancellationToken,
            DeviceSignInAttempt?, Task> SignIn,
        Func<string, AccountServer, string, ServerOverrides?, string, bool, CancellationToken, Task> RequestVerificationEmail,
        Func<string, AccountServer, string, ServerOverrides?, CancellationToken, Task> RequestPasswordHint,
        Action Back, Action<string, InfoBarSeverity> Notify, VaultNotificationClient? ApprovalNotifications = null,
        Func<AuthenticatedVaultUnlock, string?, bool, CancellationToken, Task>? UnlockAuthenticated = null);

    private sealed record LoginVerification(BitwardenProblem Step, IReadOnlyList<TwoFactorMethod> Methods, string? ObscuredEmail,
        WebAuthnRequest? WebAuthn, DuoTwoStep? Duo, DuoTwoStep? OrganizationDuo, Uri WebVault, string? SsoEmailSessionToken)
    {
        public DuoTwoStep? DuoChallenge(TwoFactorMethod? provider) =>
            provider == TwoFactorMethod.OrganizationDuo ? OrganizationDuo : Duo;

        public bool IsNewDevice => Step == BitwardenProblem.NewDeviceRequired;
        public bool RequiresWebVault => Step == BitwardenProblem.UnsupportedSignIn;
    }

    private sealed class LoginPage : Component<LoginProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var window = UseWindow();
            var (email, setEmail) = UseState(Props.Account?.Email ?? Props.RememberedEmail ?? "");
            var (server, setServer) = UseState(Props.Account?.Server ?? AccountServer.UnitedStates);
            var (selfHosted, setSelfHosted) = UseState(Props.Account?.ServerUrl ?? "");
            var (custom, setCustom) = UseState(Props.Account?.Endpoints ?? new ServerOverrides());
            var (remember, setRemember) = UseState(Props.RememberedEmail is not null);
            var (credentials, setCredentials) = UseState(Props.Account is not null);
            var (creating, setCreating) = UseState(Props.StartRegistration);
            var (showPasswordHint, setShowPasswordHint) = UseState(false);
            var (showVerificationMethods, setShowVerificationMethods) = UseState(false);
            var (challenge, setChallenge) = UseState<LoginVerification?>(null);
            var (method, setMethod) = UseState<TwoFactorMethod?>(null);
            var (duoPrompt, setDuoPrompt) = UseState<DuoVerification.Prompt?>(null);
            var (code, setCode) = UseState("");
            var (rememberDevice, setRememberDevice) = UseState(false);
            var hardware = method == TwoFactorMethod.WebAuthn;
            var duo = DuoTwoStep.IsDuo(method);
            var interactive = hardware || duo;
            var (busy, setBusy) = UseState(false);
            var (sendingEmail, setSendingEmail) = UseState(false);
            var (waitingForDevice, setWaitingForDevice) = UseState(false);
            var (fingerprint, setFingerprint) = UseState<string?>(null);
            var (waitingForSso, setWaitingForSso) = UseState(false);
            var (awaitingUnlock, setAwaitingUnlock) = UseState(false);
            var (waitingForPasskey, setWaitingForPasskey) = UseState(false);
            var ssoCode = UseRef<EnterpriseSsoCode?>(null);
            var authenticatedUnlock = UseRef<AuthenticatedVaultUnlock?>(null);
            var deviceVerification = UseRef<DeviceSignInAttempt?>(null);
            var password = this.UseElementRef<PasswordBox>();
            var verificationCodeField = this.UseElementRef<TextBox>();
            var activeRequest = UseRef<CancellationTokenSource?>(null);
            var verificationPassword = UseRef<ProcessProtectedKey?>(null);
            var mounted = UseRef(true);
            UseEffect(() => () =>
            {
                mounted.Current = false;
                activeRequest.Current?.Cancel();
                ReleaseVerificationPassword();
                ReleaseDeviceVerification();
                ssoCode.Current = null;
                ReleaseAuthenticatedUnlock();
            }, []);

            void ReleaseDeviceVerification()
            {
                deviceVerification.Current?.Dispose();
                deviceVerification.Current = null;
            }

            void ReleaseVerificationPassword()
            {
                verificationPassword.Current?.Dispose();
                verificationPassword.Current = null;
            }

            string? OpenVerificationPassword()
            {
                if (verificationPassword.Current?.Open() is not { } clear) return null;
                try { return Encoding.UTF8.GetString(clear); }
                finally { CryptographicOperations.ZeroMemory(clear); }
            }

            void ResetVerification()
            {
                ReleaseVerificationPassword();
                ReleaseDeviceVerification();
                setChallenge(null);
                setMethod(null);
                setCode("");
                setRememberDevice(false);
                setShowVerificationMethods(false);
                ssoCode.Current = null;
                ReleaseAuthenticatedUnlock();
                setAwaitingUnlock(false);
            }

            void ReleaseAuthenticatedUnlock()
            {
                authenticatedUnlock.Current?.Dispose();
                authenticatedUnlock.Current = null;
            }

            void ReportError(string message) => Props.Notify(message, InfoBarSeverity.Error);

            string? ValidatedUrl(out ServerOverrides? endpoints)
            {
                if (!AccountProfile.IsEmailValid(email))
                {
                    endpoints = null;
                    ReportError(t.Get("Accounts.EnterAValidEmailAddress"));
                    return null;
                }
                return ValidatedEnvironment(out endpoints);
            }

            string? ValidatedEnvironment(out ServerOverrides? endpoints)
            {
                endpoints = null;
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
                if (challenge is null) setCredentials(false);
                ResetVerification();
                Props.Notify("", InfoBarSeverity.Informational);
            }

            async void StartPasskeyLogin()
            {
                if (Props.UnlockAuthenticated is not { } unlock || window is null || activeRequest.Current is not null
                    || ValidatedEnvironment(out var endpoints) is not { } url) return;
                var selectedEmail = email.Trim();
                if (selectedEmail.Length != 0 && !AccountProfile.IsEmailValid(selectedEmail))
                {
                    ReportError(t.Get("Accounts.EnterAValidEmailAddress"));
                    return;
                }

                ResetVerification();
                if (password.Current is { } field) field.Password = "";
                using var request = new CancellationTokenSource();
                activeRequest.Current = request;
                setBusy(true);
                setWaitingForPasskey(true);
                Props.Notify("", InfoBarSeverity.Informational);
                AuthenticatedVaultUnlock? authenticated = null;
                try
                {
                    var environment = new AccountProfile(Guid.NewGuid(), selectedEmail, server, url) { Endpoints = endpoints };
                    var options = await Props.Client.BeginPasskeyLoginAsync(environment, request.Token);
                    using var assertion = await WindowsWebAuthn.GetAssertionAsync(window.NativeWindow, options.Request, request.Token);
                    if (assertion is null) return;
                    authenticated = await Props.Client.AuthenticatePasskeyAsync(options, Props.DeviceId, assertion, request.Token);
                    request.Token.ThrowIfCancellationRequested();
                    if (authenticated.RequiresPassword)
                    {
                        setEmail(authenticated.Account.Email);
                        authenticatedUnlock.Current = authenticated;
                        authenticated = null;
                        setCredentials(true);
                        setAwaitingUnlock(true);
                    }
                    else
                        await unlock(authenticated, null, remember, request.Token);
                }
                catch (Exception error) when (error is COMException or DllNotFoundException or EntryPointNotFoundException)
                {
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.SecurityKeyUnavailable"));
                }
                catch (Exception error) when (error is BitwardenException or HttpRequestException or CryptographicException
                    or FormatException or OperationCanceledException)
                {
                    if (!request.IsCancellationRequested) ReportError(SignInError(t, error));
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "AccountPages.StartPasskeyLogin");
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.SecurityKeyUnavailable"));
                }
                finally
                {
                    authenticated?.Dispose();
                    activeRequest.Current = null;
                    if (mounted.Current)
                    {
                        setBusy(false);
                        setWaitingForPasskey(false);
                    }
                }
            }

            async void StartEnterpriseSso()
            {
                if (Props.UnlockAuthenticated is null || activeRequest.Current is not null || ValidatedUrl(out var endpoints) is not { } url)
                    return;
                ResetVerification();
                if (password.Current is { } field) field.Password = "";
                using var request = new CancellationTokenSource();
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(request.Token);
                timeout.CancelAfter(TimeSpan.FromMinutes(5));
                activeRequest.Current = request;
                setBusy(true);
                setWaitingForSso(true);
                Props.Notify("", InfoBarSeverity.Informational);
                try
                {
                    using var listener = EnterpriseSsoLoopback.Open();
                    var profile = new AccountProfile(Guid.NewGuid(), email.Trim(), server, url) { Endpoints = endpoints };
                    var authorization = new EnterpriseSsoRequest(profile, listener.Port);
                    var launched = await Windows.System.Launcher.LaunchUriAsync(authorization.BrowserUri);
                    if (!launched) throw new InvalidOperationException("The SSO browser could not be opened.");
                    ssoCode.Current = await listener.WaitAsync(authorization, t.Get("Accounts.SsoBrowserReturn"), timeout.Token);
                    request.Token.ThrowIfCancellationRequested();
                    if (ssoCode.Current is null) ReportError(t.Get("Accounts.SsoDeclined"));
                    else window?.NativeWindow.Activate();
                }
                catch (OperationCanceledException)
                {
                    ssoCode.Current = null;
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.SsoExpired"));
                }
                catch (Exception error) when (error is SocketException or IOException or InvalidOperationException or COMException)
                {
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.SsoBrowserFailed"));
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "AccountPages.StartEnterpriseSso");
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.SsoBrowserFailed"));
                }
                finally
                {
                    activeRequest.Current = null;
                    if (mounted.Current)
                    {
                        setBusy(false);
                        setWaitingForSso(false);
                    }
                }
                if (mounted.Current && !request.IsCancellationRequested && ssoCode.Current is not null)
                {
                    setCredentials(true);
                    Submit();
                }
            }

            async Task WaitForDeviceApprovalAsync(DeviceSignInAttempt attempt, CancellationToken cancellation)
            {
                if (Props.ApprovalNotifications is not { } notifications)
                {
                    await Props.Client.WaitForDeviceApprovalAsync(attempt, cancellation);
                    return;
                }

                using var signal = new DeviceApprovalSignal();
                using var push = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                var watch = notifications.WatchDeviceApprovalAsync(attempt.Account, attempt.Id, signal, push.Token);
                try { await Props.Client.WaitForDeviceApprovalAsync(attempt, cancellation, signal: signal); }
                finally
                {
                    push.Cancel();
                    await watch;
                }
            }

            async void StartDeviceLogin()
            {
                if (activeRequest.Current is not null || challenge is not null || ValidatedUrl(out var endpoints) is not { } url)
                    return;
                ResetVerification();
                if (password.Current is { } field) field.Password = "";
                setWaitingForDevice(true);
                Props.Notify("", InfoBarSeverity.Informational);
                using var request = new CancellationTokenSource();
                activeRequest.Current = request;
                DeviceSignInAttempt? attempt = null;
                try
                {
                    var profile = new AccountProfile(Guid.NewGuid(), email.Trim(), server, url) { Endpoints = endpoints };
                    attempt = await Props.Client.StartDeviceSignInAsync(profile, Props.DeviceId, request.Token);
                    request.Token.ThrowIfCancellationRequested();
                    setFingerprint(attempt.Fingerprint(EffWords.Value));
                    await WaitForDeviceApprovalAsync(attempt, request.Token);
                    request.Token.ThrowIfCancellationRequested();
                    deviceVerification.Current = attempt;
                    attempt = null;
                }
                catch (Exception problem) when (problem is BitwardenException or HttpRequestException or
                    CryptographicException or FormatException or IOException or OperationCanceledException)
                {
                    if (!request.IsCancellationRequested && mounted.Current) ReportError(SignInError(t, problem));
                }
                catch (Exception problem)
                {
                    CrashGuard.Record(problem, "AccountPages.StartDeviceLogin");
                    if (!request.IsCancellationRequested && mounted.Current) ReportError(t.Get("Vault.VaultOperationFailed"));
                }
                finally
                {
                    attempt?.Dispose();
                    activeRequest.Current = null;
                    if (mounted.Current)
                    {
                        setFingerprint(null);
                        setWaitingForDevice(false);
                    }
                }
                if (mounted.Current && !request.IsCancellationRequested && deviceVerification.Current is not null) Submit();
            }

            async void Submit()
            {
                if (activeRequest.Current is not null || challenge?.RequiresWebVault == true
                    || ValidatedUrl(out var endpoints) is not { } url) return;
                var enteredCode = (verificationCodeField.Current?.Text ?? code).Trim();
                if (challenge is not null && !interactive && enteredCode.Length == 0)
                {
                    ReportError(t.Get("Accounts.EnterVerificationCode"));
                    return;
                }
                var device = deviceVerification.Current;
                var enterpriseCode = ssoCode.Current;
                var pendingUnlock = authenticatedUnlock.Current;
                var secret = device is not null || enterpriseCode is not null ? null
                    : challenge is null ? password.Current?.Password : OpenVerificationPassword();
                if (device is null && enterpriseCode is null && string.IsNullOrEmpty(secret))
                {
                    if (challenge is not null) ResetVerification();
                    ReportError(t.Get("Accounts.SignInCredentialsHint"));
                    return;
                }

                using var request = new CancellationTokenSource();
                activeRequest.Current = request;
                setBusy(true);
                if (password.Current is { } field) field.Password = "";
                Props.Notify("", InfoBarSeverity.Informational);
                var response = challenge is null || interactive ? null : new VerificationCode(enteredCode, (int?)method);
                async Task AdvanceAsync(VerificationCode? verification)
                {
                    if (enterpriseCode is not null)
                    {
                        var authenticated = await Props.Client.ExchangeEnterpriseSsoAsync(enterpriseCode, Props.DeviceId,
                            verification, request.Token);
                        request.Token.ThrowIfCancellationRequested();
                        ResetVerification();
                        authenticatedUnlock.Current = authenticated;
                        setAwaitingUnlock(true);
                    }
                    else if (pendingUnlock is not null && Props.UnlockAuthenticated is { } unlock)
                    {
                        await unlock(pendingUnlock, secret, remember, request.Token);
                        ReleaseAuthenticatedUnlock();
                    }
                    else
                        await Props.SignIn(email.Trim(), server, url, endpoints, secret, verification, remember, request.Token, device);
                }

                try
                {
                    if (hardware)
                    {
                        var options = challenge!.WebAuthn;
                        if (options is null)
                        {
                            // A submitted assertion may consume the server's challenge, even when the login fails.
                            try
                            {
                                await AdvanceAsync(null);
                                ReleaseVerificationPassword();
                                ReleaseDeviceVerification();
                                return;
                            }
                            catch (BitwardenException verified) when (verified is
                                { Problem: BitwardenProblem.TwoFactorRequired, WebAuthn: not null })
                            {
                                request.Token.ThrowIfCancellationRequested();
                                options = verified.WebAuthn;
                            }
                        }

                        if (window is null) throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
                        response = await WindowsWebAuthn.GetResponseAsync(window.NativeWindow, options, request.Token);
                        if (response is null) return;
                    }

                    if (duo)
                    {
                        var provider = method!.Value;
                        var options = challenge!.DuoChallenge(provider);
                        if (options is null || options.Expired)
                        {
                            try
                            {
                                await AdvanceAsync(null);
                                ReleaseVerificationPassword();
                                ReleaseDeviceVerification();
                                return;
                            }
                            catch (BitwardenException next) when (next.Problem == BitwardenProblem.TwoFactorRequired)
                            {
                                request.Token.ThrowIfCancellationRequested();
                                options = provider == TwoFactorMethod.OrganizationDuo ? next.OrganizationDuo : next.Duo;
                                if (options is null || options.Expired) throw;
                            }
                        }

                        if (window is null) throw new DuoVerification.Failed(true);
                        if (window.NativeWindow.Content is FrameworkElement { XamlRoot: { } root }
                            && Microsoft.UI.Xaml.Media.VisualTreeHelper.GetOpenPopupsForXamlRoot(root).Any(popup => popup.Child is ContentDialog))
                            throw new DuoVerification.Failed(true);
                        // Start with a fresh server challenge on retries, including cancellation after an approval.
                        setShowVerificationMethods(false);
                        setChallenge(provider == TwoFactorMethod.OrganizationDuo
                            ? challenge with { OrganizationDuo = null } : challenge with { Duo = null });
                        var prompt = new DuoVerification.Prompt(options, provider, request.Token);
                        secret = null;
                        setDuoPrompt(prompt);
                        try { response = await prompt.Result; }
                        finally { if (mounted.Current) setDuoPrompt(null); }
                        request.Token.ThrowIfCancellationRequested();
                        if (response is null) return;
                        if (device is null && enterpriseCode is null)
                        {
                            secret = OpenVerificationPassword();
                            if (secret is null) throw new DuoVerification.Failed(false);
                        }
                    }

                    if (response?.Provider is not null)
                        response = response with { RememberDevice = device is null && enterpriseCode is null && rememberDevice };
                    if (hardware && response is not null && challenge?.WebAuthn is not null)
                        setChallenge(challenge with { WebAuthn = null });
                    await AdvanceAsync(response);
                    ReleaseVerificationPassword();
                    ReleaseDeviceVerification();
                }
                catch (BitwardenException problem) when (problem.Problem is BitwardenProblem.TwoFactorRequired or BitwardenProblem.NewDeviceRequired
                    || problem.IsUnsupportedTwoFactorChallenge)
                {
                    if (request.IsCancellationRequested) return;
                    if ((device is not null || enterpriseCode is not null) && problem.Problem == BitwardenProblem.NewDeviceRequired)
                    {
                        ResetVerification();
                        ReportError(t.Get("Accounts.DeviceSignInUnknown"));
                        return;
                    }
                    var webVault = new Uri((endpoints?.WebVault ?? url) + "/");
                    if (problem.IsUnsupportedTwoFactorChallenge)
                    {
                        ReleaseVerificationPassword();
                        ReleaseDeviceVerification();
                        ssoCode.Current = null;
                    }
                    else if (device is null && enterpriseCode is null)
                    {
                        verificationPassword.Current ??= ProcessProtectedKey.SealPassword(secret!);
                        if (verificationPassword.Current is null)
                        {
                            ResetVerification();
                            ReportError(t.Get("Accounts.CouldNotProtectSignIn"));
                            return;
                        }
                    }
                    var methods = problem.TwoFactorMethods;
                    setChallenge(new(problem.Problem, methods, problem.ObscuredEmail, problem.WebAuthn,
                        problem.Duo, problem.OrganizationDuo, webVault, problem.SsoEmailSessionToken));
                    setMethod(method is { } previous && methods.Contains(previous) ? previous
                        : methods.Count == 0 ? null : methods[0]);
                    setCode("");
                    if (response is not null) ReportError(t.Get(hardware ? "Accounts.SecurityKeyRejected"
                        : duo ? "Accounts.DuoRejected" : "Accounts.VerificationCodeRejected"));
                }
                catch (DuoVerification.Failed problem)
                {
                    if (!request.IsCancellationRequested)
                        ReportError(t.Get(problem.Unavailable ? "Accounts.DuoUnavailable" : "Accounts.DuoRejected"));
                }
                catch (Exception problem) when (problem is COMException or DllNotFoundException or EntryPointNotFoundException)
                {
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.SecurityKeyUnavailable"));
                }
                catch (Exception problem) when (problem is BitwardenException or HttpRequestException or CryptographicException
                    or FormatException or OperationCanceledException)
                {
                    if (request.IsCancellationRequested) return;
                    if (device is not null && (challenge is null
                        || problem is BitwardenException { Problem: BitwardenProblem.DeviceLoginExpired }))
                        ResetVerification();
                    if (challenge is not null) setCode("");
                    if (problem is BitwardenException { Problem: BitwardenProblem.SsoExpired or BitwardenProblem.SsoAccountMismatch
                        or BitwardenProblem.PasskeyExpired or BitwardenProblem.PasskeyAccountMismatch }
                        || enterpriseCode is not null && challenge is null) ResetVerification();
                    ReportError(challenge is not null && problem is BitwardenException { Problem: BitwardenProblem.SignInRejected }
                        ? t.Get(hardware ? "Accounts.SecurityKeyRejected" : duo ? "Accounts.DuoRejected" : "Accounts.VerificationCodeRejected")
                        : SignInError(t, problem));
                }
                catch (Exception problem)
                {
                    CrashGuard.Record(problem, "AccountPages.Submit");
                    if (!request.IsCancellationRequested && mounted.Current) ReportError(t.Get("Vault.VaultOperationFailed"));
                }
                finally
                {
                    secret = null;
                    activeRequest.Current = null;
                    if (mounted.Current) setBusy(false);
                }
            }

            async void SendVerificationEmail()
            {
                if (activeRequest.Current is not null || challenge is null || (!challenge.IsNewDevice && method != TwoFactorMethod.Email)
                    || ValidatedUrl(out var endpoints) is not { } url) return;
                var device = deviceVerification.Current;
                var enterprise = ssoCode.Current;
                var secret = device is null && enterprise is null ? OpenVerificationPassword() : null;
                if (device is null && enterprise is null && string.IsNullOrEmpty(secret))
                {
                    ResetVerification();
                    ReportError(t.Get("Accounts.SignInCredentialsHint"));
                    return;
                }

                using var request = new CancellationTokenSource();
                activeRequest.Current = request;
                setBusy(true);
                setSendingEmail(true);
                try
                {
                    if (enterprise is not null)
                        await Props.Client.RequestEnterpriseSsoEmailAsync(enterprise, Props.DeviceId, challenge.SsoEmailSessionToken, request.Token);
                    else if (device is not null)
                        await Props.Client.RequestDeviceSignInVerificationEmailAsync(device, request.Token);
                    else
                        await Props.RequestVerificationEmail(email.Trim(), server, url, endpoints, secret!, challenge.IsNewDevice, request.Token);
                    if (!request.IsCancellationRequested)
                    {
                        setCode("");
                        Props.Notify(t.Get("Accounts.VerificationEmailRequested"), InfoBarSeverity.Informational);
                    }
                }
                catch (Exception problem) when (problem is BitwardenException or HttpRequestException or CryptographicException
                    or FormatException or OperationCanceledException)
                {
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.VerificationEmailFailed"));
                }
                catch (Exception problem)
                {
                    CrashGuard.Record(problem, "AccountPages.SendVerificationEmail");
                    if (!request.IsCancellationRequested) ReportError(t.Get("Accounts.VerificationEmailFailed"));
                }
                finally
                {
                    secret = null;
                    activeRequest.Current = null;
                    if (!request.IsCancellationRequested)
                    {
                        setSendingEmail(false);
                        setBusy(false);
                    }
                }
            }

            void ShowPasswordHint()
            {
                if (activeRequest.Current is not null) return;
                if (password.Current is { } field) field.Password = "";
                setShowPasswordHint(true);
                Props.Notify("", InfoBarSeverity.Informational);
            }

            void ClosePasswordHint()
            {
                setShowPasswordHint(false);
                setCredentials(false);
                Props.Notify("", InfoBarSeverity.Informational);
            }

            async void SendPasswordHint()
            {
                if (activeRequest.Current is not null || ValidatedUrl(out var endpoints) is not { } url) return;
                using var request = new CancellationTokenSource();
                activeRequest.Current = request;
                setBusy(true);
                Props.Notify("", InfoBarSeverity.Informational);
                try
                {
                    await Props.RequestPasswordHint(email.Trim(), server, url, endpoints, request.Token);
                    if (request.IsCancellationRequested || !mounted.Current) return;
                    ClosePasswordHint();
                    Props.Notify(t.Get("Accounts.PasswordHintRequested"), InfoBarSeverity.Success);
                }
                catch (Exception error) when (error is HttpRequestException or OperationCanceledException)
                {
                    if (!request.IsCancellationRequested && mounted.Current)
                        ReportError(t.Get("Accounts.PasswordHintRequestFailed"));
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "AccountPages.SendPasswordHint");
                    if (!request.IsCancellationRequested && mounted.Current)
                        ReportError(t.Get("Accounts.PasswordHintRequestFailed"));
                }
                finally
                {
                    activeRequest.Current = null;
                    if (mounted.Current) setBusy(false);
                }
            }

            var serverLabels = new[] { "bitwarden.com", "bitwarden.eu", t.Get("Accounts.SelfHosted") };
            if (creating)
                return new ComponentElement(typeof(CreateAccountPage), new CreateAccountProps(t, Props.Client, email, server,
                    address =>
                    {
                        if (!AccountProfile.IsEmailValid(address))
                        {
                            ReportError(t.Get("Accounts.EnterAValidEmailAddress"));
                            return null;
                        }
                        return ValidatedEnvironment(out var endpoints) is { } url
                            ? new AccountProfile(Guid.NewGuid(), address.Trim(), server, url) { Endpoints = endpoints }
                            : null;
                    },
                    (submit, enabled) => EnvironmentFields(submit, enabled, "Accounts.RegistrationServer"),
                    () => setCreating(false), address =>
                    {
                        setEmail(address);
                        setCredentials(true);
                        setCreating(false);
                    }, Props.Notify));

            if (showPasswordHint)
                return PasswordHintPage(t, email, setEmail, busy, SendPasswordHint, ClosePasswordHint);

            if (waitingForDevice)
                return CenteredPage(Surface(VStack(16,
                    Title(t.Get("Accounts.DeviceSignIn")),
                    BodyStrong(email.Trim()).TextWrapping(),
                    HStack(8, BusyRing(), Description(t.Get(fingerprint is null
                        ? "Accounts.DeviceSignInSending" : "Accounts.DeviceSignInWaiting"))),
                    fingerprint is { } phrase
                        ? Surface(VStack(6, Caption(t.Get("DeviceLogin.Fingerprint")), BodyStrong(phrase).TextWrapping()), 12)
                        : null,
                    fingerprint is not null ? Description(t.Get("Accounts.DeviceSignInFingerprintHint")) : null,
                    Button(t.Get("Common.Cancel"), () => activeRequest.Current?.Cancel())
                        .AutomationName(t.Get("Common.Cancel")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch)
                    ), 24).MaxWidth(440));

            Element VerificationForm(LoginVerification verification)
            {
                var emailCode = verification.IsNewDevice || method == TwoFactorMethod.Email;
                var codeLabel = t.Get(emailCode ? "Accounts.EmailVerificationCode" : method == TwoFactorMethod.YubiKeyOtp
                    ? "Accounts.YubiKeyOtp" : "Accounts.AuthenticatorCode");
                var hint = verification.IsNewDevice ? t.Get("Accounts.DeviceVerificationRequired")
                    : hardware ? t.Get("Accounts.SecurityKeyHint")
                    : duo ? t.Get("Accounts.DuoHint")
                    : method == TwoFactorMethod.YubiKeyOtp ? t.Get("Accounts.YubiKeyOtpHint")
                    : !emailCode ? t.Get("Accounts.AuthenticatorHint")
                    : verification.ObscuredEmail is { } destination ? t.Format("Accounts.VerificationEmailAddress", destination)
                    : t.Get("Accounts.VerificationEmailHint");
                if (verification.RequiresWebVault)
                    return VStack(12, Description(t.Get("Accounts.UseWebVaultForVerification")),
                        SignInLink(t.Get("Accounts.OpenWebVault"), verification.WebVault, !busy));
                return VStack(12, Description(hint),
                    interactive ? null : TextBox(code, setCode, header: codeLabel).CornerRadius(Radius).AutomationName(codeLabel)
                        .Ref(verificationCodeField)
                        .Set(control =>
                        {
                            control.MaxLength = 64;
                            control.IsSpellCheckEnabled = false;
                            control.IsTextPredictionEnabled = false;
                            EnterToSubmit.Bind(control, Submit);
                        }).IsEnabled(!busy),
                    emailCode && (ssoCode.Current is null || verification.SsoEmailSessionToken is not null)
                        ? Button(t.Get("Accounts.SendVerificationCode"), SendVerificationEmail).SubtleButton().IsEnabled(!busy)
                        .HAlign(HorizontalAlignment.Left) : null,
                    verification.IsNewDevice || deviceVerification.Current is not null || ssoCode.Current is not null
                        ? null : CheckBox(rememberDevice, setRememberDevice,
                        t.Get("Accounts.RememberDeviceFor30Days")).IsEnabled(!busy));
            }

            var form = credentials ? VStack(12,
                BodyStrong(email.Trim()).TextWrapping(),
                Description(server == AccountServer.SelfHosted ? (custom.WebVault ?? selfHosted).Trim() : serverLabels[(int)server]),
                challenge is { } verification ? VerificationForm(verification)
                    : PasswordBox().Header(t.Get("Common.MasterPassword")).AutomationName(t.Get("Common.MasterPassword"))
                        .MaxLength(1024).CornerRadius(Radius).Ref(password)
                        .Set(control => EnterToSubmit.Bind(control, Submit)).IsEnabled(!busy))
                : VStack(12,
                    TextBox(email, setEmail, header: t.Get("Common.EmailAddress")).CornerRadius(Radius)
                        .Set(control => { control.MaxLength = 254; control.IsSpellCheckEnabled = false; EnterToSubmit.Bind(control, Continue); })
                        .IsEnabled(!busy),
                    CheckBox(remember, setRemember, t.Get("Accounts.RememberEmail")).IsEnabled(!busy));
            var label = t.Get(waitingForSso ? "Accounts.WaitingForSso" : waitingForPasskey ? "Accounts.WaitingForPasskey" : sendingEmail ? "Accounts.SendingVerificationCode" : busy ? "Accounts.SigningIn"
                : hardware ? "Accounts.UseSecurityKey" : duo ? "Accounts.DuoVerification"
                : challenge is not null ? "Accounts.VerifySignIn"
                : awaitingUnlock ? "Common.Unlock" : credentials ? "Common.SignIn" : "Common.Continue");

            var verificationLinks = challenge is { IsNewDevice: false } twoStep
                ? VStack(8,
                    twoStep.Methods.Count > 1 ? Button(t.Get("Accounts.SelectAnotherMethod"), () => setShowVerificationMethods(true))
                        .AutomationName(t.Get("Accounts.SelectAnotherMethod")).CornerRadius(Radius)
                        .HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy && !showVerificationMethods) : null,
                    SignInLink(t.Get("Accounts.UseRecoveryCode"), new Uri(twoStep.WebVault, "#/recover-2fa"), !busy))
                : null;
            var methodDialog = showVerificationMethods && challenge is { Methods.Count: > 1 } options
                ? VerificationMethodDialog(t, options.Methods, Props.Theme, selected =>
                {
                    setShowVerificationMethods(false);
                    if (selected is null || selected == method) return;
                    setMethod(selected);
                    setCode("");
                    Props.Notify("", InfoBarSeverity.Informational);
                }) : null;

            return CenteredPage(Surface(VStack(18,
                IconButton(t.Get("Accounts.Back"), AppIcons.Back, Back).SubtleButton().IsEnabled(!busy)
                    .HAlign(HorizontalAlignment.Left),
                Title(t.Get(challenge is not null ? "Accounts.VerifySignIn"
                    : credentials ? "Accounts.EnterMasterPassword" : "Common.SignIn")),
                form,
                awaitingUnlock ? Description(t.Get(authenticatedUnlock.Current?.IsPasskey == true
                    ? "Accounts.PasskeyUnlockHint" : "Accounts.SsoUnlockHint")) : null,
                challenge?.RequiresWebVault == true ? null : Button(HStack(8, busy ? BusyRing() : null, Body(label)), credentials ? Submit : Continue)
                    .AutomationName(label).AccentButton().CornerRadius(Radius).IsEnabled(!busy)
                    .Height(42).HAlign(HorizontalAlignment.Stretch),
                (interactive || waitingForSso || waitingForPasskey) && busy ? Button(t.Get("Common.Cancel"), () => activeRequest.Current?.Cancel())
                    .AutomationName(t.Get("Common.Cancel")).SubtleButton().HAlign(HorizontalAlignment.Stretch) : null,
                verificationLinks,
                Props.UnlockAuthenticated is not null && challenge is null && !awaitingUnlock
                    ? Button(t.Get("Accounts.PasskeySignIn"), StartPasskeyLogin)
                        .AutomationName(t.Get("Accounts.PasskeySignIn")).CornerRadius(Radius).IsEnabled(!busy)
                        .Height(42).HAlign(HorizontalAlignment.Stretch) : null,
                Props.UnlockAuthenticated is not null && challenge is null && !awaitingUnlock
                    ? Button(t.Get("Accounts.EnterpriseSso"), StartEnterpriseSso)
                        .AutomationName(t.Get("Accounts.EnterpriseSso")).CornerRadius(Radius).IsEnabled(!busy)
                        .Height(42).HAlign(HorizontalAlignment.Stretch) : null,
                credentials && challenge is null && !awaitingUnlock ? Button(t.Get("Accounts.DeviceSignIn"), StartDeviceLogin)
                    .AutomationName(t.Get("Accounts.DeviceSignIn")).CornerRadius(Radius).IsEnabled(!busy)
                    .Height(42).HAlign(HorizontalAlignment.Stretch) : null,
                credentials && challenge is null && !awaitingUnlock ? Button(t.Get("Accounts.PasswordHint"), ShowPasswordHint)
                    .AutomationName(t.Get("Accounts.PasswordHint")).SubtleButton().IsEnabled(!busy)
                    .HAlign(HorizontalAlignment.Stretch) : null,
                methodDialog,
                duoPrompt is not null && window is not null ? duoPrompt.Render(window.NativeWindow, t, Props.Theme) : null,
                credentials ? null : EnvironmentFields(Continue, !busy, "Accounts.SigningInOn"),
                credentials ? null : CreateAccountButton(t, () => setCreating(true), !busy)), 24).MaxWidth(440));

            Element EnvironmentFields(Action submit, bool enabled, string caption)
            {
                return VStack(10,
                    ComboBox(serverLabels, (int)server, index =>
                    {
                        if (Enum.IsDefined((AccountServer)index)) setServer((AccountServer)index);
                    }).Header(t.Get(caption)).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch).IsEnabled(enabled),
                    server == AccountServer.SelfHosted
                        ? VStack(10, Endpoint(t.Get("Accounts.ServerAddress"), selfHosted, setSelfHosted),
                            Expander(t.Get("Accounts.CustomEnvironment"), VStack(8,
                                Description(t.Get("Accounts.DefaultEndpointHint")),
                                Endpoint(t.Get("Accounts.WebVaultURL"), custom.WebVault, value => setCustom(custom with { WebVault = value })),
                                Endpoint(t.Get("Accounts.APIURL"), custom.Api, value => setCustom(custom with { Api = value })),
                                Endpoint(t.Get("Accounts.IdentityURL"), custom.Identity, value => setCustom(custom with { Identity = value })),
                                Endpoint(t.Get("Accounts.IconsURL"), custom.Icons, value => setCustom(custom with { Icons = value })),
                                Endpoint(t.Get("Accounts.NotificationsURL"), custom.Notifications,
                                    value => setCustom(custom with { Notifications = value }))))
                                .WholeCardHover().HAlign(HorizontalAlignment.Stretch).IsEnabled(enabled).Set(control => control.HorizontalContentAlignment = HorizontalAlignment.Stretch))
                        : null);

                Element Endpoint(string label, string? value, Action<string> change) =>
                    TextBox(value ?? "", change, "https://", label).AutomationName(label).CornerRadius(Radius).IsEnabled(enabled)
                        .Set(control => { control.MaxLength = 2048; EnterToSubmit.Bind(control, submit); });
            }
        }
    }

    private static Element CreateAccountButton(UiText t, Action open, bool enabled) =>
        Button(t.Get("Accounts.CreateAccount"), open).AutomationName(t.Get("Accounts.CreateAccount"))
            .SubtleButton().CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch).IsEnabled(enabled);

    private static string SignInError(UiText t, Exception error) => error is BitwardenException problem ? problem.Problem switch
    {
        BitwardenProblem.SignInRejected => t.Get("Accounts.SignInRejected"),
        BitwardenProblem.UnknownLoginDevice => t.Get("Accounts.DeviceSignInUnknown"),
        BitwardenProblem.DeviceLoginExpired => t.Get("Accounts.DeviceSignInExpired"),
        BitwardenProblem.SsoExpired => t.Get("Accounts.SsoExpired"),
        BitwardenProblem.SsoAccountMismatch => t.Get("Accounts.SsoAccountMismatch"),
        BitwardenProblem.PasskeyUnavailable => t.Get("Accounts.PasskeyUnavailable"),
        BitwardenProblem.PasskeyExpired => t.Get("Accounts.PasskeyExpired"),
        BitwardenProblem.PasskeyAccountMismatch => t.Get("Accounts.PasskeyAccountMismatch"),
        BitwardenProblem.UnsupportedSsoUnlock => t.Get("Accounts.UnsupportedSsoUnlock"),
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
