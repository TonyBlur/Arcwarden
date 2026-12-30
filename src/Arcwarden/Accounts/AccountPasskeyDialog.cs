using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record AccountPasskeyDialogProps(UiText Text, ElementTheme Theme, Window Window, AccountProfile Account,
        VaultSession Session, Func<bool> Current, Action<string, InfoBarSeverity> Notify, Action Refresh, Action Close);

    private sealed class AccountPasskeyDialog : Component<AccountPasskeyDialogProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var passwordBox = this.UseElementRef<PasswordBox>();
            var (credentials, setCredentials) = UseState<AccountPasskey[]?>(null);
            var (loadError, setLoadError) = UseState<string?>(null);
            var (revision, setRevision) = UseState(0);
            var (creating, setCreating) = UseState(false);
            var (pending, setPending) = UseState<(PasskeyEnrollment Enrollment, PasskeyAttestation Attestation)?>(null);
            var (name, setName) = UseState("");
            var (useEncryption, setUseEncryption) = UseState(false);
            var (busy, setBusy) = UseState(false);
            var (message, setMessage) = UseState<string?>(null);
            var request = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => request.Current?.Cancel(), []);
            UseEffect(() =>
            {
                var source = new CancellationTokenSource();
                _ = LoadAsync(source.Token);
                return () => { source.Cancel(); source.Dispose(); };
            }, revision);

            async Task LoadAsync(CancellationToken cancellation)
            {
                try
                {
                    var result = await p.Session.ReadAccountPasskeysAsync(cancellation);
                    if (!cancellation.IsCancellationRequested && p.Current()) setCredentials(result);
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                catch (Exception error) when (IsPasskeyFailure(error))
                {
                    if (!cancellation.IsCancellationRequested && p.Current()) setLoadError(Describe(error));
                }
            }

            void Reload()
            {
                setLoadError(null);
                setCredentials(null);
                setRevision(revision + 1);
            }

            void ResetForm()
            {
                if (passwordBox.Current is { } field) field.Password = "";
                setCreating(false);
                setPending(null);
                setMessage(null);
                setName("");
            }

            async Task RunAsync(Func<CancellationToken, Task> action)
            {
                if (request.Current is not null || !p.Current()) return;
                using var source = new CancellationTokenSource();
                request.Current = source;
                setBusy(true);
                setMessage(null);
                try { await action(source.Token); }
                catch (OperationCanceledException) when (source.IsCancellationRequested) { }
                catch (PasskeyEnrollmentUnconfirmedException)
                {
                    if (source.IsCancellationRequested || !p.Current()) return;
                    ResetForm();
                    Reload();
                    p.Notify(t.Get("AccountPasskeys.Unconfirmed"), InfoBarSeverity.Warning);
                }
                catch (Exception error) when (IsPasskeyFailure(error))
                {
                    if (!source.IsCancellationRequested && p.Current()) setMessage(Describe(error));
                }
                finally
                {
                    request.Current = null;
                    if (!source.IsCancellationRequested && p.Current()) setBusy(false);
                }
            }

            void Create()
            {
                if (passwordBox.Current is not { Password.Length: > 0 } field || !p.Current())
                {
                    if (p.Current()) setMessage(t.Get("MasterPassword.EnterCurrent"));
                    return;
                }
                var password = field.Password;
                field.Password = "";
                CrashGuard.Run("AccountPasskeyDialog.Create", () => RunAsync(async cancellation =>
                {
                    var enrollment = await p.Session.BeginPasskeyEnrollmentAsync(password, cancellation);
                    password = "";
                    if (!p.Current() || cancellation.IsCancellationRequested) return;
                    var attestation = await WindowsWebAuthn.CreateCredentialAsync(p.Window, enrollment.Request, cancellation);
                    if (attestation is null || !p.Current() || cancellation.IsCancellationRequested) return;
                    setUseEncryption(attestation.SupportsPrf && WindowsWebAuthn.SupportsPrf);
                    setPending((enrollment, attestation));
                }));
            }

            void Save()
            {
                if (pending is not { } credential || !VaultSession.IsPasskeyNameValid(name) || !p.Current()) return;
                CrashGuard.Run("AccountPasskeyDialog.Save", () => RunAsync(async cancellation =>
                {
                    var prf = useEncryption ? p.Session.GetEnrollmentPrfRequest(credential.Enrollment, credential.Attestation) : null;
                    if (useEncryption && prf is null)
                    {
                        setMessage(t.Get("AccountPasskeys.EncryptionUnavailable"));
                        return;
                    }
                    using var assertion = prf is null ? null : await WindowsWebAuthn.GetAssertionAsync(p.Window, prf, cancellation);
                    if (!p.Current() || cancellation.IsCancellationRequested || prf is not null && assertion is null) return;
                    if (prf is not null && assertion?.PrfOutput is not { Length: 32 })
                    {
                        setMessage(t.Get("AccountPasskeys.EncryptionUnavailable"));
                        return;
                    }
                    try
                    {
                        await p.Session.FinishPasskeyEnrollmentAsync(credential.Enrollment, credential.Attestation, name, prf, assertion, cancellation);
                    }
                    catch (Exception error) when (IsPasskeyFailure(error))
                    {
                        if (!cancellation.IsCancellationRequested && p.Current()) ResetForm();
                        throw;
                    }
                    if (!p.Current() || cancellation.IsCancellationRequested) return;
                    ResetForm();
                    Reload();
                    p.Notify(t.Get("AccountPasskeys.Created"), InfoBarSeverity.Success);
                    p.Refresh();
                }));
            }

            string Describe(Exception exception) => t.Get(exception switch
            {
                BitwardenException { Problem: BitwardenProblem.SignInRejected } => "ItemAuthorization.IncorrectMasterPassword",
                BitwardenException { Problem: BitwardenProblem.PasskeyUnavailable } => "AccountPasskeys.Unsupported",
                BitwardenException { Problem: BitwardenProblem.Offline } => "AccountPasskeys.Unsupported",
                COMException => "AccountPasskeys.WindowsFailed",
                HttpRequestException { StatusCode: System.Net.HttpStatusCode.BadRequest } => "AccountPasskeys.Rejected",
                _ => "AccountPasskeys.Failed",
            });

            Element CredentialRow(AccountPasskey credential) =>
                Surface(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    Glyph(AppIcons.Lock).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    VStack(2, BodyStrong(credential.Name).TextWrapping(),
                        Caption(t.Get(credential.Encryption switch
                        {
                            AccountPasskeyEncryption.Enabled => "AccountPasskeys.EncryptionEnabled",
                            AccountPasskeyEncryption.Available => "AccountPasskeys.EncryptionAvailable",
                            AccountPasskeyEncryption.Unsupported => "AccountPasskeys.AuthenticationOnly",
                            _ => "AccountPasskeys.EncryptionUnknown",
                        })).Foreground(Theme.SecondaryText)).Grid(row: 0, column: 1)) with { ColumnSpacing = 10 });

            var title = t.Get("AccountPasskeys.Title");
            var portal = WebAuthnRequest.WebVaultUri(p.Account) is { } web
                ? new UriBuilder(web.AbsoluteUri.TrimEnd('/') + "/") { Fragment = "/settings/security/password" }.Uri : null;
            var showingList = !creating;
            var passwordLabel = t.Get("MasterPassword.Current");
            var canAdd = credentials is { Length: < BitwardenClient.MaximumAccountPasskeys }
                && p.Session.CanEnrollAccountPasskey && WindowsWebAuthn.SupportsEnrollment;

            Element form = VStack(12,
                BodyStrong(p.Account.Email).TextWrapping(),
                message is null ? null : Description(message).TextWrapping().Foreground(Theme.Ref("SystemFillColorCriticalBrush")),
                busy || showingList && credentials is null && loadError is null
                    ? HStack(8, BusyRing(), Description(t.Get(busy ? "AccountPasskeys.Working" : "AccountPasskeys.Loading"))) : null,
                showingList && loadError is not null ? Description(loadError).TextWrapping() : null,
                showingList && credentials is { Length: 0 } ? Description(t.Get("AccountPasskeys.Empty")).TextWrapping() : null,
                showingList && credentials is { Length: > 0 }
                    ? VStack(6, credentials.Select(CredentialRow).ToArray()) : null,
                showingList ? WrapActions(
                    canAdd ? Button(t.Get("AccountPasskeys.New"), () => setCreating(true)).AccentButton().CornerRadius(Radius) : null,
                    Button(t.Get("AccountPasskeys.Reload"), Reload).SubtleButton().CornerRadius(Radius)
                        .IsEnabled(credentials is not null || loadError is not null),
                    portal is null ? null : Button(t.Get("AccountPasskeys.OpenWeb"), () =>
                        CrashGuard.Run("AccountPasskeyDialog.OpenWeb", async () =>
                        {
                            if (p.Current()) await Windows.System.Launcher.LaunchUriAsync(portal);
                        })).SubtleButton().CornerRadius(Radius)) : null,
                creating && pending is null ? PasswordBox().Header(passwordLabel).AutomationName(passwordLabel).Ref(passwordBox)
                    .MaxLength(BitwardenClient.RegistrationPasswordMaximum).CornerRadius(Radius).IsEnabled(!busy)
                    .Set(box => EnterToSubmit.Bind(box, Create)) : null,
                creating && pending is null ? WrapActions(
                    Button(t.Get("AccountPasskeys.Create"), Create).AccentButton().CornerRadius(Radius).IsEnabled(!busy),
                    Button(t.Get("Common.Cancel"), ResetForm).SubtleButton().CornerRadius(Radius).IsEnabled(!busy)) : null,
                pending is not { } created ? null : VStack(10,
                    TextBox(name, setName, header: t.Get("AccountPasskeys.Name")).AutomationName(t.Get("AccountPasskeys.Name"))
                        .CornerRadius(Radius).IsEnabled(!busy).Set(box => { box.MaxLength = 50; EnterToSubmit.Bind(box, Save); }),
                    created.Attestation.SupportsPrf
                        ? CheckBox(useEncryption, setUseEncryption, t.Get("AccountPasskeys.EnableEncryption")).IsEnabled(!busy)
                        : Description(t.Get("AccountPasskeys.AuthenticationOnly")).TextWrapping(),
                    WrapActions(Button(t.Get("Common.Save"), Save).AccentButton().CornerRadius(Radius)
                        .IsEnabled(!busy && VaultSession.IsPasskeyNameValid(name)),
                        Button(t.Get("Common.Cancel"), ResetForm).SubtleButton().CornerRadius(Radius).IsEnabled(!busy))));
            return DialogChrome.Create(t, title, form, p.Theme, canShow: p.Current).Closed(_ =>
            {
                request.Current?.Cancel();
                if (passwordBox.Current is { } field) field.Password = "";
                p.Close();
            });
        }

        private static bool IsPasskeyFailure(Exception error) => error is BitwardenException or VaultInputException
            or HttpRequestException or COMException or CryptographicException or JsonException or IOException
            or OperationCanceledException or DllNotFoundException or EntryPointNotFoundException;
    }
}
