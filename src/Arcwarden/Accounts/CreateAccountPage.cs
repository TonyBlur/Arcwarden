using System.Net;
using System.Security.Cryptography;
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
    private sealed record CreateAccountProps(UiText Text, BitwardenClient Client, string InitialEmail, AccountServer Server,
        Func<string, AccountProfile?> ResolveAccount, Func<Action, bool, Element> Environment,
        Action Back, Action<string> SignIn, Action<string, InfoBarSeverity> Notify);

    private sealed class CreateAccountPage : Component<CreateAccountProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var (email, setEmail) = UseState(Props.InitialEmail);
            var (name, setName) = UseState("");
            var (hint, setHint) = UseState("");
            var (registration, setRegistration) = UseState<AccountRegistration?>(null);
            var (completed, setCompleted) = UseState<AccountProfile?>(null);
            var (busy, setBusy) = UseState(false);
            var activeRequest = UseRef<CancellationTokenSource?>(null);
            var mounted = UseRef(true);
            var emailInput = this.UseElementRef<TextBox>();
            var nameInput = this.UseElementRef<TextBox>();
            var hintInput = this.UseElementRef<TextBox>();
            var password = this.UseElementRef<PasswordBox>();
            var confirm = this.UseElementRef<PasswordBox>();

            UseEffect(() => () =>
            {
                mounted.Current = false;
                activeRequest.Current?.Cancel();
                ClearPasswords();
            }, []);

            void ClearPasswords()
            {
                if (password.Current is { } field) field.Password = "";
                if (confirm.Current is { } confirmation) confirmation.Password = "";
            }

            void Error(string key) => Props.Notify(t.Get(key), InfoBarSeverity.Error);

            async Task Run(Func<CancellationToken, Task> request, string failure)
            {
                if (activeRequest.Current is not null) return;
                using var cancellation = new CancellationTokenSource();
                activeRequest.Current = cancellation;
                setBusy(true);
                Props.Notify("", InfoBarSeverity.Informational);
                try { await request(cancellation.Token); }
                catch (HttpRequestException error) when (!cancellation.IsCancellationRequested && mounted.Current)
                {
                    Error(error.StatusCode == HttpStatusCode.TooManyRequests ? "Accounts.RegistrationRateLimited" : failure);
                }
                catch (Exception error) when (error is HttpRequestException or OperationCanceledException or BitwardenException or CryptographicException)
                {
                    if (!cancellation.IsCancellationRequested && mounted.Current) Error(failure);
                }
                finally
                {
                    activeRequest.Current = null;
                    if (mounted.Current) setBusy(false);
                }
            }

            void Begin()
            {
                if (activeRequest.Current is not null ||
                    (registration?.Account ?? Props.ResolveAccount(emailInput.Current?.Text ?? email)) is not { } account) return;
                CrashGuard.Run("CreateAccountPage.Begin", () => Run(async cancellation =>
                {
                    var result = await Props.Client.BeginRegistrationAsync(account, nameInput.Current?.Text ?? name, cancellation);
                    if (mounted.Current && !cancellation.IsCancellationRequested) setRegistration(result);
                }, "Accounts.RegistrationStartFailed"));
            }

            void Finish()
            {
                if (activeRequest.Current is not null || registration?.Step != RegistrationStep.SetPassword) return;
                var secret = password.Current?.Password ?? "";
                if (secret.Length < BitwardenClient.RegistrationPasswordMinimum)
                {
                    Props.Notify(t.Format("Accounts.RegistrationPasswordMinimum", BitwardenClient.RegistrationPasswordMinimum),
                        InfoBarSeverity.Error);
                    return;
                }
                if (!string.Equals(secret, confirm.Current?.Password, StringComparison.Ordinal))
                {
                    Error("Accounts.RegistrationPasswordMismatch");
                    return;
                }

                var passwordHint = hintInput.Current?.Text ?? hint;
                if (!BitwardenClient.IsRegistrationHintSafe(passwordHint, secret))
                {
                    Error("Accounts.RegistrationHintContainsPassword");
                    return;
                }

                ClearPasswords();
                CrashGuard.Run("CreateAccountPage.Finish", async () =>
                {
                    try
                    {
                        await Run(async cancellation =>
                        {
                            await Props.Client.FinishRegistrationAsync(registration, secret, cancellation, passwordHint);
                            if (!mounted.Current || cancellation.IsCancellationRequested) return;
                            setCompleted(registration.Account);
                            setRegistration(null);
                        }, "Accounts.RegistrationFinishFailed");
                    }
                    finally { secret = ""; }
                });
            }

            void Back()
            {
                Props.Notify("", InfoBarSeverity.Informational);
                ClearPasswords();
                if (completed is { } account) Props.SignIn(account.Email);
                else if (registration is null) Props.Back();
                else
                {
                    setRegistration(null);
                    setHint("");
                }
            }

            Element Primary(string key, Action action)
            {
                var label = t.Get(key);
                return Button(HStack(8, busy ? BusyRing() : null, Body(label)), action)
                    .AutomationName(label).AccentButton().CornerRadius(Radius)
                    .Height(42).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy);
            }

            Element Input(string key, string value, int length, Action<string> change, ElementRef<TextBox> field, Action submit)
            {
                var label = t.Get(key);
                return TextBox(value, change, header: label).CornerRadius(Radius).AutomationName(label).Ref(field).IsEnabled(!busy)
                    .Set(control =>
                    {
                        control.MaxLength = length;
                        control.IsSpellCheckEnabled = false;
                        EnterToSubmit.Bind(control, submit);
                    });
            }

            Element Secret(string key, ElementRef<PasswordBox> field)
            {
                var label = t.Get(key);
                return PasswordBox().Header(label).AutomationName(label).CornerRadius(Radius)
                    .MaxLength(BitwardenClient.RegistrationPasswordMaximum).Ref(field).IsEnabled(!busy)
                    .Set(control => EnterToSubmit.Bind(control, Finish));
            }

            Element SignIn(string address) => Button(t.Get("Common.SignIn"), () => Props.SignIn(address))
                .SubtleButton().CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy);

            Element Target(AccountRegistration attempt) => VStack(4,
                BodyStrong(attempt.Account.Email).TextWrapping(), Description(attempt.WebVault.AbsoluteUri));

            var heading = completed is not null ? "Accounts.RegistrationComplete" : registration?.Step switch
            {
                RegistrationStep.CheckEmail => "Accounts.RegistrationCheckEmail",
                RegistrationStep.SetPassword => "Accounts.RegistrationSetPassword",
                _ => "Accounts.CreateAccount",
            };
            Element form = completed is { } created ? VStack(12,
                Description(t.Get("Accounts.RegistrationCompleteHint")), Primary("Common.SignIn", () => Props.SignIn(created.Email)))
                : registration?.Step switch
                {
                    RegistrationStep.CheckEmail => VStack(12, Target(registration),
                        Description(t.Get("Accounts.RegistrationCheckEmailHint")),
                        SignInLink(t.Get("Accounts.OpenWebVault"), registration.WebVault, !busy),
                        Button(t.Get("Accounts.RegistrationResendEmail"), Begin).SubtleButton().IsEnabled(!busy)
                            .HAlign(HorizontalAlignment.Stretch), SignIn(registration.Account.Email)),
                    RegistrationStep.SetPassword => VStack(12, Target(registration),
                        Description(t.Format("Accounts.RegistrationPasswordMinimum", BitwardenClient.RegistrationPasswordMinimum)),
                        Secret("Common.MasterPassword", password), Secret("Accounts.RegistrationConfirmPassword", confirm),
                        Input("Accounts.RegistrationPasswordHint", hint, BitwardenClient.RegistrationHintMaximum, setHint, hintInput, Finish),
                        Primary(busy ? "Accounts.RegistrationCreating" : "Accounts.CreateAccount", Finish),
                        SignInLink(t.Get("Accounts.RegistrationOpenWeb"), registration.WebRegistration, !busy)),
                    RegistrationStep.WebVault => VStack(12, Target(registration),
                        Description(t.Get("Accounts.RegistrationWebHint")),
                        SignInLink(t.Get("Accounts.RegistrationOpenWeb"), registration.WebRegistration, !busy),
                        SignIn(registration.Account.Email)),
                    _ => VStack(12, Input("Common.EmailAddress", email, 254, setEmail, emailInput, Begin),
                        Input("Accounts.RegistrationName", name, BitwardenClient.RegistrationNameMaximum, setName, nameInput, Begin),
                        Props.Environment(Begin, !busy),
                        Props.Server == AccountServer.SelfHosted ? null : WrapActions(
                            SignInLink(t.Get("Accounts.RegistrationTerms"), new Uri("https://bitwarden.com/terms/"), !busy),
                            SignInLink(t.Get("Accounts.RegistrationPrivacy"), new Uri("https://bitwarden.com/privacy/"), !busy)),
                        Primary(busy ? "Accounts.RegistrationSending" : "Common.Continue", Begin)),
                };

            return CenteredPage(Surface(VStack(18,
                IconButton(t.Get("Accounts.Back"), AppIcons.Back, Back).SubtleButton().IsEnabled(!busy)
                    .HAlign(HorizontalAlignment.Left),
                Title(t.Get(heading)), form), 24).MaxWidth(440));
        }
    }
}
