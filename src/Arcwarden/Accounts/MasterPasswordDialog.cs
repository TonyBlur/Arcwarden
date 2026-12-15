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
    private sealed record MasterPasswordDialogProps(UiText Text, ElementTheme Theme, string Email,
        Func<bool> Current, Func<string, string, string, CancellationToken, Task<string?>> Submit, Action Close);

    private sealed class MasterPasswordDialog : Component<MasterPasswordDialogProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var currentInput = this.UseElementRef<PasswordBox>();
            var nextInput = this.UseElementRef<PasswordBox>();
            var confirmInput = this.UseElementRef<PasswordBox>();
            var hintInput = this.UseElementRef<TextBox>();
            var (busy, setBusy) = UseState(false);
            var (hintText, setHintText) = UseState("");
            var (message, setMessage) = UseState<string?>(null);
            var request = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => request.Current?.Cancel(), []);

            async void Submit()
            {
                if (request.Current is not null || !props.Current()) return;
                var current = currentInput.Current?.Password ?? "";
                var next = nextInput.Current?.Password ?? "";
                var hint = hintInput.Current?.Text ?? hintText;
                if (current.Length == 0) { setMessage(t.Get("MasterPassword.EnterCurrent")); return; }
                if (next.Length < BitwardenClient.RegistrationPasswordMinimum)
                {
                    setMessage(t.Format("Accounts.RegistrationPasswordMinimum", BitwardenClient.RegistrationPasswordMinimum));
                    return;
                }
                if (next == current) { setMessage(t.Get("MasterPassword.RequireDifferent")); return; }
                if (next != confirmInput.Current?.Password) { setMessage(t.Get("Accounts.RegistrationPasswordMismatch")); return; }
                if (!BitwardenClient.IsRegistrationHintSafe(hint, next))
                {
                    setMessage(t.Get("Accounts.RegistrationHintContainsPassword"));
                    return;
                }

                request.Current = new CancellationTokenSource();
                var source = request.Current;
                setBusy(true);
                setMessage(null);
                ClearInputs();
                try
                {
                    var error = await props.Submit(current, next, hint, source.Token);
                    if (!source.IsCancellationRequested && error is not null) setMessage(t.Get(error));
                }
                finally
                {
                    current = "";
                    next = "";
                    request.Current = null;
                    if (!source.IsCancellationRequested) setBusy(false);
                    source.Dispose();
                }
            }

            void ClearInputs()
            {
                if (currentInput.Current is { } first) first.Password = "";
                if (nextInput.Current is { } second) second.Password = "";
                if (confirmInput.Current is { } third) third.Password = "";
            }

            Element Secret(string key, ElementRef<PasswordBox> field)
            {
                var label = t.Get(key);
                return PasswordBox().Header(label).AutomationName(label).CornerRadius(Radius)
                    .MaxLength(BitwardenClient.RegistrationPasswordMaximum).Ref(field).IsEnabled(!busy)
                    .Set(control => EnterToSubmit.Bind(control, Submit));
            }

            var title = t.Get("MasterPassword.Change");
            var form = VStack(12,
                BodyStrong(props.Email).TextWrapping(),
                Description(t.Get("MasterPassword.SignInAgainHint")).TextWrapping(),
                Secret("MasterPassword.Current", currentInput), Secret("MasterPassword.New", nextInput),
                Secret("Accounts.RegistrationConfirmPassword", confirmInput),
                TextBox(hintText, setHintText, header: t.Get("Accounts.RegistrationPasswordHint")).Ref(hintInput).IsEnabled(!busy)
                    .AutomationName(t.Get("Accounts.RegistrationPasswordHint")).CornerRadius(Radius).Set(input =>
                    {
                        input.MaxLength = BitwardenClient.RegistrationHintMaximum;
                        input.IsSpellCheckEnabled = false;
                        EnterToSubmit.Bind(input, Submit);
                    }),
                message is null ? null : Description(message).TextWrapping()
                    .Foreground(Theme.Ref("SystemFillColorCriticalBrush")),
                Button(HStack(8, busy ? BusyRing() : null, Body(title)), Submit).AccentButton()
                    .AutomationName(title).CornerRadius(Radius).HAlign(HorizontalAlignment.Left).IsEnabled(!busy));
            return DialogChrome.Create(t, title, form, props.Theme, canShow: props.Current)
                .Closed(_ =>
                {
                    request.Current?.Cancel();
                    ClearInputs();
                    props.Close();
                });
        }
    }
}

