using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private static Element SignInLink(string label, Uri destination, bool enabled) =>
        HyperlinkButton(new Command { Label = label }).NavigateUri(destination)
            .AutomationName(label).HAlign(HorizontalAlignment.Stretch).IsEnabled(enabled)
            .Set((HyperlinkButton button) => button.HorizontalContentAlignment = HorizontalAlignment.Center);

    private static Element PasswordHintPage(UiText t, string email, Action<string> change, bool busy, Action send, Action back)
    {
        var label = t.Get("Accounts.RequestPasswordHint");
        return CenteredPage(Surface(VStack(16,
            IconButton(t.Get("Accounts.Back"), AppIcons.Back, back).SubtleButton().IsEnabled(!busy)
                .HAlign(HorizontalAlignment.Left),
            Title(t.Get("Accounts.PasswordHint")),
            Description(t.Get("Accounts.PasswordHintInstructions")),
            TextBox(email, change, header: t.Get("Common.EmailAddress")).AutomationName(t.Get("Common.EmailAddress"))
                .CornerRadius(Radius).IsEnabled(!busy).Set(control =>
                {
                    control.MaxLength = 254;
                    control.IsSpellCheckEnabled = false;
                    control.IsTextPredictionEnabled = false;
                    EnterToSubmit.Bind(control, send);
                }),
            Button(HStack(8, busy ? BusyRing() : null, Body(label)), send).AutomationName(label)
                .AccentButton().CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch).Height(42).IsEnabled(!busy)), 24)
                .MaxWidth(440));
    }

    private static Element VerificationMethodDialog(UiText t, IReadOnlyList<TwoFactorMethod> methods,
        ElementTheme theme, Action<TwoFactorMethod?> closed)
    {
        ContentDialog? dialog = null;
        TwoFactorMethod? selected = null;
        var rows = methods.Select(method =>
        {
            var (title, description, icon) = method switch
            {
                TwoFactorMethod.WebAuthn => ("Accounts.SecurityKey", "Accounts.SecurityKeyHint", AppIcons.Key),
                TwoFactorMethod.Duo => ("Accounts.DuoVerification", "Accounts.DuoHint", AppIcons.Lock),
                TwoFactorMethod.OrganizationDuo => ("Accounts.OrganizationDuo", "Accounts.DuoHint", AppIcons.Lock),
                TwoFactorMethod.YubiKeyOtp => ("Accounts.YubiKeyOtp", "Accounts.YubiKeyOtpHint", AppIcons.Lock),
                TwoFactorMethod.Email => ("Accounts.EmailVerificationCode", "Accounts.VerificationEmailHint", AppIcons.Mail),
                _ => ("Accounts.AuthenticatorApp", "Accounts.AuthenticatorHint", AppIcons.KeyMultiple),
            };
            return (Element)Button(HStack(12,
                Tile(icon, 32).VAlign(VerticalAlignment.Center),
                VStack(2, BodyStrong(t.Get(title)).TextWrapping(), Description(t.Get(description)))),
                () =>
                {
                    selected = method;
                    dialog?.Hide();
                }).AutomationName(t.Get(title)).CornerRadius(Radius).Padding(10)
                .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Left);
        }).ToArray();
        return DialogChrome.Create(t, t.Get("Accounts.SelectVerificationMethod"), VStack(6, rows), theme,
            configure: native => dialog = native).Closed(_ => closed(selected));
    }
}
