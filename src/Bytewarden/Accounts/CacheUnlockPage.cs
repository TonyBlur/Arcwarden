using Bytewarden.Core;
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
    private sealed record CacheUnlockProps(UiText Text, AccountProfile Account, Func<string, CancellationToken, Task> Unlock,
        Action SignIn, bool Busy, Action? Hello, Action? Pin);

    private sealed class CacheUnlockPage : Component<CacheUnlockProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var password = this.UseElementRef<PasswordBox>();
            var pending = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            async void Unlock()
            {
                if (pending.Current is not null || Props.Busy || password.Current is not { Password.Length: > 0 } field) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                var secret = field.Password;
                field.Password = "";
                try { await Props.Unlock(secret, request.Token); }
                catch (OperationCanceledException) { }
                finally { pending.Current = null; secret = ""; }
            }
            return CenteredPage(Surface(VStack(16,
                Tile("\uE72E", 44).HAlign(HorizontalAlignment.Left),
                Title(t.Get("Unlock.UnlockVault")),
                VStack(4, BodyStrong(ProfileName(Props.Account)).TextWrapping(), Description(ServerLabel(t, Props.Account))),
                PasswordBox().Header(t.Get("Common.MasterPassword")).AutomationName(t.Get("Common.MasterPassword"))
                    .MaxLength(1024).CornerRadius(Radius).Ref(password).Set(control => EnterToSubmit.Bind(control, Unlock)).IsEnabled(!Props.Busy),
                Description(t.Get("Unlock.CachedVaultUnlockHint")),
                Button(HStack(8, Props.Busy ? BusyRing() : null, Body(t.Get("Common.Unlock"))), Unlock)
                    .AutomationName(t.Get("Common.Unlock")).AccentButton().CornerRadius(Radius).Height(42)
                    .HorizontalContentAlignment(HorizontalAlignment.Center).HAlign(HorizontalAlignment.Stretch).IsEnabled(!Props.Busy),
                Props.Hello is null ? null : UnlockOption(t.Get("Accounts.UnlockWithWindowsHello"),
                    HelloGlyph, Props.Hello, Props.Busy),
                Props.Pin is null ? null : UnlockOption(t.Get("Accounts.UnlockWithPIN"),
                    PinGlyph, Props.Pin, Props.Busy),
                Button(t.Get("Unlock.SignInAgain"), Props.SignIn).AutomationName(t.Get("Unlock.SignInAgain"))
                    .SubtleButton().CornerRadius(Radius).IsEnabled(!Props.Busy)), 24).MaxWidth(440));
        }
    }

    private static ButtonElement UnlockOption(string label, string glyph, Action action, bool busy) =>
        IconButton(label, glyph, action).Height(42).HAlign(HorizontalAlignment.Stretch)
            .HorizontalContentAlignment(HorizontalAlignment.Center).IsEnabled(!busy);
}
