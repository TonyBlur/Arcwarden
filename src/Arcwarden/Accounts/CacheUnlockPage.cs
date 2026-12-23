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
    private sealed record CacheUnlockProps(UiText Text, AccountProfile Account, Func<string, CancellationToken, Task> Unlock,
        Action SignIn, bool Busy, bool HasPassword, bool LiveSession, Action? Hello, Action? Pin,
        Func<CancellationToken, Task>? Passkey);

    private sealed class CacheUnlockPage : Component<CacheUnlockProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var password = this.UseElementRef<PasswordBox>();
            var pending = UseRef<CancellationTokenSource?>(null);
            var passkeyPending = UseRef(false);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            async Task RunAsync(Func<CancellationToken, Task> action, bool passkey = false)
            {
                if (pending.Current is not null || Props.Busy) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                passkeyPending.Current = passkey;
                try { await action(request.Token); }
                catch (OperationCanceledException) when (request.IsCancellationRequested) { }
                finally
                {
                    pending.Current = null;
                    passkeyPending.Current = false;
                }
            }

            void Unlock()
            {
                if (password.Current is not { Password.Length: > 0 } field) return;
                CrashGuard.Run("CacheUnlockPage.Unlock", () => RunAsync(cancellation =>
                {
                    var secret = field.Password;
                    field.Password = "";
                    return Props.Unlock(secret, cancellation);
                }));
            }

            void UnlockWithPasskey()
            {
                if (Props.Passkey is { } unlock)
                    CrashGuard.Run("CacheUnlockPage.UnlockWithPasskey", () => RunAsync(unlock, passkey: true));
            }
            ButtonElement? passkeyButton = null;
            if (Props.Passkey is not null)
            {
                var label = t.Get("Unlock.WithPasskey");
                passkeyButton = Button(HStack(8, Props.Busy && passkeyPending.Current ? BusyRing() : Glyph("\uE192"), Body(label)), UnlockWithPasskey)
                    .AutomationName(label).CornerRadius(Radius).Height(42)
                    .HorizontalContentAlignment(HorizontalAlignment.Center).HAlign(HorizontalAlignment.Stretch).IsEnabled(!Props.Busy);
                if (!Props.HasPassword) passkeyButton = passkeyButton.AccentButton();
            }

            return CenteredPage(Surface(VStack(16,
                Tile("\uE72E", 44).HAlign(HorizontalAlignment.Left),
                Title(t.Get("Unlock.UnlockVault")),
                VStack(4, BodyStrong(ProfileName(Props.Account)).TextWrapping(), Description(ServerLabel(t, Props.Account))),
                !Props.HasPassword ? null : VStack(16,
                    PasswordBox().Header(t.Get("Common.MasterPassword")).AutomationName(t.Get("Common.MasterPassword"))
                        .MaxLength(1024).CornerRadius(Radius).Ref(password).Set(control => EnterToSubmit.Bind(control, Unlock)).IsEnabled(!Props.Busy),
                    Description(t.Get(Props.LiveSession ? "Unlock.LiveVaultUnlockHint" : "Unlock.CachedVaultUnlockHint")),
                    Button(HStack(8, Props.Busy && !passkeyPending.Current ? BusyRing() : null, Body(t.Get("Common.Unlock"))), Unlock)
                        .AutomationName(t.Get("Common.Unlock")).AccentButton().CornerRadius(Radius).Height(42)
                        .HorizontalContentAlignment(HorizontalAlignment.Center).HAlign(HorizontalAlignment.Stretch).IsEnabled(!Props.Busy)),
                passkeyButton,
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
