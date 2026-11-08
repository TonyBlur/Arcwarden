using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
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
                Title(t.Choose("解锁密码库", "Unlock vault")),
                VStack(4, BodyStrong(ProfileName(Props.Account)).TextWrapping(), Description(ServerLabel(t, Props.Account))),
                PasswordBox().Header(t.Choose("主密码", "Master password")).AutomationName(t.Choose("主密码", "Master password"))
                    .MaxLength(1024).CornerRadius(Radius).Ref(password).Set(control => EnterToSubmit.Bind(control, Unlock)).IsEnabled(!Props.Busy),
                Description(t.Choose("在此设备解锁已同步的加密副本，无需网络连接。", "Unlock the synced encrypted copy on this device. A network connection is not required.")),
                Button(HStack(8, Props.Busy ? BusyRing() : null, Body(t.Choose("解锁", "Unlock"))), Unlock)
                    .AutomationName(t.Choose("解锁", "Unlock")).AccentButton().CornerRadius(Radius).Height(42)
                    .HorizontalContentAlignment(HorizontalAlignment.Center).HAlign(HorizontalAlignment.Stretch).IsEnabled(!Props.Busy),
                Props.Hello is null ? null : UnlockOption(t.Choose("使用 Windows Hello 解锁", "Unlock with Windows Hello"),
                    HelloGlyph, Props.Hello, Props.Busy),
                Props.Pin is null ? null : UnlockOption(t.Choose("使用 PIN 解锁", "Unlock with PIN"),
                    PinGlyph, Props.Pin, Props.Busy),
                Button(t.Choose("重新登录", "Sign in again"), Props.SignIn).AutomationName(t.Choose("重新登录", "Sign in again"))
                    .SubtleButton().CornerRadius(Radius).IsEnabled(!Props.Busy)), 24).Width(440));
        }
    }

    private static ButtonElement UnlockOption(string label, string glyph, Action action, bool busy) =>
        IconButton(label, glyph, action).Height(42).HAlign(HorizontalAlignment.Stretch)
            .HorizontalContentAlignment(HorizontalAlignment.Center).IsEnabled(!busy);
}
