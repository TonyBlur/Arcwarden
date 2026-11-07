using System.Security.Cryptography;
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
    private sealed record ItemAuthorizationRequest(Guid[] Ids, string Label, Action<VaultItemAccess> Authorized);
    private sealed record ItemAuthorizationProps(UiText Text, VaultSession Session, ItemAuthorizationRequest Request,
        ElementTheme Theme, Action Close);

    private sealed class ItemAuthorizationDialog : Component<ItemAuthorizationProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var password = this.UseElementRef<PasswordBox>();
            var (busy, setBusy) = UseState(false);
            var (error, setError) = UseState<string?>(null);
            var pending = UseRef(false);
            var lifetime = UseMemo(() => new CancellationTokenSource(), []);
            UseEffect(() => () => { lifetime.Cancel(); lifetime.Dispose(); }, []);

            async void Verify()
            {
                if (lifetime.IsCancellationRequested || pending.Current || password.Current is not { Password.Length: > 0 } input) return;
                var secret = input.Password;
                input.Password = "";
                var cancellation = lifetime.Token;
                pending.Current = true;
                setBusy(true);
                setError(null);
                VaultItemAccess? grant = null;
                var delivered = false;
                try
                {
                    grant = await Props.Session.AuthorizeItemsAsync(Props.Request.Ids, secret, cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    if (grant is null)
                    {
                        setError(t.Choose("主密码不正确，请重试。", "The master password is incorrect. Try again."));
                        return;
                    }
                    Props.Close();
                    Props.Request.Authorized(grant);
                    delivered = true;
                }
                catch (Exception exception) when (exception is VaultInputException or BitwardenException or CryptographicException
                    or FormatException or OperationCanceledException)
                {
                    if (!cancellation.IsCancellationRequested)
                        setError(t.Choose("无法验证此项目，请同步后重试。", "Could not authorize this item. Sync and try again."));
                }
                finally
                {
                    if (!delivered) grant?.Dispose();
                    pending.Current = false;
                    if (!cancellation.IsCancellationRequested && !delivered)
                    {
                        setBusy(false);
                        input.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (!cancellation.IsCancellationRequested && input.IsLoaded) input.Focus(FocusState.Programmatic);
                        });
                    }
                }
            }

            var content = VStack(12,
                Body(Props.Request.Label).TextWrapping(),
                Description(Props.Request.Ids.Length > 1
                    ? t.Choose("选中的项目需要再次验证主密码。", "The selected items require your master password again.")
                    : t.Choose("此项目需要再次验证主密码。", "This item requires your master password again.")),
                PasswordBox().Header(t.Choose("主密码", "Master password")).Ref(password)
                    .MaxLength(1024).CornerRadius(Radius).IsEnabled(!busy)
                    .Set(control => EnterToSubmit.Bind(control, Verify)),
                error is null ? null : Body(error).TextWrapping().Foreground(Theme.Ref("SystemFillColorCriticalBrush")),
                Button(HStack(8, busy ? BusyRing() : null, Body(t.Choose("验证", "Verify"))), Verify)
                    .AutomationName(t.Choose("验证主密码", "Verify master password")).AccentButton().CornerRadius(Radius)
                    .IsEnabled(!busy).HAlign(HorizontalAlignment.Right));
            return (ContentDialog(t.Choose("验证主密码", "Verify master password"), content, "")
                .Closed(_ => Props.Close()) with
                {
                    IsOpen = true, CloseButtonText = t.Choose("取消", "Cancel"),
                    DefaultButton = ContentDialogButton.None,
                }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Theme);
        }
    }
}
