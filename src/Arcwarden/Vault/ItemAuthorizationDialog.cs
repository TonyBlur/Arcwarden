using System.Security.Cryptography;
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
    private sealed record ItemAuthorizationRequest(Guid[] Ids, string Label, Action<VaultItemAccess> Authorized);
    private sealed record ItemAuthorizationProps(UiText Text, VaultSession Session, ItemAuthorizationRequest Request,
        ElementTheme Theme, Action Close);

    private sealed class ItemAuthorizationDialog : Component<ItemAuthorizationProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var password = this.UseElementRef<PasswordBox>();
            var dialogRef = UseRef<ContentDialog?>(null);
            var pendingGrant = UseRef<VaultItemAccess?>(null);
            var (busy, setBusy) = UseState(false);
            var (error, setError) = UseState<string?>(null);
            var pending = UseRef(false);
            var lifetime = UseMemo(() => new CancellationTokenSource(), []);
            UseEffect(() => () =>
            {
                lifetime.Cancel();
                lifetime.Dispose();
                pendingGrant.Current?.Dispose();
                pendingGrant.Current = null;
            }, []);

            void DeliverPendingGrant()
            {
                var grant = pendingGrant.Current;
                pendingGrant.Current = null;
                if (grant is null) return;
                if (lifetime.IsCancellationRequested)
                {
                    grant.Dispose();
                    return;
                }
                Props.Request.Authorized(grant);
            }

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
                var handedOff = false;
                try
                {
                    grant = await Props.Session.AuthorizeItemsAsync(Props.Request.Ids, secret, cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    if (grant is null)
                    {
                        setError(t.Get("ItemAuthorization.IncorrectMasterPassword"));
                        return;
                    }
                    pendingGrant.Current?.Dispose();
                    pendingGrant.Current = grant;
                    handedOff = true;
                    if (dialogRef.Current is { XamlRoot: not null } native)
                    {
                        try
                        {
                            native.Hide();
                            return;
                        }
                        catch (Exception hideError) when (hideError is InvalidOperationException or ObjectDisposedException
                            or System.Runtime.InteropServices.COMException)
                        { }
                    }
                    Props.Close();
                    DeliverPendingGrant();
                }
                catch (Exception exception) when (exception is VaultInputException or BitwardenException or CryptographicException
                    or FormatException or OperationCanceledException)
                {
                    if (!cancellation.IsCancellationRequested)
                        setError(t.Get("ItemAuthorization.AuthorizationFailed"));
                }
                catch (Exception exception)
                {
                    CrashGuard.Record(exception, "ItemAuthorizationDialog.Verify");
                    if (!cancellation.IsCancellationRequested)
                        setError(t.Get("ItemAuthorization.AuthorizationFailed"));
                }
                finally
                {
                    if (!handedOff) grant?.Dispose();
                    pending.Current = false;
                    if (!cancellation.IsCancellationRequested && !handedOff)
                    {
                        setBusy(false);
                        input.DispatcherQueue?.TryEnqueue(() =>
                        {
                            if (!cancellation.IsCancellationRequested && input.IsLoaded) input.Focus(FocusState.Programmatic);
                        });
                    }
                }
            }

            var content = VStack(12,
                Body(Props.Request.Label).TextWrapping(),
                Description(Props.Request.Ids.Length > 1
                    ? t.Get("ItemAuthorization.RePromptForSelectedItems")
                    : t.Get("ItemAuthorization.RePromptForItem")),
                PasswordBox().Header(t.Get("Common.MasterPassword")).Ref(password)
                    .MaxLength(1024).CornerRadius(Radius).IsEnabled(!busy)
                    .Set(control => EnterToSubmit.Bind(control, Verify)),
                error is null ? null : Body(error).TextWrapping().Foreground(Theme.Ref("SystemFillColorCriticalBrush")),
                Button(HStack(8, busy ? BusyRing() : null, Body(t.Get("ItemAuthorization.Verify"))), Verify)
                    .AutomationName(t.Get("ItemAuthorization.VerifyMasterPassword")).AccentButton().CornerRadius(Radius)
                    .IsEnabled(!busy).HAlign(HorizontalAlignment.Right));
            return DialogChrome.Create(t, t.Get("ItemAuthorization.VerifyMasterPassword"), content, Props.Theme,
                configure: dialog => dialogRef.Current = dialog)
                .Closed(_ =>
                {
                    Props.Close();
                    DeliverPendingGrant();
                });
        }
    }
}
