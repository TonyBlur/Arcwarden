using Microsoft.UI.Dispatching;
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
    private sealed record SshApprovalProps(UiText Text, ElementTheme Theme, SshApproval Request);

    private sealed class SshApprovalDialog : Component<SshApprovalProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var request = Props.Request;
            var password = this.UseElementRef<PasswordBox>();

            return (ContentDialog(t.Get("SshAgent.Authorize"), VStack(12,
                Body(t.Format("SshAgent.AllowRequest", request.Client, request.Key.Name)).TextWrapping(),
                Description(request.Key.Fingerprint),
                request.Context.Forwarded ? Description(t.Get("SshAgent.Forwarded")) : null,
                request.Context.HostFingerprint is { } host ? Description(t.Format("SshAgent.Destination", host)).TextWrapping() : null,
                request.Context.SignatureNamespace is { } signatureNamespace
                    ? Description(t.Format("SshAgent.SignatureNamespace", signatureNamespace)).TextWrapping() : null,
                request.Key.RequiresMasterPassword
                    ? PasswordBox().Header(t.Get("Common.MasterPassword")).Ref(password).MaxLength(1024)
                        .CornerRadius(Radius).Set(control => EnterToSubmit.Bind(control, () =>
                        {
                            if (control.Password.Length > 0) request.Result.TrySetResult(control.Password);
                            control.Password = "";
                        }))
                    : null), t.Get(request.Remember ? "SshAgent.AllowUntilLocked" : "SshAgent.AllowOnce")).Closed(result =>
                {
                    var input = password.Current;
                    request.Result.TrySetResult(result == ContentDialogResult.Primary
                        ? request.Key.RequiresMasterPassword ? input?.Password : "" : null);
                    if (input is not null) input.Password = "";
                }) with
                {
                    IsOpen = true,
                    CloseButtonText = t.Get("Common.Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                }).Set((ContentDialog native) => native.RequestedTheme = Props.Theme);
        }
    }

    private Action StartSshAgent(DispatcherQueue dispatcher, Func<SshApproval, CancellationToken, Task<string?>> approval,
        Action<bool> setUnavailable)
    {
        try
        {
            var agent = new WindowsSshAgent(client => new Arcwarden.Core.SshAgentProtocol(
                cancellation => DispatchAsync(dispatcher, () => ListSshKeysAsync(cancellation), cancellation),
                (request, cancellation) => DispatchAsync(dispatcher,
                    () => ApproveSshUseAsync(client, request, approval, cancellation), cancellation)));
            setUnavailable(false);
            return agent.Dispose;
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException
            or UnauthorizedAccessException or IOException)
        {
            setUnavailable(true);
            return () => { };
        }
    }
}
