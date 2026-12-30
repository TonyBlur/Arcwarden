using Arcwarden.Core;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml.Controls;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private async Task ShowDeviceLoginNotificationsAsync(AppWindow window, AccountProfile account, VaultSession session,
        Guid device, UiText t, DeviceLoginNotifications? manager, Action refresh, Func<bool> isCurrent,
        Action<string, InfoBarSeverity> notify, CancellationToken listenerCancellation, CancellationToken sessionCancellation)
    {
        bool Current() => isCurrent() && !listenerCancellation.IsCancellationRequested;
        if (!Current()) return;

        try
        {
            using var interactive = _windowEfficiency?.KeepResponsive();
            var requests = await session.ReadDeviceLoginRequestsAsync(listenerCancellation);
            if (!Current()) return;
            refresh();
            if (requests.Length == 0) return;

            var visible = false;
            try
            {
                visible = window.IsVisible && window.Presenter is not OverlappedPresenter { State: OverlappedPresenterState.Minimized };
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            if (visible)
            {
                notify(t.Get("DeviceLogin.NewRequest"), InfoBarSeverity.Informational);
                return;
            }
            if (manager is null) return;
            foreach (var request in requests)
                manager.Show(request, request.Fingerprint(account.Email, EffWords.Value), t, async approve =>
                {
                    if (!isCurrent()) return;
                    try
                    {
                        using var approvalPriority = _windowEfficiency?.KeepResponsive();
                        await session.RespondToDeviceLoginAsync(request, device, approve, sessionCancellation);
                        if (isCurrent()) manager.ShowResult(t.Get("DeviceLogin.Title"),
                            t.Get(approve ? "DeviceLogin.Approved" : "DeviceLogin.Denied"));
                    }
                    catch (Exception error) when (DeviceLoginPage.IsRequestError(error))
                    {
                        if (isCurrent()) manager.ShowResult(t.Get("DeviceLogin.Title"), t.Get("DeviceLogin.ResponseUnconfirmed"));
                    }
                    catch (Exception error)
                    {
                        CrashGuard.Record(error, "DeviceLoginNotificationFlow.Respond");
                        if (isCurrent()) manager.ShowResult(t.Get("DeviceLogin.Title"), t.Get("DeviceLogin.ResponseUnconfirmed"));
                    }
                    if (isCurrent()) refresh();
                });
        }
        catch (Exception error) when (DeviceLoginPage.IsRequestError(error)) { }
        catch (Exception error) { CrashGuard.Record(error, "DeviceLoginNotificationFlow.Show"); }
    }
}
