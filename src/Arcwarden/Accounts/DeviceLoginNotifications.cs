using System.Runtime.InteropServices;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.Windows.AppNotifications;
using Microsoft.Windows.AppNotifications.Builder;

namespace Arcwarden;

internal sealed class DeviceLoginNotifications(DispatcherQueue dispatcher) : IDisposable
{
    private const int MaxVisibleRequests = 8;
    private readonly Dictionary<string, Pending> _pending = new(StringComparer.Ordinal);
    private AppNotificationManager? _manager;
    private bool _registrationFailed;

    private sealed record Pending(Guid RequestId, uint NotificationId, DateTimeOffset Expires, Func<bool, Task> Respond);

    internal void Show(DeviceLoginRequest request, string phrase, UiText text, Func<bool, Task> respond)
    {
        var now = DateTimeOffset.UtcNow;
        var expires = request.Created.AddMinutes(15);
        foreach (var key in _pending.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToArray())
            _pending.Remove(key);

        if (expires <= now || _pending.Count >= MaxVisibleRequests || _pending.Values.Any(item => item.RequestId == request.Id)) return;
        if (!Register()) return;
        var token = Guid.NewGuid().ToString("N");
        try
        {
            var notification = new AppNotificationBuilder()
                .AddText(text.Get("DeviceLogin.NotificationTitle"))
                .AddText(phrase, new AppNotificationTextProperties().SetMaxLines(3))
                .AddText(text.Format("DeviceLogin.NotificationHint", request.DeviceType ?? text.Get("DeviceLogin.UnknownDevice")))
                .AddButton(new AppNotificationButton(text.Get("DeviceLogin.NotificationApprove")).AddArgument("approve", token))
                .AddButton(new AppNotificationButton(text.Get("DeviceLogin.Deny")).AddArgument("deny", token))
                .BuildNotification();
            notification.Expiration = expires;
            _manager!.Show(notification);
            if (notification.Id != 0) _pending[token] = new(request.Id, notification.Id, expires, respond);
        }
        catch (Exception error) when (IsNotificationError(error)) { }
    }

    internal void ShowResult(string title, string message)
    {
        if (_manager is null) return;
        try
        {
            var notification = new AppNotificationBuilder().AddText(title).AddText(message).BuildNotification();
            notification.Expiration = DateTimeOffset.UtcNow.AddMinutes(1);
            _manager.Show(notification);
        }
        catch (Exception error) when (IsNotificationError(error)) { }
    }

    internal void Remove(Guid requestId)
    {
        foreach (var (token, entry) in _pending.Where(pair => pair.Value.RequestId == requestId).ToArray())
        {
            _pending.Remove(token);
            _ = RemoveAsync(entry.NotificationId);
        }
    }

    internal void Clear()
    {
        var ids = _pending.Values.Select(entry => entry.NotificationId).ToArray();
        _pending.Clear();
        foreach (var id in ids) _ = RemoveAsync(id);
    }

    private bool Register()
    {
        if (_manager is not null) return true;
        if (_registrationFailed) return false;
        AppNotificationManager? manager = null;
        try
        {
            manager = AppNotificationManager.Default;
            manager.NotificationInvoked += OnInvoked;
            manager.Register();
            _manager = manager;
            return true;
        }
        catch (Exception error) when (IsNotificationError(error))
        {
            if (manager is not null) manager.NotificationInvoked -= OnInvoked;
            _registrationFailed = true;
            return false;
        }
    }

    private void OnInvoked(AppNotificationManager sender, AppNotificationActivatedEventArgs args)
    {
        var arguments = args.Arguments;
        var approve = arguments.TryGetValue("approve", out var token);
        if (!approve && !arguments.TryGetValue("deny", out token) || string.IsNullOrEmpty(token)) return;
        dispatcher.TryEnqueue(() => _ = RespondAsync(token, approve));
    }

    private async Task RespondAsync(string token, bool approve)
    {
        if (!_pending.Remove(token, out var pending)) return;
        _ = RemoveAsync(pending.NotificationId);
        if (pending.Expires > DateTimeOffset.UtcNow) await pending.Respond(approve);
    }

    private async Task RemoveAsync(uint notificationId)
    {
        if (_manager is not { } manager) return;
        try { await manager.RemoveByIdAsync(notificationId); }
        catch (Exception error) when (IsNotificationError(error)) { }
    }

    public void Dispose()
    {
        Clear();
        if (_manager is not { } manager) return;
        _manager = null;
        manager.NotificationInvoked -= OnInvoked;
        try { manager.Unregister(); }
        catch (Exception error) when (IsNotificationError(error)) { }
    }

    private static bool IsNotificationError(Exception error) =>
        error is COMException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or TypeLoadException;
}
