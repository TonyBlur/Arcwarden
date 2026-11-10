using System.Security.Cryptography;
using Bytewarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private int BrowserStatus(BrowserFamily family, Guid user) => BrowserSession(family, user) is { } session
        ? BrowserHelloKey(session.AccountId) is not null ? 0 : 8
        : -1;

    private VaultSession? BrowserSession(BrowserFamily family, Guid user)
    {
        if (_exitRequested || _browserRegistrations[family] != BrowserRegistration.On ||
            _preferences.ActiveAccountId is not { } active || !_sessions.TryGetValue(active, out var session)
            || session.UserId != user || session.AccountSecurityVersion != 0 || _sessions.Values.Count(item => item.UserId == user) != 1)
            return null;
        return session;
    }

    private SessionUnlockKey? BrowserHelloKey(Guid account) =>
        _preferences.Accounts.Any(profile => profile.Id == account && profile.WindowsHelloEnabled)
            ? _unlockKeys.GetValueOrDefault(account) : null;

    private async Task<bool> AuthenticateBrowserAsync(ReactorWindow window, BrowserFamily family, Guid user, CancellationToken cancellation)
    {
        if (BrowserSession(family, user) is not { } session || _browserPromptOpen || BrowserHelloKey(session.AccountId) is null)
            return false;
        _browserPromptOpen = true;
        var epoch = _securityEpoch;
        try
        {
            window.Show();
            window.Activate();
            var t = new UiText(_preferences.Language);
            var result = await WindowsHelloUnlock.VerifyAsync(window.NativeWindow, t,
                t.Choose("验证身份以连接 Bitwarden 浏览器扩展", "Verify your identity to connect the Bitwarden browser extension"));
            return result.Verified && epoch == _securityEpoch && !cancellation.IsCancellationRequested
                && ReferenceEquals(session, BrowserSession(family, user)) && BrowserHelloKey(session.AccountId) is not null;
        }
        finally { _browserPromptOpen = false; }
    }

    private async Task<byte[]?> UnlockBrowserAsync(ReactorWindow window, BrowserFamily family, Guid user, CancellationToken cancellation)
    {
        if (BrowserSession(family, user) is not { } session || _browserPromptOpen ||
            BrowserHelloKey(session.AccountId) is not { } sealedKey) return null;

        _browserPromptOpen = true;
        var epoch = _securityEpoch;
        var account = _preferences.Accounts.First(profile => profile.Id == session.AccountId);
        try
        {
            window.Show();
            window.Activate();
            if (window.NativeWindow.Content is not FrameworkElement root || root.XamlRoot is null) return null;
            var t = new UiText(_preferences.Language);
            var dialog = new ContentDialog
            {
                XamlRoot = root.XamlRoot,
                RequestedTheme = _preferences.Theme,
                Title = t.Choose("解锁 Bitwarden 浏览器扩展", "Unlock the Bitwarden browser extension"),
                Content = t.Choose($"允许浏览器扩展解锁 {account.Email} 的密码库？", $"Allow the browser extension to unlock the vault for {account.Email}?"),
                PrimaryButtonText = t.Choose("继续使用 Windows Hello", "Continue with Windows Hello"),
                CloseButtonText = t.Choose("取消", "Cancel"),
            };
            using var dismissed = cancellation.Register(() => root.DispatcherQueue.TryEnqueue(() => dialog.Hide()));
#pragma warning disable REACTOR_DIALOG_001 // The native messaging request owns this cancellable dialog.
            if (await dialog.ShowAsync() != ContentDialogResult.Primary || !Current()) return null;
#pragma warning restore REACTOR_DIALOG_001
            var key = await sealedKey.OpenWithHelloAsync(window.NativeWindow, t,
                t.Choose("验证身份以解锁 Bitwarden 浏览器扩展", "Verify your identity to unlock the Bitwarden browser extension"));
            if (Current()) return key;
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            return null;
        }
        catch (Exception error) when (error is CryptographicException or System.Runtime.InteropServices.COMException
            or InvalidOperationException or UnauthorizedAccessException) { return null; }
        finally { _browserPromptOpen = false; }

        bool Current() => epoch == _securityEpoch && !cancellation.IsCancellationRequested
            && ReferenceEquals(session, BrowserSession(family, user))
            && ReferenceEquals(sealedKey, BrowserHelloKey(session.AccountId));
    }

    private static Task<T> DispatchAsync<T>(DispatcherQueue dispatcher, Func<Task<T>> action, CancellationToken cancellation)
    {
        var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!dispatcher.TryEnqueue(async () =>
        {
            try
            {
                cancellation.ThrowIfCancellationRequested();
                completion.TrySetResult(await action());
            }
            catch (OperationCanceledException) { completion.TrySetCanceled(cancellation); }
            catch (Exception error) { completion.TrySetException(error); }
        }))
            completion.TrySetCanceled();
        return completion.Task;
    }
}
