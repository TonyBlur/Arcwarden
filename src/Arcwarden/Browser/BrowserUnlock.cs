using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private BrowserRegistrations _browserRegistrations = BrowserBridge.Read();
    private bool _browserPromptOpen;

    private void ReadBrowserRegistrations(Action<BrowserRegistrations> refresh)
    {
        var registrations = BrowserBridge.Read();
        if (registrations == _browserRegistrations) return;
        _browserRegistrations = registrations;
        refresh(registrations);
    }

    private BrowserRegistration UpdateBrowserRegistration(bool enabled, bool replaceExisting, Action<BrowserRegistrations> refresh)
    {
        var result = BrowserBridge.Set(enabled, replaceExisting);
        ReadBrowserRegistrations(refresh);
        return result;
    }

    private Action ListenBrowser(DispatcherQueue? dispatcher, BrowserFamily family)
    {
        if (dispatcher is null || _browserRegistrations[family] != BrowserRegistration.On) return () => { };
        var lifetime = new CancellationTokenSource();
        var version = typeof(VaultWindow).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        Task<int> Status(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
            () => Task.FromResult(BrowserStatus(family, user)), cancellation);
        BrowserUnlockConnection Connect(nint parent)
        {
            Task<bool> Authenticate(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => AuthenticateBrowserAsync(family, user, parent, cancellation), cancellation);
            Task<bool> AuthenticateActive(CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => _preferences.ActiveAccountId is { } id && _sessions.TryGetValue(id, out var active)
                    ? AuthenticateBrowserAsync(family, active.UserId, parent, cancellation) : Task.FromResult(false), cancellation);
            Task<byte[]?> Unlock(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => UnlockBrowserAsync(family, user, parent, cancellation), cancellation);
            return new BrowserUnlockConnection(new BrowserUnlockProtocol(Status, Authenticate, Unlock),
                new BrowserSdkProtocol(Status, AuthenticateActive, Unlock, version));
        }
        var listener = BrowserBridge.ListenAsync(family, Connect, lifetime.Token);
        return () =>
        {
            lifetime.Cancel();
            _ = listener.ContinueWith(_ => lifetime.Dispose(), TaskScheduler.Default);
        };
    }

    private int BrowserStatus(BrowserFamily family, Guid user)
    {
        if (BrowserSession(family, user) is not { } session) return BrowserUnlockProtocol.UnmatchedAccount;
        if (!BrowserHelloEnabled(session.AccountId)) return BrowserUnlockProtocol.NotEnabled;
        return session.IsUnlocked && BrowserHelloKey(session.AccountId) is not null
            ? BrowserUnlockProtocol.Available : BrowserUnlockProtocol.UnlockNeeded;
    }

    private VaultSession? BrowserSession(BrowserFamily family, Guid user)
    {
        if (_exitRequested || _browserRegistrations[family] != BrowserRegistration.On ||
            _preferences.ActiveAccountId is not { } active || !_sessions.TryGetValue(active, out var session)
            || session.UserId != user || _sessions.Values.Count(item => item.UserId == user) != 1)
            return null;
        return session;
    }

    private bool BrowserHelloEnabled(Guid account) =>
        _preferences.Accounts.Any(profile => profile.Id == account && profile.WindowsHelloEnabled);

    private SessionUnlockKey? BrowserHelloKey(Guid account) =>
        BrowserHelloEnabled(account) ? _unlockKeys.GetValueOrDefault(account) : null;

    private async Task<bool> AuthenticateBrowserAsync(BrowserFamily family, Guid user, nint parent, CancellationToken cancellation)
    {
        if (BrowserSession(family, user) is not { IsUnlocked: true } session || _browserPromptOpen || BrowserHelloKey(session.AccountId) is null)
            return false;
        var owner = BrowserHelloWindow.Resolve(family, parent);
        if (owner == 0) return false;
        using var responsive = _windowEfficiency?.KeepResponsive();
        _browserPromptOpen = true;
        var epoch = _securityEpoch;
        try
        {
            var t = new UiText(_preferences.Language);
            var result = await WindowsHelloUnlock.VerifyAsync(owner, t,
                t.Get("Browser.VerifyExtensionConnection"), cancellation);
            return result.Verified && epoch == _securityEpoch && session.IsUnlocked && !cancellation.IsCancellationRequested
                && ReferenceEquals(session, BrowserSession(family, user)) && BrowserHelloKey(session.AccountId) is not null;
        }
        finally { _browserPromptOpen = false; }
    }

    private async Task<byte[]?> UnlockBrowserAsync(BrowserFamily family, Guid user, nint parent, CancellationToken cancellation)
    {
        if (BrowserSession(family, user) is not { IsUnlocked: true } session || _browserPromptOpen ||
            BrowserHelloKey(session.AccountId) is not { } sealedKey) return null;

        var owner = BrowserHelloWindow.Resolve(family, parent);
        if (owner == 0) return null;
        using var responsive = _windowEfficiency?.KeepResponsive();
        _browserPromptOpen = true;
        var epoch = _securityEpoch;
        try
        {
            if (!Current()) return null;
            var t = new UiText(_preferences.Language);
            var key = await sealedKey.OpenWithBrowserHelloAsync(owner, t,
                t.Get("Browser.VerifyExtensionUnlock"), cancellation);
            if (Current()) return key;
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            return null;
        }
        catch (Exception error) when (error is CryptographicException or System.Runtime.InteropServices.COMException
            or InvalidOperationException or UnauthorizedAccessException) { return null; }
        finally { _browserPromptOpen = false; }

        bool Current() => epoch == _securityEpoch && session.IsUnlocked && !cancellation.IsCancellationRequested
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
