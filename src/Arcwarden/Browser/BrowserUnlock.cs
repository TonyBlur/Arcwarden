using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record BrowserSyncCallbacks(
        Action<Guid> LockAccount,
        Func<Guid, byte[], CancellationToken, Task<bool>> UnlockAccount);

    private BrowserRegistrations _browserRegistrations = BrowserBridge.Read();
    private bool _browserPromptOpen;
    private BrowserSyncCallbacks? _browserSyncCallbacks;
    private DispatcherQueue? _browserDispatcher;
    private BrowserSharedUnlockHub? _sharedUnlock;

    private BrowserSharedUnlockHub EnsureSharedUnlockHub() =>
        _sharedUnlock ??= new BrowserSharedUnlockHub(new VaultWindowSharedUnlockHost(this));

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

    private void NotifyBrowserLock(Guid userId)
    {
        if (userId == Guid.Empty) return;
        var hub = EnsureSharedUnlockHub();
        CrashGuard.Run("VaultWindow.NotifyBrowserLock", () => Task.Run(() => hub.NotifyLocalLockAsync(userId)));
    }

    private void NotifyBrowserUnlock(Guid userId)
    {
        if (userId == Guid.Empty) return;
        var hub = EnsureSharedUnlockHub();
        CrashGuard.Run("VaultWindow.NotifyBrowserUnlock", () => Task.Run(() => hub.NotifyLocalUnlockAsync(userId)));
    }

    private void ForgetBrowserUser(Guid userId)
    {
        if (userId == Guid.Empty) return;
        _sharedUnlock?.ForgetUser(userId);
    }

    private Action StartBrowserSharedUnlockSync(DispatcherQueue? dispatcher)
    {
        _browserDispatcher = dispatcher;
        if (dispatcher is null || (_browserRegistrations.Chromium != BrowserRegistration.On
            && _browserRegistrations.Firefox != BrowserRegistration.On))
            return () => { };
        var hub = EnsureSharedUnlockHub();
        var lifetime = new CancellationTokenSource();
        var loop = hub.RunPeriodicSyncAsync(lifetime.Token);
        return () =>
        {
            lifetime.Cancel();
            _ = loop.ContinueWith(task => { _ = task.Exception; lifetime.Dispose(); }, TaskScheduler.Default);
        };
    }

    private Action ListenBrowser(DispatcherQueue? dispatcher, BrowserFamily family)
    {
        _browserDispatcher = dispatcher;
        if (dispatcher is null || _browserRegistrations[family] != BrowserRegistration.On) return () => { };
        var lifetime = new CancellationTokenSource();
        var hub = EnsureSharedUnlockHub();
        var version = typeof(VaultWindow).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        Task<int> Status(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
            () => Task.FromResult(BrowserStatus(family, user)), cancellation);
        BrowserUnlockConnection Connect(nint parent, Func<Func<byte[]?>, CancellationToken, Task> pushFrame)
        {
            Task<bool> Authenticate(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => AuthenticateBrowserAsync(family, user, parent, cancellation), cancellation);
            Task<bool> AuthenticateActive(CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => _preferences.ActiveAccountId is { } id && _sessions.TryGetValue(id, out var active)
                    ? AuthenticateBrowserAsync(family, active.UserId, parent, cancellation) : Task.FromResult(false), cancellation);
            Task<byte[]?> Unlock(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => UnlockBrowserAsync(family, user, parent, cancellation), cancellation);
            return new BrowserUnlockConnection(new BrowserUnlockProtocol(Status, Authenticate, Unlock),
                new BrowserSdkProtocol(Status, AuthenticateActive, Unlock, version, hub, pushFrame));
        }
        var listener = BrowserBridge.ListenAsync(family, Connect, lifetime.Token);
        return () =>
        {
            lifetime.Cancel();
            _ = listener.ContinueWith(task => { _ = task.Exception; lifetime.Dispose(); }, TaskScheduler.Default);
        };
    }

    private Guid? ResolveUniqueUserId(AccountProfile profile) =>
        _sessions.TryGetValue(profile.Id, out var session) ? session.UserId : profile.UserId;

    private AccountProfile? FindUniqueAccountByUserId(Guid userId)
    {
        if (userId == Guid.Empty) return null;
        AccountProfile? match = null;
        foreach (var profile in _preferences.Accounts)
        {
            if (ResolveUniqueUserId(profile) != userId) continue;
            if (match is not null) return null;
            match = profile;
        }
        return match;
    }

    private List<Guid> ListUniqueBrowserUsers()
    {
        var counts = new Dictionary<Guid, int>();
        foreach (var profile in _preferences.Accounts)
        {
            // Exclude explicitly signed-out accounts with no active session so shared-unlock
            // does not broadcast stale lock states for signed-out accounts (bitwarden/clients#25926).
            if (profile.RequireOnlineSignIn && !_sessions.ContainsKey(profile.Id)) continue;
            if (ResolveUniqueUserId(profile) is { } userId && userId != Guid.Empty)
                counts[userId] = counts.GetValueOrDefault(userId) + 1;
        }
        return counts.Where(pair => pair.Value == 1).Select(pair => pair.Key).ToList();
    }

    private sealed class VaultWindowSharedUnlockHost(VaultWindow owner) : IBrowserSharedUnlockHost
    {
        public bool IsEnabled => !owner._exitRequested && owner._preferences.BrowserLockSync;

        private Task<T> RunOnUiAsync<T>(Func<Task<T>> action, CancellationToken cancellation)
        {
            var dispatcher = owner._browserDispatcher;
            if (dispatcher is null)
                return Task.FromCanceled<T>(cancellation.IsCancellationRequested ? cancellation : new CancellationToken(canceled: true));
            return DispatchAsync(dispatcher, action, cancellation);
        }

        public Task<IReadOnlyList<Guid>> ListUsersAsync(CancellationToken cancellation) =>
            RunOnUiAsync<IReadOnlyList<Guid>>(() => Task.FromResult<IReadOnlyList<Guid>>(owner.ListUniqueBrowserUsers()), cancellation);

        public Task<byte[]?> ExportUserKeyAsync(Guid userId, CancellationToken cancellation) =>
            RunOnUiAsync(() =>
            {
                if (owner.FindUniqueAccountByUserId(userId) is not { } profile
                    || !owner._sessions.TryGetValue(profile.Id, out var session) || !session.IsUnlocked)
                    return Task.FromResult<byte[]?>(null);
                return Task.FromResult(session.ExportUnlockKey());
            }, cancellation);

        public Task<long?> GetLastActivityAsync(Guid userId, CancellationToken cancellation) =>
            RunOnUiAsync(() =>
            {
                if (owner.FindUniqueAccountByUserId(userId) is not { } profile)
                    return Task.FromResult<long?>(null);
                return Task.FromResult<long?>(owner._activity.LastActivityUnixMs(profile.Id));
            }, cancellation);

        public Task MergeLastActivityAsync(Guid userId, long remoteUnixMs, CancellationToken cancellation) =>
            RunOnUiAsync(() =>
            {
                if (owner.FindUniqueAccountByUserId(userId) is { } profile)
                    owner._activity.MergeRemoteActivity(profile.Id, remoteUnixMs);
                return Task.FromResult(true);
            }, cancellation);

        public Task LockUserAsync(Guid userId, CancellationToken cancellation) =>
            RunOnUiAsync(() =>
            {
                if (owner.FindUniqueAccountByUserId(userId) is { } profile)
                    owner._browserSyncCallbacks?.LockAccount(profile.Id);
                return Task.FromResult(true);
            }, cancellation);

        public Task<bool> UnlockUserAsync(Guid userId, byte[] userKey, CancellationToken cancellation) =>
            RunOnUiAsync(() =>
            {
                if (owner.FindUniqueAccountByUserId(userId) is not { } profile
                    || owner._browserSyncCallbacks is not { } callbacks)
                    return Task.FromResult(false);
                return callbacks.UnlockAccount(profile.Id, userKey, cancellation);
            }, cancellation);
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
        var registration = cancellation.CanBeCanceled
            ? cancellation.Register(() => completion.TrySetCanceled(cancellation))
            : default;
        if (!dispatcher.TryEnqueue(async () =>
        {
            try
            {
                cancellation.ThrowIfCancellationRequested();
                completion.TrySetResult(await action());
            }
            catch (OperationCanceledException)
            {
                completion.TrySetCanceled(cancellation.IsCancellationRequested ? cancellation : new CancellationToken(canceled: true));
            }
            catch (Exception error) { completion.TrySetException(error); }
            finally { registration.Dispose(); }
        }))
        {
            registration.Dispose();
            completion.TrySetCanceled(cancellation.IsCancellationRequested ? cancellation : new CancellationToken(canceled: true));
        }
        return completion.Task;
    }
}
