using Arcwarden.Core;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.Windows.AppLifecycle;
using Windows.Networking.Connectivity;
using VirtualKey = Windows.System.VirtualKey;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow : Component
{
    private const string Vault = "vault";
    private const string Accounts = "accounts";
    private const string Settings = "settings";
    private const string Login = "login";
    private const string Generator = "generator";
    private const string Send = "send";
    private const string Import = "import";
    private const string Export = "export";
    private const string VerificationCodes = "verification-codes";
    private static readonly WindowIcon TrayIcon = WindowIcon.FromPath(Program.AssetPath("Arcwarden.ico"));
    private static readonly WindowIcon LockedTrayIcon = WindowIcon.FromPath(Program.AssetPath("Arcwarden.Locked.ico"));
    private static readonly string Logo = new Uri(Program.AssetPath("Arcwarden.png")).AbsoluteUri;
    private readonly WindowsClipboard _clipboard = new();
    private readonly BitwardenClient _client = new();
    private readonly VaultNotificationClient _notifications = new();
    private readonly VaultCacheStore _cache = new(Path.Combine(Preferences.StorageDirectory, "vaults"));
    private readonly AliasSettingsStore _aliasSettings = new(Path.Combine(Preferences.StorageDirectory, "aliases"));
    private readonly GeneratorOptionsStore _generatorOptions = new(Path.Combine(Preferences.StorageDirectory, "generator"));
    private readonly Dictionary<Guid, VaultSession> _sessions = [];
    private readonly Dictionary<Guid, SessionUnlockKey> _unlockKeys = [];
    private readonly Dictionary<Guid, int> _failedPins = [];
    private readonly Dictionary<(Guid Account, string Page), PageScrollPosition> _pageScrollPositions = [];
    private readonly VaultBrowseState _vaultBrowse = new();
    private readonly HashSet<string> _expandedSettingsSections = [];
    private readonly SessionActivity _activity = new();
    private readonly GeneratorHistory _generatorHistory = new();
    private WindowSignals? _signals;
    private WindowEfficiencyMode? _windowEfficiency;

    private BrowserRegistrations _browserRegistrations = BrowserBridge.Read();
    private Preferences _preferences;
    private bool _exitRequested;
    private int _securityEpoch;
    private int _vaultRevision;
    private long _notificationId;
    private bool _browserPromptOpen;
    private bool _vaultOperationPending;
    private static readonly TimeSpan SystemIdleLimit = TimeSpan.FromMinutes(5);

    internal VaultWindow(Preferences preferences) => _preferences = preferences;

    private sealed record Notice(long Id, string Message, InfoBarSeverity Severity);
    private enum SyncTrigger { Manual, Periodic, Unlock, Reconnect, ServerNotification }

    private SessionTimeoutPolicy TimeoutPolicyFor(VaultSession? session)
    {
        var policy = session?.SecurityPolicy.Timeout ?? default;
        if (policy.Limit != SessionTimeoutSettings.WhenSystemLocks || _signals is not { HasSessionLockMonitor: false } signals)
            return policy;
        // The official desktop client falls back to the sleep event when lock notifications are unavailable.
        return signals.HasPowerMonitor ? policy with { Limit = SessionTimeoutSettings.WhenSystemSleeps }
            : new(1, policy.RequiredAction, FixedDuration: true);
    }

    public override Element Render()
    {
        var window = UseWindow();
        var accountTrigger = this.UseElementRef<Microsoft.UI.Xaml.Controls.Button>();
        var noticeRef = this.UseElementRef<Microsoft.UI.Xaml.Controls.InfoBar>();
        var noticeSurface = this.UseElementRef<Microsoft.UI.Xaml.Controls.Border>();
        var navigationRef = this.UseElementRef<Microsoft.UI.Xaml.Controls.NavigationView>();
        var unlockSync = UseRef(new UnlockSyncGate<VaultSession>());
        var lastSyncAttempt = UseRef<(VaultSession? Session, DateTimeOffset Time)>(default);
        var (_, renderPreferences) = UseState(_preferences);
        var preferences = _preferences;
        var (startup, setStartup) = UseState(StartupState.Unavailable);
        var startupUpdating = UseRef(false);
        var startupRevision = UseRef(0);
        var (_, renderBrowserRegistrations) = UseState(_browserRegistrations);
        var (browserToggleRevision, setBrowserToggleRevision) = UseState(0);
        var (sshAgentUnavailable, setSshAgentUnavailable) = UseState(false);
        var (sshApproval, setSshApproval) = UseState<SshApproval?>(null);
        var sshApprovalPassword = this.UseElementRef<PasswordBox>();
        var (page, setPage) = UseState(Vault);
        var (trayViewReleased, setTrayViewReleased) = UseState(false);
        var workspaceReleased = UseRef(false);
        workspaceReleased.Current = trayViewReleased;
        var showWorkspaceRequested = UseRef(true);
        var canReleaseView = UseRef(false);
        var retainVaultView = UseRef<Func<bool>?>(null);
        var deviceBackPage = UseRef(Settings);
        var (openItem, setOpenItem) = UseState<Guid?>(null);
        var (startRegistration, setStartRegistration) = UseState(false);
        var (loginAccount, setLoginAccount) = UseState<AccountProfile?>(null);
        var (notice, setNotice) = UseState<Notice?>(null);
        var (_, renderVault) = UseState(0);
        var (vaultBusy, setVaultBusy) = UseState(false);
        var busyNow = UseRef(false);
        busyNow.Current = vaultBusy;
        var (syncing, setSyncing) = UseState(false);
        var (sendRevision, setSendRevision) = UseState(0);
        var remoteSendRevision = UseRef(0);
        var (deviceLoginRevision, setDeviceLoginRevision) = UseState(0);
        var deviceLoginNotifications = UseRef<DeviceLoginNotifications?>(null);
        UseEffect(() =>
        {
            if (window is null) return () => { };
            var manager = new DeviceLoginNotifications(window.NativeWindow.DispatcherQueue);
            deviceLoginNotifications.Current = manager;
            return () =>
            {
                deviceLoginNotifications.Current = null;
                manager.Dispose();
            };
        }, window ?? (object)"no-window");
        var remoteDeviceLoginRevision = UseRef(0);
        var (confirmReload, setConfirmReload) = UseState(false);
        var (browserSwitch, setBrowserSwitch) = UseState<int?>(null);
        var (accountFingerprint, setAccountFingerprint) = UseState<(VaultSession Session, int Epoch, string Phrase)?>(null);
        var (folderDialog, setFolderDialog) = UseState<FolderDialogState?>(null);
        var (capturePolicy, setCapturePolicy) = UseState((Failed: false, Revision: 0));
        var systemDark = UseIsDarkTheme();
        var t = new UiText(preferences.Language);
        var account = preferences.Accounts.FirstOrDefault(profile => profile.Id == preferences.ActiveAccountId);
        var session = account is null ? null : _sessions.GetValueOrDefault(account.Id);
        var helloEnabled = account?.WindowsHelloEnabled == true;
        var securityPolicy = session?.SecurityPolicy ?? default;
        var timeoutPolicy = TimeoutPolicyFor(session);
        var pinEnabled = securityPolicy.AllowsConfiguredPin && !string.IsNullOrEmpty(account?.ProtectedPinVerifier);
        var quickUnlockAvailable = session is not null && _unlockKeys.ContainsKey(session.AccountId);
        var unlocked = session?.IsUnlocked == true;
        var accountTimeout = timeoutPolicy.Apply(preferences.TimeoutFor(account));
        var canUnlockLive = session?.HasMasterPassword == true;
        var canUnlockPasskey = UseMemo(() => !unlocked && session?.HasPasskeyUnlock == true && WindowsWebAuthn.SupportsPrf,
            session ?? (object)"no-session", unlocked, session?.Revision ?? 0);
        var canUnlockWithPassword = !unlocked && (canUnlockLive
            || account is not null && !accountTimeout.SignsOut && _cache.Exists(account));
        var vault = UseMemo(() => unlocked && !trayViewReleased ? session!.ReadItemsForDisplay() : null,
            session ?? (object)"no-session", unlocked, trayViewReleased, session?.Revision ?? 0, CultureInfo.CurrentCulture);
        var sharedFolderTrees = UseMemo(() => vault is null ? [] : VaultSharedFolders.Build(vault,
            StringComparer.Create(t.Culture, ignoreCase: true)), vault?.Collections ?? (object)"no-collections",
            vault?.Organizations ?? (object)"no-organizations", t.Culture);
        UseEffect(() =>
        {
            if (sshApproval is not null && (!unlocked || sshApproval.Epoch != _securityEpoch))
                sshApproval.Result.TrySetResult(null);
        }, sshApproval, unlocked, _securityEpoch);
        var hasCodes = vault?.Items.Any(item => item.HasTotp && !item.IsDeleted) == true;
        var pinScope = UseMemo(() => account is not null && session is not null
            ? VaultSharedFolderPins.ScopeKey(account, session.UserId) : null, account, session ?? (object)"no-session");
        Guid[] pinnedSharedFolders = pinScope is null ? [] : preferences.PinnedSharedFolders.GetValueOrDefault(pinScope) ?? [];
        var availablePage = CanOpenPage(page, unlocked) && (page != VerificationCodes || hasCodes) ? page : Vault;
        var visiblePage = ResolveVaultPage(availablePage, vault, pinnedSharedFolders, out var contentPage);
        var renderSecurityEpoch = _securityEpoch;
        canReleaseView.Current = (visiblePage is Vault or Accounts or Settings or VerificationCodes
            || visiblePage.StartsWith("vault:", StringComparison.Ordinal))
            && folderDialog is null && browserSwitch is null && accountFingerprint is null && !confirmReload;

        bool HasUnlockedActiveAccount() => !_exitRequested && _preferences.ActiveAccountId is { } active
            && _sessions.GetValueOrDefault(active)?.IsUnlocked == true;

        bool IsCurrentUnlockedView() => renderSecurityEpoch == _securityEpoch && HasUnlockedActiveAccount()
            && session?.AccountId == _preferences.ActiveAccountId;

        static bool CanOpenPage(string target, bool isUnlocked) => isUnlocked || target is Vault or Login;
        var tray = UseTrayIcon(new TrayIconSpec(unlocked ? TrayIcon : LockedTrayIcon,
            unlocked ? t.Get("Vault.ArcwardenVaultUnlocked")
                : t.Get("Vault.ArcwardenVaultLocked"),
            WindowKey.Of("arcwarden-tray"), IsVisible: !preferences.HideTrayIcon));

        void RefreshVault()
        {
            if (!_exitRequested && _preferences.ActiveAccountId is { } id
                && _sessions.GetValueOrDefault(id) is { IsUnlocked: true } current
                && _preferences.Accounts.FirstOrDefault(profile => profile.Id == id) is { } profile)
            {
                var preferred = _preferences.TimeoutFor(profile);
                var effective = TimeoutPolicyFor(current).Apply(preferred);
                if (effective != preferred)
                    SaveUnlockOptions(id, value => value with { SessionTimeout = effective }, preserveNotice: true);
            }
            renderVault(++_vaultRevision);
        }

        void DismissNotice(long id)
        {
            if (_notificationId == id) setNotice(null);
        }

        void Notify(string message, InfoBarSeverity severity = InfoBarSeverity.Informational)
        {
            var id = ++_notificationId;
            setNotice(message.Length == 0 ? null : new(id, message, severity));
        }

        UseEffect(() =>
        {
            if (notice is null || noticeRef.Current is not { } bar || noticeSurface.Current is not { } surface) return () => { };
            var timer = DispatcherQueue.GetForCurrentThread().CreateTimer();
            var motion = PanelMotion.Play(surface, showing: true, horizontal: false);
            var closing = false;
            void Hide()
            {
                if (closing || _notificationId != notice.Id) return;
                closing = true;
                timer.Stop();
                motion?.Stop();
                motion = PanelMotion.Play(surface, showing: false, horizontal: false, () => DismissNotice(notice.Id));
            }
            void CloseNotice(InfoBar sender, InfoBarClosingEventArgs args)
            {
                if (args.Reason != InfoBarCloseReason.CloseButton) return;
                args.Cancel = true;
                Hide();
            }
            bar.Closing += CloseNotice;
            timer.Interval = TimeSpan.FromSeconds(notice.Severity == InfoBarSeverity.Error ? 9 : 5);
            timer.IsRepeating = false;
            timer.Tick += (_, _) => Hide();
            timer.Start();
            return () =>
            {
                timer.Stop();
                motion?.Stop();
                bar.Closing -= CloseNotice;
            };
        }, notice?.Id);

        void DropUnlockKey(Guid accountId)
        {
            if (_unlockKeys.Remove(accountId, out var key)) key.Dispose();
        }

        bool ProtectUnlockKey(VaultSession current)
        {
            var key = current.ExportUnlockKey();
            if (key is null) return false;
            try
            {
                if (SessionUnlockKey.Protect(key) is not { } protectedKey) return false;
                DropUnlockKey(current.AccountId);
                _unlockKeys.Add(current.AccountId, protectedKey);
                return true;
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        bool PersistPreferences(Preferences next, bool preserveNotice = false)
        {
            if (next == _preferences) return true;

            if (next.ActiveAccountId != _preferences.ActiveAccountId || next.SshAgentEnabled != _preferences.SshAgentEnabled
                || next.SshAgentPromptMode != _preferences.SshAgentPromptMode)
            {
                ClearSshAuthorizations();
                sshApproval?.Result.TrySetResult(null);
            }
            _preferences = next;
            renderPreferences(next);
            var text = new UiText(next.Language);
            var saved = next.TrySave();
            if (!saved) Notify(text.Get("Vault.ChangeAppliedCouldNotSaveItToThisDevice"), InfoBarSeverity.Error);
            else if (!preserveNotice) Notify("");
            return saved;
        }

        void SavePreferences(Preferences next) => PersistPreferences(next);

        bool CanChangeSecurity() => IsCurrentUnlockedView() && !vaultBusy && !_vaultOperationPending;

        void SaveSessionTimeout(Func<SessionTimeoutSettings, SessionTimeoutSettings> change)
        {
            if (account is null || !CanChangeSecurity()) return;
            var policy = TimeoutPolicyFor(_sessions.GetValueOrDefault(account.Id));
            SaveUnlockOptions(account.Id, profile => profile with
            {
                SessionTimeout = policy.Apply(change(policy.Apply(_preferences.TimeoutFor(profile))).Normalize()),
            });
        }

        bool SaveUnlockOptions(Guid accountId, Func<AccountProfile, AccountProfile> change, bool preserveNotice = false)
        {
            if (_preferences.Accounts.FirstOrDefault(item => item.Id == accountId) is not { } previous) return false;
            var profile = change(previous);
            if (!profile.WindowsHelloEnabled && string.IsNullOrEmpty(profile.ProtectedPinVerifier))
                DropUnlockKey(profile.Id);
            return PersistPreferences(_preferences with
            {
                Accounts = _preferences.Accounts.Select(item => item.Id == profile.Id ? profile : item).ToArray(),
            }, preserveNotice);
        }

        void Navigate(string? nextPage)
        {
            if (nextPage is null || nextPage == page || IsSidebarHeading(nextPage)
                || !CanOpenPage(nextPage, HasUnlockedActiveAccount())) return;
            if (nextPage == DeviceRequests) deviceBackPage.Current = visiblePage;
            setOpenItem(null);
            setPage(nextPage);
            Notify("");
        }

        void OpenLogin(AccountProfile? profile, bool create = false)
        {
            setLoginAccount(profile);
            setStartRegistration(create);
            Navigate(Login);
        }

        async Task UnlockWithPassword(string password, CancellationToken cancellation)
        {
            if (account is null || vaultBusy) return;
            var epoch = _securityEpoch;
            setVaultBusy(true);
            VaultSession? restored = null;
            try
            {
                if (session is { HasMasterPassword: true })
                {
                    if (!await session.UnlockWithMasterPasswordAsync(password, cancellation))
                    {
                        if (epoch == _securityEpoch) Notify(t.Get("ItemAuthorization.IncorrectMasterPassword"), InfoBarSeverity.Error);
                        return;
                    }
                    if (epoch != _securityEpoch || _exitRequested) return;
                    CompleteLocalUnlock(account, session);
                    return;
                }
                if (accountTimeout.SignsOut) return;
                restored = await _cache.UnlockAsync(_client, account, password, cancellation);
                cancellation.ThrowIfCancellationRequested();
                if (epoch != _securityEpoch || _exitRequested) return;
                if (restored is null)
                {
                    Notify(t.Get("Vault.IncorrectPasswordOrCacheInvalid"), InfoBarSeverity.Error);
                    return;
                }
                var effective = TimeoutPolicyFor(restored).Apply(_preferences.TimeoutFor(account));
                if (effective.SignsOut)
                {
                    SaveUnlockOptions(account.Id, profile => profile with { SessionTimeout = effective });
                    await _cache.DeleteAsync(account, cancellation);
                    if (epoch == _securityEpoch) OpenLogin(account);
                    return;
                }
                _ = LockVaultAsync();
                if (_sessions.Remove(account.Id, out var previous)) previous.Dispose();
                _sessions.Add(account.Id, restored);
                CompleteLocalUnlock(account, restored);
                restored = null;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or BitwardenException or CryptographicException or FormatException)
            {
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.OfflineUnlockRequiresSignIn"), InfoBarSeverity.Error);
            }
            finally { restored?.Dispose(); setVaultBusy(false); }
        }

        async Task UnlockWithPasskey(CancellationToken cancellation)
        {
            if (account is null || session is null || window is null || vaultBusy || _browserPromptOpen
                || renderSecurityEpoch != _securityEpoch || session.BeginPasskeyUnlock() is not { } attempt) return;
            var epoch = _securityEpoch;
            setVaultBusy(true);
            try
            {
                using var assertion = await WindowsWebAuthn.GetAssertionAsync(window.NativeWindow, attempt.Request, cancellation);
                cancellation.ThrowIfCancellationRequested();
                if (assertion is null || _exitRequested || epoch != _securityEpoch) return;
                if (!session.UnlockWithPasskey(attempt, assertion, cancellation))
                {
                    Notify(t.Get("Unlock.PasskeyFailed"), InfoBarSeverity.Error);
                    return;
                }
                CompleteLocalUnlock(account, session);
            }
            catch (Exception error) when (error is System.Runtime.InteropServices.COMException or BitwardenException
                or DllNotFoundException or EntryPointNotFoundException)
            {
                if (!_exitRequested && epoch == _securityEpoch)
                    Notify(t.Get("Unlock.PasskeyFailed"), InfoBarSeverity.Error);
            }
            finally { setVaultBusy(false); }
        }

        void CompleteLocalUnlock(AccountProfile profile, VaultSession current)
        {
            DropUnlockKey(profile.Id);
            _failedPins.Remove(profile.Id);
            if (profile.WindowsHelloEnabled
                || current.SecurityPolicy.AllowsConfiguredPin && !string.IsNullOrEmpty(profile.ProtectedPinVerifier))
                ProtectUnlockKey(current);
            _activity.Mark();
            setPage(Vault);
            RefreshVault();
        }

        async Task<bool> ClearCache(AccountProfile profile)
        {
            try
            {
                await _cache.DeleteAsync(profile, CancellationToken.None);
                await _aliasSettings.DeleteAsync(profile, null, CancellationToken.None);
                await _generatorOptions.DeleteAsync(profile);
                return true;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                Notify(t.Get("Vault.LocalAccountRemovalFailed"), InfoBarSeverity.Error);
                return false;
            }
        }

        UseEffect(() =>
        {
            if (account is null || _exitRequested) return () => { };
            if (!accountTimeout.SignsOut && (!unlocked || session is null || session.IsOffline)) return () => { };
            var pending = new CancellationTokenSource();
            var epoch = _securityEpoch;
            async Task SaveCache()
            {
                try
                {
                    if (accountTimeout.SignsOut) await _cache.DeleteAsync(account, pending.Token);
                    else
                    {
                        await _cache.SaveAsync(session!, pending.Token);
                        await ReclaimAfterLargeCacheWriteAsync(pending.Token);
                    }
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or BitwardenException
                    or VaultInputException or CryptographicException or OperationCanceledException)
                {
                    if (!pending.IsCancellationRequested && epoch == _securityEpoch)
                        Notify(t.Get(accountTimeout.SignsOut ? "Vault.LocalAccountRemovalFailed" : "Vault.OfflineCacheSaveFailed"),
                            InfoBarSeverity.Error);
                }
            }
            _ = SaveCache();
            return () => { pending.Cancel(); };
        }, account?.Id ?? Guid.Empty, (object?)session ?? "no-session", unlocked, session?.Revision ?? 0, accountTimeout.SignsOut);

        UseEffect(() =>
        {
            if (unlockSync.Current.ShouldSync(session, unlocked, session?.IsOffline == true, vaultBusy || _vaultOperationPending))
                SyncVault(SyncTrigger.Unlock);
            return () => { };
        }, session, unlocked, vaultBusy);

        Task LockVaultAsync()
        {
            _securityEpoch++;
            ClearSshAuthorizations();
            sshApproval?.Result.TrySetResult(null);
            setFolderDialog(null);
            setBrowserSwitch(null);
            setAccountFingerprint(null);
            setConfirmReload(false);
            setOpenItem(null);
            _vaultBrowse.Clear();
            foreach (var vault in _sessions.Values) vault.Lock();
            WebsiteIconCache.Clear();
            deviceLoginNotifications.Current?.Clear();
            _generatorHistory.Clear();
            if (window?.NativeWindow.Content is FrameworkElement { XamlRoot: { } root })
            {
                var dialogs = VisualTreeHelper.GetOpenPopupsForXamlRoot(root)
                    .Select(popup => popup.Child).OfType<ContentDialog>().ToArray();
                foreach (var dialog in dialogs)
                {
                    // WinUI keeps native dialogs alive after Reactor removes the owning page.
                    dialog.Content = null;
                    dialog.Hide();
                }
            }
            RefreshVault();
            Notify("");
            return _clipboard.ClearIfOwnedAsync();
        }

        void Lock()
        {
            _ = LockVaultAsync();
            setPage(Vault);
        }

        void SelectAccount(Guid id)
        {
            Lock();
            SavePreferences(_preferences with { ActiveAccountId = id });
        }

        Task SignIn(string email, AccountServer server, string url, ServerOverrides? endpoints, string? password,
            VerificationCode? code, bool rememberEmail, CancellationToken cancellation, DeviceSignInAttempt? deviceLogin) =>
            CompleteSignIn(email, server, url, endpoints, password, code, rememberEmail, cancellation, deviceLogin, null);

        Task UnlockAuthenticated(AuthenticatedVaultUnlock pending, string? password, bool rememberEmail, CancellationToken cancellation) =>
            CompleteSignIn(pending.Account.Email, pending.Account.Server, pending.Account.ServerUrl, pending.Account.Endpoints,
                password, null, rememberEmail, cancellation, null, pending);

        async Task CompleteSignIn(string email, AccountServer server, string url, ServerOverrides? endpoints, string? password,
            VerificationCode? code, bool rememberEmail, CancellationToken cancellation, DeviceSignInAttempt? deviceLogin,
            AuthenticatedVaultUnlock? authenticated)
        {
            var current = _preferences;
            var existing = current.Accounts.FirstOrDefault(profile =>
                profile.Server == server && profile.Matches(email, url) && profile.Endpoints == endpoints);
            var profile = existing ?? new AccountProfile(Guid.NewGuid(), email, server, url)
            {
                Endpoints = endpoints,
                SessionTimeout = new(),
            };
            var epoch = _securityEpoch;
            var tokenKey = RememberedDevice.StorageKey(profile, current.DeviceId);
            var previousToken = current.RememberedTwoFactor.GetValueOrDefault(tokenKey);
            VaultSession signedIn;
            RememberedTwoFactorToken? protectedTwoFactor = null;
            var rememberFailed = false;
            try
            {
                if (authenticated is not null)
                    signedIn = await _client.UnlockAuthenticatedVaultAsync(profile, authenticated, password, cancellation);
                else if (deviceLogin is not null)
                    signedIn = await _client.SignInWithDeviceAsync(profile, deviceLogin, code, cancellation);
                else
                    (signedIn, protectedTwoFactor, rememberFailed) = await _client.SignInWithRememberedDeviceAsync(
                        profile, password!, current.DeviceId, code, cancellation, previousToken);
            }
            catch (BitwardenException problem) when (deviceLogin is null && authenticated is null && code is null && previousToken is not null
                && (problem.Problem is BitwardenProblem.TwoFactorRequired or BitwardenProblem.NewDeviceRequired
                    || problem.IsUnsupportedTwoFactorChallenge))
            {
                if (epoch == _securityEpoch && !cancellation.IsCancellationRequested && !_exitRequested
                    && _preferences.RememberedTwoFactor.GetValueOrDefault(tokenKey) == previousToken)
                    PersistPreferences(_preferences.WithRememberedTwoFactor(tokenKey, null), preserveNotice: true);
                throw;
            }
            if (epoch != _securityEpoch || cancellation.IsCancellationRequested || _exitRequested)
            {
                signedIn.Dispose();
                return;
            }
            _ = LockVaultAsync();
            if (_sessions.Remove(profile.Id, out var previous)) previous.Dispose();
            DropUnlockKey(profile.Id);
            _failedPins.Remove(profile.Id);
            _sessions.Add(profile.Id, signedIn);
            current = _preferences;
            var currentProfile = current.Accounts.FirstOrDefault(item => item.Id == profile.Id) ?? profile;
            var policy = signedIn.SecurityPolicy;
            var updated = currentProfile with
            {
                MinimumSecurityVersion = Math.Max(currentProfile.MinimumSecurityVersion, signedIn.AccountSecurityVersion),
                SessionTimeout = TimeoutPolicyFor(signedIn).Apply(current.TimeoutFor(currentProfile)),
                ProtectedPinVerifier = policy.BlocksNewPin ? null : currentProfile.ProtectedPinVerifier,
            };
            if (updated.WindowsHelloEnabled || !string.IsNullOrEmpty(updated.ProtectedPinVerifier))
                ProtectUnlockKey(signedIn);
            _activity.Mark();
            if (deviceLogin is null && authenticated is null) current = current.WithRememberedTwoFactor(tokenKey, protectedTwoFactor);
            var saved = PersistPreferences(current with
            {
                Accounts = existing is null ? [.. current.Accounts, updated]
                    : current.Accounts.Select(item => item.Id == profile.Id ? updated : item).ToArray(),
                ActiveAccountId = profile.Id,
                RememberedEmail = rememberEmail ? email : null,
            });
            setPage(Vault);
            RefreshVault();
            if (saved) Notify(t.Get(rememberFailed ? "Accounts.CouldNotRememberDevice" : "Vault.VaultUnlocked"),
                rememberFailed ? InfoBarSeverity.Warning : InfoBarSeverity.Success);
        }

        Task RequestPasswordHint(string email, AccountServer server, string url, ServerOverrides? endpoints,
            CancellationToken cancellation) =>
            _client.RequestPasswordHintAsync(new(Guid.NewGuid(), email, server, url) { Endpoints = endpoints }, cancellation);

        Task RequestLoginVerificationEmail(string email, AccountServer server, string url, ServerOverrides? endpoints,
            string password, bool newDevice, CancellationToken cancellation) =>
            _client.RequestVerificationEmailAsync(new(Guid.NewGuid(), email, server, url) { Endpoints = endpoints },
                password, _preferences.DeviceId, newDevice, cancellation);

        async void RemoveAccount(Guid id)
        {
            if (!IsCurrentUnlockedView()) return;
            var current = _preferences;
            var accounts = current.Accounts.Where(profile => profile.Id != id).ToArray();
            var removed = current.Accounts.FirstOrDefault(profile => profile.Id == id);
            _securityEpoch++;
            ClearSshAuthorizations();
            if (_sessions.Remove(id, out var sessionToRemove)) sessionToRemove.Dispose();
            foreach (var key in _pageScrollPositions.Keys.Where(key => key.Account == id).ToArray())
                _pageScrollPositions.Remove(key);
            DropUnlockKey(id);
            _failedPins.Remove(id);
            if (current.ActiveAccountId == id) _ = LockVaultAsync();
            RefreshVault();
            if (removed is not null && !await ClearCache(removed)) { RefreshVault(); return; }
            current = _preferences;
            accounts = current.Accounts.Where(profile => profile.Id != id).ToArray();
            var active = current.ActiveAccountId;
            if (active == id)
            {
                _ = LockVaultAsync();
                active = accounts.FirstOrDefault()?.Id;
            }
            if (PersistPreferences(current with { Accounts = accounts, ActiveAccountId = active }))
                AccountAvatar.Remove(removed?.AvatarId);
        }

        void EditProfile(Guid id, string? name, Guid? avatar, bool changeAvatar)
        {
            var current = _preferences;
            if (!IsCurrentUnlockedView() || current.Accounts.FirstOrDefault(profile => profile.Id == id) is not { } profile)
            {
                if (changeAvatar) AccountAvatar.Remove(avatar);
                return;
            }
            var updated = changeAvatar ? profile with { AvatarId = avatar } : profile with { DisplayName = name };
            if (PersistPreferences(current with { Accounts = current.Accounts.Select(item => item.Id == id ? updated : item).ToArray() })
                && changeAvatar && profile.AvatarId != avatar)
                AccountAvatar.Remove(profile.AvatarId);
        }

        async void SyncVault(SyncTrigger trigger = SyncTrigger.Manual, CancellationToken cancellation = default,
            VaultIncrementalChanges? changes = null)
        {
            if (session?.IsUnlocked != true || _vaultOperationPending || cancellation.IsCancellationRequested) return;
            var epoch = _securityEpoch;
            _vaultOperationPending = true;
            setVaultBusy(true);
            setSyncing(true);
            try
            {
                if (changes is not null && await session.TrySyncPersonalChangesAsync(changes, cancellation))
                    return;
                if (epoch != _securityEpoch || cancellation.IsCancellationRequested) return;
                lastSyncAttempt.Current = (session, DateTimeOffset.UtcNow);
                await session.SyncAsync(cancellation);
                if (epoch != _securityEpoch || cancellation.IsCancellationRequested) return;
                var version = session.AccountSecurityVersion;
                var saved = !_preferences.Accounts.Any(item => item.Id == session.AccountId && item.MinimumSecurityVersion < version)
                    || PersistPreferences(_preferences with
                    {
                        Accounts = _preferences.Accounts.Select(item => item.Id == session.AccountId
                            ? item with { MinimumSecurityVersion = Math.Max(item.MinimumSecurityVersion, version) } : item).ToArray(),
                    });
                if (saved && trigger is not (SyncTrigger.Periodic or SyncTrigger.ServerNotification))
                    Notify(trigger switch
                    {
                        SyncTrigger.Unlock => t.Get("Vault.VaultUnlocked"),
                        SyncTrigger.Reconnect => t.Get("Vault.ConnectionRestoredVaultSynced"),
                        _ => t.Get("Vault.VaultSynced"),
                    }, InfoBarSeverity.Success);
            }
            catch (Exception error) when (error is BitwardenException or HttpRequestException or OperationCanceledException)
            {
                if (epoch != _securityEpoch || cancellation.IsCancellationRequested) return;
                if (error is BitwardenException { Problem: BitwardenProblem.SessionExpired })
                {
                    session.Dispose();
                    _sessions.Remove(session.AccountId);
                    DropUnlockKey(session.AccountId);
                    _failedPins.Remove(session.AccountId);
                    await ClearCache(session.CacheAccount);
                }
                if (epoch != _securityEpoch) return;
                if (trigger == SyncTrigger.Unlock && session.IsOffline && error is HttpRequestException { StatusCode: null } or OperationCanceledException)
                    Notify(t.Get("Vault.OfflineUnlockNotice"));
                else if (trigger is SyncTrigger.Unlock or SyncTrigger.Manual || error is BitwardenException { Problem: BitwardenProblem.SessionExpired })
                    Notify(error is HttpRequestException { StatusCode: not null }
                        ? t.Get("Vault.VaultSyncFailed")
                        : SignInError(t, error), InfoBarSeverity.Error);
            }
            finally
            {
                _vaultOperationPending = false;
                setVaultBusy(false);
                setSyncing(false);
                RefreshVault();
            }
        }

        async Task RunEditorSave(Func<Task> save, CancellationToken cancellation)
        {
            if (session?.IsUnlocked != true || _vaultOperationPending) throw new VaultInputException();
            var epoch = _securityEpoch;
            _vaultOperationPending = true;
            setVaultBusy(true);
            try
            {
                cancellation.ThrowIfCancellationRequested();
                await save();
            }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired)
            {
                if (epoch == _securityEpoch)
                {
                    session.Dispose();
                    _sessions.Remove(session.AccountId);
                    DropUnlockKey(session.AccountId);
                    _failedPins.Remove(session.AccountId);
                    await ClearCache(session.CacheAccount);
                }
                throw;
            }
            finally { _vaultOperationPending = false; setVaultBusy(false); RefreshVault(); }
        }

        async void WriteVault(Func<VaultSession, Task> write, string success, Action? completed = null, Action? settled = null,
            bool synchronize = true)
        {
            if (session?.IsUnlocked != true || _vaultOperationPending) { settled?.Invoke(); return; }
            var epoch = _securityEpoch;
            var saved = false;
            _vaultOperationPending = true;
            setVaultBusy(true);
            try
            {
                await write(session);
                saved = true;
                if (epoch != _securityEpoch) return;
                completed?.Invoke();
                if (synchronize) await session.SyncAsync(CancellationToken.None);
                if (epoch == _securityEpoch) Notify(success, InfoBarSeverity.Success);
            }
            catch (Exception error) when (error is VaultInputException or BitwardenException or HttpRequestException
                or CryptographicException or FormatException or InvalidOperationException or OperationCanceledException
                or IOException or UnauthorizedAccessException or VaultOperationCommittedException
                or VaultCreationUnconfirmedException or VaultFolderMoveIncompleteException or VaultOwnershipMoveIncompleteException
                or VaultCollectionAssignmentIncompleteException)
            {
                if (epoch != _securityEpoch) return;
                if (error is BitwardenException { Problem: BitwardenProblem.SessionExpired }
                    or VaultFolderMoveIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } }
                    or VaultOwnershipMoveIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } }
                    or VaultCollectionAssignmentIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } })
                {
                    session.Dispose();
                    _sessions.Remove(session.AccountId);
                    DropUnlockKey(session.AccountId);
                    await ClearCache(session.CacheAccount);
                }
                if (error is VaultOperationCommittedException or VaultOwnershipMoveIncompleteException or VaultCollectionAssignmentIncompleteException)
                    completed?.Invoke();
                Notify(error is VaultOwnershipMoveIncompleteException transfer
                    ? t.Format(transfer.Unconfirmed ? "Ownership.BatchUnconfirmed" : "Ownership.BatchIncomplete", transfer.Moved, transfer.Total)
                    : error is VaultCollectionAssignmentIncompleteException ? t.Get("Ownership.BatchCollectionUpdateUnconfirmed")
                    : error is VaultFolderMoveIncompleteException ? t.Get("Vault.FolderMoveIncomplete")
                    : error is VaultCreationUnconfirmedException ? t.Get("Vault.FolderCreationUnconfirmed")
                    : saved || error is VaultOperationCommittedException ? t.Get("Vault.TheServerSavedTheChangeSyncAgain")
                    : error is VaultInputException ? t.Get("Vault.CheckTheInputOrSyncAndTryAgain")
                    : t.Get("Vault.VaultOperationFailed"),
                    InfoBarSeverity.Error);
            }
            finally { _vaultOperationPending = false; settled?.Invoke(); setVaultBusy(false); RefreshVault(); }
        }

        async void VerifyHello(bool enroll)
        {
            if (session is null || window is null || account is null || vaultBusy || _browserPromptOpen) return;
            var epoch = _securityEpoch;
            setVaultBusy(true);
            byte[]? key = null;
            try
            {
                if (enroll && session.IsUnlocked)
                {
                    var consent = await WindowsHelloUnlock.VerifyAsync(window.NativeWindow, t,
                        t.Get("Vault.EnableWindowsHelloUnlock"));
                    if (epoch != _securityEpoch) return;
                    if (!consent.Verified) { Notify(consent.Message, InfoBarSeverity.Error); return; }
                    if (!ProtectUnlockKey(session))
                    {
                        Notify(t.Get("Vault.CouldNotEnableWindowsHello"), InfoBarSeverity.Error);
                        return;
                    }
                    if (SaveUnlockOptions(account.Id, profile => profile with { WindowsHelloEnabled = true }))
                        Notify(t.Get("Vault.WindowsHelloUnlockEnabled"), InfoBarSeverity.Success);
                }
                else if (!enroll && helloEnabled && _unlockKeys.TryGetValue(session.AccountId, out var sealedKey))
                {
                    key = await sealedKey.OpenWithHelloAsync(window.NativeWindow, t);
                    if (epoch != _securityEpoch) return;
                    if (key is null || !session.Unlock(key))
                        Notify(t.Get("Vault.WindowsHelloCouldNotUnlockTheVault"), InfoBarSeverity.Error);
                    else _activity.Mark();
                }
            }
            catch (Exception error) when (error is CryptographicException or System.Runtime.InteropServices.COMException
                or UnauthorizedAccessException or InvalidOperationException)
            {
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.WindowsHelloIsUnavailable"), InfoBarSeverity.Error);
            }
            finally
            {
                if (key is not null) CryptographicOperations.ZeroMemory(key);
                setVaultBusy(false);
                RefreshVault();
            }
        }

        void ChangeHello(bool enabled)
        {
            if (account is null || !CanChangeSecurity()) return;
            if (enabled)
            {
                VerifyHello(true);
                return;
            }
            _securityEpoch++;
            ClearSshAuthorizations();
            SaveUnlockOptions(account.Id, profile => profile with { WindowsHelloEnabled = false });
            RefreshVault();
        }

        async void VerifyPin(bool enroll)
        {
            if (session is null || window is null || account is null || vaultBusy || _browserPromptOpen) return;
            if (!PinAllowed()) return;
            var cached = _unlockKeys.GetValueOrDefault(session.AccountId);
            if (!enroll && (cached is null || account.ProtectedPinVerifier is null)) return;

            bool PinAllowed()
            {
                var policy = session.SecurityPolicy;
                return enroll ? session.IsUnlocked && !policy.BlocksNewPin : policy.AllowsConfiguredPin;
            }

            var epoch = _securityEpoch;
            setVaultBusy(true);
            byte[]? key = null;
            try
            {
                var pin = await PinUnlock.PromptAsync(window.NativeWindow, t, enroll, _activity.Mark);
                if (pin is null || epoch != _securityEpoch || !PinAllowed()) return;
                if (enroll)
                {
                    var verifier = await PinUnlock.CreateVerifierAsync(pin);
                    if (epoch != _securityEpoch || !PinAllowed()) return;
                    if (!ProtectUnlockKey(session)) throw new CryptographicException();
                    _failedPins.Remove(account.Id);
                    if (SaveUnlockOptions(account.Id, profile => profile with { ProtectedPinVerifier = verifier }))
                        Notify(t.Get("Vault.PINUnlockEnabled"), InfoBarSeverity.Success);
                }
                else
                {
                    key = await cached!.OpenWithPinAsync(account.ProtectedPinVerifier!, pin);
                    if (epoch != _securityEpoch || !PinAllowed()) return;
                    if (key is not null && session.Unlock(key))
                    {
                        _failedPins.Remove(account.Id);
                        _activity.Mark();
                        return;
                    }
                    var attempts = _failedPins.GetValueOrDefault(account.Id) + 1;
                    _failedPins[account.Id] = attempts;
                    if (attempts >= PinUnlock.MaxAttempts)
                    {
                        DropUnlockKey(account.Id);
                        Notify(t.Get("Vault.PINAttemptsExhaustedUseYourMasterPassword"),
                            InfoBarSeverity.Error);
                    }
                    else
                    {
                        var left = PinUnlock.MaxAttempts - attempts;
                        Notify(t.Format("Pin.IncorrectAttemptsRemaining", left),
                            InfoBarSeverity.Error);
                    }
                }
            }
            catch (Exception error) when (error is CryptographicException or System.Runtime.InteropServices.COMException
                or UnauthorizedAccessException or InvalidOperationException or ArgumentException or FormatException)
            {
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.PINUnlockIsUnavailable"), InfoBarSeverity.Error);
            }
            finally
            {
                if (key is not null) CryptographicOperations.ZeroMemory(key);
                setVaultBusy(false);
                RefreshVault();
            }
        }

        void ChangePin(bool enabled)
        {
            if (account is null || !CanChangeSecurity()) return;
            if (enabled) { VerifyPin(true); return; }
            _securityEpoch++;
            ClearSshAuthorizations();
            _failedPins.Remove(account.Id);
            SaveUnlockOptions(account.Id, profile => profile with { ProtectedPinVerifier = null });
            RefreshVault();
        }

        bool TryCopyToClipboard(string value)
        {
            if (!IsCurrentUnlockedView() || _preferences.Accounts.FirstOrDefault(profile => profile.Id == session?.AccountId) is not { } current)
                return false;
            if (!_clipboard.TryCopy(value, current.ClipboardClearSeconds)) return false;
            if (current.MinimizeOnCopy) (window?.AppWindow.Presenter as OverlappedPresenter)?.Minimize();
            return true;
        }

        void CopyPassword(Guid id)
        {
            if (!IsCurrentUnlockedView()) return;
            try
            {
                var password = session?.ReadPassword(id);
                if (password is null || !TryCopyToClipboard(password))
                    Notify(t.Get("Vault.CouldNotCopyThePassword"), InfoBarSeverity.Error);
                else
                    Notify(t.Get("Vault.PasswordCopied"), InfoBarSeverity.Success);
            }
            catch (Exception error) when (error is CryptographicException or BitwardenException or FormatException)
            {
                Notify(t.Get("Vault.CouldNotReadThePasswordForThisItem"), InfoBarSeverity.Error);
            }
        }

        void CopyField(string value)
        {
            if (!IsCurrentUnlockedView()) return;
            if (TryCopyToClipboard(value)) Notify(t.Get("Vault.Copied"), InfoBarSeverity.Success);
            else Notify(t.Get("Vault.CouldNotCopy"), InfoBarSeverity.Error);
        }

        void ShowAccountFingerprint()
        {
            if (session is null || !IsCurrentUnlockedView()) return;
            try
            {
                if (session.ReadAccountFingerprint(EffWords.Value) is { } phrase)
                {
                    setAccountFingerprint((session, _securityEpoch, phrase));
                    return;
                }
            }
            catch (Exception error) when (error is CryptographicException or BitwardenException or FormatException or IOException or InvalidDataException) { }
            Notify(t.Get("Accounts.FingerprintUnavailable"), InfoBarSeverity.Error);
        }

        bool CanShowAccountFingerprint(VaultSession owner, int epoch) => IsCurrentUnlockedView()
            && epoch == _securityEpoch && ReferenceEquals(owner, _sessions.GetValueOrDefault(owner.AccountId));

        async void ChangeStartup(bool enabled)
        {
            if (!IsCurrentUnlockedView() || startupUpdating.Current) return;
            startupUpdating.Current = true;
            startupRevision.Current++;
            StartupState result;
            try { result = await StartupRegistration.SetAsync(enabled); }
            finally { startupUpdating.Current = false; }
            setStartup(result);
            if (!IsCurrentUnlockedView()) return;
            Notify(result switch
            {
                StartupState.On => t.Get("Vault.ArcwardenWillStartWhenYouSignInToWindows"),
                StartupState.Off => t.Get("Vault.StartupAtWindowsSignInIsOff"),
                StartupState.OtherInstallation => t.Get("Vault.StartupRegistrationConflict"),
                StartupState.WindowsManagedOn or StartupState.WindowsManagedOff => t.Get("Settings.WindowsManagesStartup"),
                _ => t.Get("Vault.CouldNotUpdateTheWindowsStartupEntry"),
            }, result is StartupState.On or StartupState.Off ? InfoBarSeverity.Success : InfoBarSeverity.Error);
        }

        void ChangeScreenCapture(bool allowed)
        {
            if (!CanChangeSecurity()) return;
            if (allowed == _preferences.AllowScreenCapture && !capturePolicy.Failed) return;
            if (_signals?.TrySetScreenCaptureAllowed(allowed) != true)
            {
                setCapturePolicy((true, capturePolicy.Revision + 1));
                Notify(t.Get("Settings.ScreenCaptureSettingFailed"),
                    InfoBarSeverity.Error);
                return;
            }

            setCapturePolicy((false, capturePolicy.Revision));
            SavePreferences(_preferences with { AllowScreenCapture = allowed });
        }

        void ChangeBrowserIntegration(bool enabled, bool replaceExisting = false)
        {
            if (!CanChangeSecurity())
            {
                setBrowserToggleRevision(browserToggleRevision + 1);
                return;
            }

            var result = BrowserBridge.Set(enabled, replaceExisting);
            _browserRegistrations = BrowserBridge.Read();
            renderBrowserRegistrations(_browserRegistrations);
            if (result == BrowserRegistration.Unavailable)
            {
                setBrowserToggleRevision(browserToggleRevision + 1);
                Notify(t.Get("Vault.CouldNotUpdateBrowserIntegration"), InfoBarSeverity.Error);
            }
            else if (result == BrowserRegistration.Conflict)
            {
                setBrowserToggleRevision(browserToggleRevision + 1);
                setBrowserSwitch(_securityEpoch);
            }
            else if (enabled && result == BrowserRegistration.On)
                Notify(t.Get("Vault.BrowserHostRegistered"), InfoBarSeverity.Success);
        }

        void HideToTray()
        {
            if (window is null) return;
            var dialogsOpen = window.NativeWindow.Content is FrameworkElement { XamlRoot: { } root }
                && VisualTreeHelper.GetOpenPopupsForXamlRoot(root).Count != 0;
            if (canReleaseView.Current && retainVaultView.Current?.Invoke() != true && !busyNow.Current &&
                !_vaultOperationPending && !_browserPromptOpen && !_sshApprovalOpen && !dialogsOpen)
                setTrayViewReleased(true);
            window.SavePlacement();
            window.Hide();
        }

        void Exit() => _ = ShutdownAsync(restart: false);

        async Task ShutdownAsync(bool restart)
        {
            if (_exitRequested || window is null || restart && (busyNow.Current || _vaultOperationPending)) return;
            _exitRequested = true;
            await LockVaultAsync();
            foreach (var profile in _preferences.Accounts.Where(profile =>
                TimeoutPolicyFor(_sessions.GetValueOrDefault(profile.Id)).Apply(_preferences.TimeoutFor(profile)).SignsOut
                && (_sessions.ContainsKey(profile.Id) || _cache.Exists(profile))))
                await ClearCache(profile);
            foreach (var active in _sessions.Values) active.Dispose();
            _sessions.Clear();
            foreach (var key in _unlockKeys.Values) key.Dispose();
            _unlockKeys.Clear();
            await _generatorOptions.FlushAsync().ConfigureAwait(ConfigureAwaitOptions.ContinueOnCapturedContext | ConfigureAwaitOptions.SuppressThrowing);
            if (restart)
            {
                setPage(Vault);
                window.SavePlacement();
                try { _ = AppInstance.Restart(""); }
                catch (System.Runtime.InteropServices.COMException) { }
                _exitRequested = false;
                Notify(t.Get("Vault.ReloadFailed"), InfoBarSeverity.Error);
                return;
            }
            window.Close();
        }

        async void ChangeShortcut()
        {
            if (window is null || _signals is null || !CanChangeSecurity()) return;
            var epoch = _securityEpoch;
            var result = await LockShortcutDialog.PromptAsync(window.NativeWindow, t, _preferences.QuickLockShortcut);
            if (!result.Accepted || epoch != _securityEpoch || !CanChangeSecurity() || _signals is not { } signals) return;
            if (!signals.SetShortcut(result.Shortcut))
            {
                Notify(t.Get("Vault.QuickLockShortcutUnavailable"),
                    InfoBarSeverity.Error);
                return;
            }
            SavePreferences(_preferences with { QuickLockShortcut = result.Shortcut });
        }

        async void CheckSessionTimeout(int? deviceEvent = null)
        {
            if (_exitRequested || _preferences.ActiveAccountId is not { } activeId
                || _sessions.GetValueOrDefault(activeId) is not { IsUnlocked: true } active
                || _preferences.Accounts.FirstOrDefault(profile => profile.Id == activeId) is not { } profile) return;

            var timeout = TimeoutPolicyFor(active).Apply(_preferences.TimeoutFor(profile));
            var expired = deviceEvent is { } signal ? timeout.MatchesDeviceEvent(signal)
                : timeout.HasElapsed(_activity.Inactivity, timeout.Option == SessionTimeoutSettings.WhenSystemIdle
                    && WindowSignals.TimeUntilSystemIdle(SystemIdleLimit) <= TimeSpan.Zero);
            if (!expired) return;

            Lock();
            if (timeout.SignsOut)
            {
                _sessions.Remove(activeId);
                active.Dispose();
                DropUnlockKey(activeId);
                _failedPins.Remove(activeId);
                RefreshVault();
                var epoch = _securityEpoch;
                if (!await ClearCache(profile) || epoch != _securityEpoch) return;
            }
            var text = new UiText(_preferences.Language);
            Notify(timeout.SignsOut ? text.Get("Vault.SessionTimedOutSignedOut")
                : text.Get("Vault.SessionTimedOutVaultLocked"));
        }

        UseEffect(() =>
        {
            if (window is null) return () => { };
            var signals = new WindowSignals(window.NativeWindow);
            _signals = signals;
            if (!signals.HasSessionLockMonitor) RefreshVault();
            if (!signals.TrySetScreenCaptureAllowed(_preferences.AllowScreenCapture))
            {
                setCapturePolicy((true, capturePolicy.Revision));
                Notify(t.Get("Settings.ScreenCaptureSettingFailed"),
                    InfoBarSeverity.Error);
            }
            signals.HotkeyPressed += Lock;
            signals.DeviceTimeout += trigger => CheckSessionTimeout(trigger);
            if (!signals.SetShortcut(_preferences.QuickLockShortcut))
                Notify(t.Get("Vault.TheSavedQuickLockShortcutIsUnavailable"),
                    InfoBarSeverity.Error);
            var dispatcher = window.NativeWindow.DispatcherQueue;
            signals.Resumed += () => dispatcher.TryEnqueue(() => CheckSessionTimeout());
            var efficiency = new WindowEfficiencyMode(window.NativeWindow, _activity, TimeSpan.FromMinutes(5));
            _windowEfficiency = efficiency;
            return () =>
            {
                _windowEfficiency = null;
                efficiency.Dispose();
                _activity.Dispose();
                signals.Dispose();
                _signals = null;
            };
        }, window ?? (object)"no-window");

        UseEffect(() =>
        {
            if (window is null || _signals is not { } signals || session is null || !unlocked || !preferences.AutomaticSync)
                return () => { };

            var appWindow = window.AppWindow;
            var timer = window.NativeWindow.DispatcherQueue.CreateTimer();
            timer.IsRepeating = false;

            bool CanSchedule() => !_exitRequested && !signals.IsSuspended && _preferences.AutomaticSync
                && session.IsUnlocked && _preferences.ActiveAccountId == session.AccountId;

            TimeSpan UntilNextSync()
            {
                var inBackground = !appWindow.IsVisible
                    || appWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized };
                var interval = TimeSpan.FromMinutes(inBackground && signals.EnergySaverOn ? 30 : 15);
                var last = session.LastSynced;
                var (lastSession, lastAttempt) = lastSyncAttempt.Current;
                if (ReferenceEquals(lastSession, session) && lastAttempt > last) last = lastAttempt;
                return interval - (DateTimeOffset.UtcNow - last);
            }

            void Schedule()
            {
                timer.Stop();
                if (!CanSchedule()) return;
                var remaining = UntilNextSync();
                timer.Interval = remaining > TimeSpan.FromSeconds(1) ? remaining : TimeSpan.FromSeconds(1);
                timer.Start();
            }

            timer.Tick += (_, _) =>
            {
                if (!CanSchedule()) return;
                if (UntilNextSync() <= TimeSpan.Zero)
                {
                    if (_vaultOperationPending || busyNow.Current)
                    {
                        timer.Interval = TimeSpan.FromMinutes(1);
                        timer.Start();
                        return;
                    }
                    SyncVault(SyncTrigger.Periodic);
                }
                Schedule();
            };
            void WindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
            {
                if (args.DidVisibilityChange || args.DidPresenterChange) Schedule();
            }
            appWindow.Changed += WindowChanged;
            signals.PowerStateChanged += Schedule;
            Schedule();
            return () =>
            {
                appWindow.Changed -= WindowChanged;
                signals.PowerStateChanged -= Schedule;
                timer.Stop();
            };
        }, window ?? (object)"no-window", session ?? (object)"no-session", unlocked, session?.LastSynced ?? default,
            preferences.AutomaticSync);

        UseEffect(() =>
        {
            if (window is null || _signals is not { } signals || session is null || account is null || !unlocked) return () => { };
            var epoch = _securityEpoch;
            var dispatcher = window.NativeWindow.DispatcherQueue;
            var timer = dispatcher.CreateTimer();
            timer.Interval = TimeSpan.FromMilliseconds(450);
            timer.IsRepeating = false;
            var hadNetwork = HasUsableNetwork(account.Server);
            var subscribed = true;
            DateTimeOffset? pendingSince = null;

            bool IsCurrent() => subscribed && !_exitRequested && epoch == _securityEpoch
                && _preferences.ActiveAccountId == session.AccountId && session.IsUnlocked;

            void ObserveNetwork(bool available)
            {
                if (!IsCurrent()) return;
                var restored = available && !hadNetwork;
                hadNetwork = available;
                if (!available)
                {
                    pendingSince = null;
                    timer.Stop();
                }
                else if (restored || session.IsOffline || pendingSince is not null)
                {
                    pendingSince ??= session.LastSynced;
                    timer.Stop();
                    if (!signals.IsSuspended) timer.Start();
                }
            }

            void RecheckNetwork() => dispatcher.TryEnqueue(() =>
            {
                if (IsCurrent()) ObserveNetwork(HasUsableNetwork(account.Server));
            });

            void NetworkChanged(object sender) => RecheckNetwork();

            timer.Tick += (_, _) =>
            {
                if (!IsCurrent() || signals.IsSuspended || pendingSince is not { } previousSync) return;
                if (!session.IsOffline && session.LastSynced != previousSync)
                {
                    pendingSince = null;
                    return;
                }
                if (_vaultOperationPending || busyNow.Current)
                {
                    timer.Start();
                    return;
                }
                pendingSince = null;
                SyncVault(SyncTrigger.Reconnect);
            };
            signals.Resumed += RecheckNetwork;
            NetworkInformation.NetworkStatusChanged += NetworkChanged;
            return () =>
            {
                subscribed = false;
                NetworkInformation.NetworkStatusChanged -= NetworkChanged;
                signals.Resumed -= RecheckNetwork;
                timer.Stop();
            };
        }, window, session, unlocked);

        UseEffect(() =>
        {
            if (window is null || _signals is not { } signals || account is null || session is null
                || !unlocked || session.IsOffline) return () => { };

            var dispatcher = window.NativeWindow.DispatcherQueue;
            var appWindow = window.AppWindow;
            var timer = dispatcher.CreateTimer();
            timer.Interval = TimeSpan.FromMilliseconds(600);
            timer.IsRepeating = false;
            var epoch = _securityEpoch;
            var active = true;
            var catchUp = false;
            var sessionLifetime = new CancellationTokenSource();
            var sessionCancellation = sessionLifetime.Token;
            CancellationTokenSource? listener = null;
            Task? listening = null;
            VaultNotificationBatch? pending = null;

            bool IsCurrent() => active && !_exitRequested && epoch == _securityEpoch
                && _preferences.ActiveAccountId == session.AccountId
                && ReferenceEquals(_sessions.GetValueOrDefault(session.AccountId), session)
                && session.IsUnlocked && !session.IsOffline;

            bool CanListen() => IsCurrent() && !signals.IsSuspended && HasUsableNetwork(account.Server);

            void StopListening()
            {
                if (listener is not { } source || listening is not { } task) return;
                listener = null;
                listening = null;
                timer.Stop();
                pending = null;
                source.Cancel();
                _ = task.ContinueWith(completed =>
                {
                    _ = completed.Exception;
                    source.Dispose();
                }, TaskScheduler.Default);
            }

            async void SignOutRevokedSession()
            {
                if (!IsCurrent()) return;
                StopListening();
                _ = LockVaultAsync();
                session.Dispose();
                _sessions.Remove(session.AccountId);
                DropUnlockKey(session.AccountId);
                _failedPins.Remove(session.AccountId);
                var key = RememberedDevice.StorageKey(account, _preferences.DeviceId);
                PersistPreferences(_preferences.WithRememberedTwoFactor(key, null), preserveNotice: true);
                RefreshVault();
                var signedOutEpoch = _securityEpoch;
                if (await ClearCache(account) && signedOutEpoch == _securityEpoch && !_exitRequested)
                    Notify(t.Get("Vault.SessionRevoked"), InfoBarSeverity.Error);
            }

            void Reconcile()
            {
                if (!CanListen())
                {
                    StopListening();
                    return;
                }
                if (listener is not null) return;
                var source = listener = new CancellationTokenSource();
                var cancellation = source.Token;
                var refreshOnConnect = catchUp;
                var batch = pending = new VaultNotificationBatch();
                void OnUpdate(VaultNotification notification)
                {
                    if (notification.Update == VaultServerUpdate.SignOut)
                    {
                        dispatcher.TryEnqueue(() =>
                        {
                            if (IsCurrent() && !cancellation.IsCancellationRequested) SignOutRevokedSession();
                        });
                        return;
                    }
                    if (!batch.Add(notification)) return;
                    dispatcher.TryEnqueue(() =>
                    {
                        if (IsCurrent() && !cancellation.IsCancellationRequested && !timer.IsRunning) timer.Start();
                    });
                }

                listening = Task.Run(() => _notifications.ListenAsync(account, session.UserId, preferences.DeviceId,
                    session.NotificationAccessToken, OnUpdate, refreshOnConnect, cancellation), cancellation);
                catchUp = true;
            }

            async Task NotifyDeviceLoginAsync(CancellationToken cancellation)
            {
                bool Current() => IsCurrent() && !cancellation.IsCancellationRequested;
                bool InBackground() => !appWindow.IsVisible
                    || appWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized };
                if (!Current()) return;
                try
                {
                    using var interactive = _windowEfficiency?.KeepResponsive();
                    var requests = await session.ReadDeviceLoginRequestsAsync(cancellation);
                    if (!Current()) return;
                    setDeviceLoginRevision(++remoteDeviceLoginRevision.Current);
                    if (requests.Length == 0) return;
                    if (!InBackground())
                    {
                        Notify(t.Get("DeviceLogin.NewRequest"));
                        return;
                    }
                    if (deviceLoginNotifications.Current is not { } manager) return;
                    foreach (var request in requests)
                        manager.Show(request, request.Fingerprint(account.Email, EffWords.Value), t, async approve =>
                        {
                            if (!IsCurrent()) return;
                            try
                            {
                                using var approvalPriority = _windowEfficiency?.KeepResponsive();
                                await session.RespondToDeviceLoginAsync(request, preferences.DeviceId, approve, sessionCancellation);
                                if (IsCurrent()) manager.ShowResult(t.Get("DeviceLogin.Title"),
                                    t.Get(approve ? "DeviceLogin.Approved" : "DeviceLogin.Denied"));
                            }
                            catch (Exception error) when (DeviceLoginPage.IsRequestError(error))
                            {
                                if (IsCurrent()) manager.ShowResult(t.Get("DeviceLogin.Title"), t.Get("DeviceLogin.ResponseUnconfirmed"));
                            }
                            if (IsCurrent()) setDeviceLoginRevision(++remoteDeviceLoginRevision.Current);
                        });
                }
                catch (Exception error) when (DeviceLoginPage.IsRequestError(error)) { }
            }

            timer.Tick += (_, _) =>
            {
                if (!IsCurrent() || listener is not { } source) return;
                if (pending is not { } batch || signals.IsSuspended) return;
                var autoSync = _preferences.AutomaticSync;
                var (updates, changes, syncDeferred) = batch.Take(autoSync && (_vaultOperationPending || busyNow.Current));
                if ((updates & VaultServerUpdate.DeviceLogin) != 0) _ = NotifyDeviceLoginAsync(source.Token);
                if (!autoSync) return;
                if (syncDeferred) timer.Start();
                if ((updates & VaultServerUpdate.Sends) != 0) setSendRevision(++remoteSendRevision.Current);
                if ((updates & VaultServerUpdate.Vault) != 0) SyncVault(SyncTrigger.ServerNotification, source.Token, changes);
            };
            void NetworkChanged(object sender) => dispatcher.TryEnqueue(Reconcile);
            NetworkInformation.NetworkStatusChanged += NetworkChanged;
            signals.PowerStateChanged += Reconcile;
            Reconcile();
            return () =>
            {
                active = false;
                NetworkInformation.NetworkStatusChanged -= NetworkChanged;
                signals.PowerStateChanged -= Reconcile;
                StopListening();
                sessionLifetime.Cancel();
                sessionLifetime.Dispose();
            };
        }, window ?? (object)"no-window", session ?? (object)"no-session", unlocked, session?.IsOffline ?? false,
            renderSecurityEpoch);

        UseEffect(() =>
        {
            var duration = accountTimeout.InactivityLimit;
            var systemIdle = accountTimeout.Option == SessionTimeoutSettings.WhenSystemIdle;
            if (window is null || !unlocked || (!systemIdle && duration is null)) return () => { };

            var timer = window.NativeWindow.DispatcherQueue.CreateTimer();
            timer.IsRepeating = false;
            void Schedule()
            {
                var remaining = systemIdle ? WindowSignals.TimeUntilSystemIdle(SystemIdleLimit)
                    : duration.GetValueOrDefault() - _activity.Inactivity;
                timer.Interval = remaining < TimeSpan.FromMilliseconds(50) ? TimeSpan.FromMilliseconds(50) : remaining;
                timer.Start();
            }

            timer.Tick += (_, _) =>
            {
                CheckSessionTimeout();
                if (session?.IsUnlocked == true) Schedule();
            };
            Schedule();
            return timer.Stop;
        }, window ?? (object)"no-window", session ?? (object)"no-session", unlocked, accountTimeout);

        UseEffect(() =>
        {
            if (window is null || visiblePage != Settings) return () => { };
            var nativeWindow = window.NativeWindow;
            var active = true;
            async void RefreshStartup()
            {
                var revision = startupRevision.Current;
                var state = await StartupRegistration.ReadAsync();
                if (active && !startupUpdating.Current && revision == startupRevision.Current) setStartup(state);
            }

            void RefreshBrowserRegistrations()
            {
                var registrations = BrowserBridge.Read();
                if (registrations == _browserRegistrations) return;
                _browserRegistrations = registrations;
                renderBrowserRegistrations(registrations);
            }
            void OnActivated(object sender, WindowActivatedEventArgs args)
            {
                if (args.WindowActivationState == WindowActivationState.Deactivated) return;
                RefreshStartup();
                RefreshBrowserRegistrations();
            }
            nativeWindow.Activated += OnActivated;
            RefreshStartup();
            RefreshBrowserRegistrations();
            return () =>
            {
                active = false;
                nativeWindow.Activated -= OnActivated;
            };
        }, window ?? (object)"no-window", visiblePage == Settings);

        UseEffect(() => ListenBrowser(window?.NativeWindow.DispatcherQueue, BrowserFamily.Chromium), window ?? (object)"no-window", _browserRegistrations.Chromium);
        UseEffect(() => ListenBrowser(window?.NativeWindow.DispatcherQueue, BrowserFamily.Firefox), window ?? (object)"no-window", _browserRegistrations.Firefox);


        UseEffect(() =>
        {
            if (accountTrigger.Current is { } anchor
                && (anchor.Flyout ?? FlyoutBase.GetAttachedFlyout(anchor)) is Flyout flyout)
                ApplyAccountMenuMaterial(flyout, preferences);
        }, account?.Id, preferences.Material);

        UseEffect(() =>
        {
            if (window is null || !AppWindowTitleBar.IsCustomizationSupported()) return;
            var dark = preferences.Appearance == Appearance.Dark || (preferences.Appearance == Appearance.System && systemDark);
            window.AppWindow.TitleBar.PreferredTheme = dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
        }, window ?? (object)"no-window", preferences.Appearance, systemDark);

        async Task<string?> ShowSshApproval(SshApproval approval, CancellationToken cancellation)
        {
            if (window is null || _exitRequested) return null;
            if (workspaceReleased.Current)
            {
                showWorkspaceRequested.Current = true;
                setTrayViewReleased(false);
                while (workspaceReleased.Current || showWorkspaceRequested.Current)
                    await Task.Delay(16, cancellation);
            }
            if (approval.Epoch != _securityEpoch || _exitRequested ||
                window.NativeWindow.Content is not FrameworkElement { XamlRoot: { } root }
                || VisualTreeHelper.GetOpenPopupsForXamlRoot(root).Any(popup => popup.Child is ContentDialog))
                return null;

            ShowWorkspace();
            using var registration = cancellation.Register(() => approval.Result.TrySetCanceled(cancellation));
            setSshApproval(approval);
            try { return await approval.Result.Task; }
            finally { setSshApproval(null); }
        }

        UseEffect(() =>
        {
            if (window is null || !preferences.SshAgentEnabled || session is null) return () => { };
            var native = window.NativeWindow;
            try
            {
                var agent = new WindowsSshAgent(client => new SshAgentProtocol(
                    cancellation => DispatchAsync(native.DispatcherQueue, () => ListSshKeysAsync(cancellation), cancellation),
                    (request, cancellation) => DispatchAsync(native.DispatcherQueue,
                        () => ApproveSshUseAsync(client, request, ShowSshApproval, cancellation), cancellation)));
                setSshAgentUnavailable(false);
                return agent.Dispose;
            }
            catch (Exception error) when (error is System.ComponentModel.Win32Exception or InvalidOperationException
                or UnauthorizedAccessException or IOException)
            {
                setSshAgentUnavailable(true);
                return () => { };
            }
        }, window ?? (object)"no-window", preferences.SshAgentEnabled, session is not null);

        void ShowWorkspace()
        {
            if (window is null || _exitRequested) return;
            _windowEfficiency?.PrepareForInteraction();
            window.Show();
            if (window.AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } presenter)
                presenter.Restore();
            window.Activate();
        }

        UseEffect(() =>
        {
            if (window is null || trayViewReleased || !showWorkspaceRequested.Current) return;
            // The visual tree and its backdrop are installed before the window is made visible.
            window.NativeWindow.DispatcherQueue.TryEnqueue(DispatcherQueuePriority.Low, () =>
            {
                if (workspaceReleased.Current || !showWorkspaceRequested.Current) return;
                showWorkspaceRequested.Current = false;
                ShowWorkspace();
            });
        }, window ?? (object)"no-window", trayViewReleased);

        UseEffect(() =>
        {
            if (window is null) return () => { };
            var trayMenu = new TrayContextMenu();
            var dispatcher = window.NativeWindow.DispatcherQueue;

            void OpenWindow()
            {
                if (_exitRequested) return;
                if (workspaceReleased.Current)
                {
                    showWorkspaceRequested.Current = true;
                    setTrayViewReleased(false);
                }
                else if (!showWorkspaceRequested.Current) ShowWorkspace();
            }

            void ShowMenu(object? sender, EventArgs args)
            {
                if (_exitRequested) return;
                var unlockedNow = _preferences.ActiveAccountId is { } id && _sessions.GetValueOrDefault(id)?.IsUnlocked == true;
                trayMenu.Show(_preferences, OpenWindow, unlockedNow, () =>
                {
                    if (unlockedNow) Lock();
                    else { setPage(Vault); OpenWindow(); }
                }, Exit);
            }

            void OnClick(object? sender, EventArgs args) => OpenWindow();

            void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
            {
                if (_exitRequested) return;
                args.Cancel = true;
                trayMenu.Dismiss();
                if (!_preferences.CloseToTray)
                {
                    dispatcher.TryEnqueue(Exit);
                    return;
                }

                HideToTray();
            }

            if (tray is not null)
            {
                tray.Click += OnClick;
                tray.RightClick += ShowMenu;
            }
            window.AppWindow.Closing += OnClosing;
            var activationWait = ThreadPool.RegisterWaitForSingleObject(Program.ActivationRequest,
                (_, _) => dispatcher.TryEnqueue(OpenWindow), null, Timeout.Infinite, executeOnlyOnce: false);
            return () =>
            {
                activationWait.Unregister(null);
                if (tray is not null)
                {
                    tray.Click -= OnClick;
                    tray.RightClick -= ShowMenu;
                }
                window.AppWindow.Closing -= OnClosing;
                trayMenu.Dispose();
            };
        }, tray ?? (object)"no-tray", window ?? (object)"no-window");

        var canEditFolders = unlocked && session!.CanWriteFolders;
        var folderDialogEpoch = _securityEpoch;
        void ChangeFolderDialog(FolderDialogState? next)
        {
            if (folderDialogEpoch == _securityEpoch) setFolderDialog(next);
        }

        bool CanWriteFolder() => folderDialogEpoch == _securityEpoch && !_exitRequested && !_vaultOperationPending
            && session is { IsUnlocked: true, CanWriteFolders: true } && session.AccountId == _preferences.ActiveAccountId;

        void SaveFolder(Guid id, string name)
        {
            if (CanWriteFolder())
                WriteVault(value => value.SaveFolderAsync(id, name, CancellationToken.None), t.Get("Vault.FolderSaved"));
        }
        void EditFolder(Guid id)
        {
            if (!CanWriteFolder()) return;
            var folder = id == Guid.Empty ? new VaultFolder(id, "")
                : vault?.Folders.FirstOrDefault(item => item.Id == id);
            if (folder is null) return;
            var name = folder.Name;
            if (id == Guid.Empty && contentPage.StartsWith(FolderPrefix, StringComparison.Ordinal)
                && Guid.TryParseExact(contentPage.AsSpan(FolderPrefix.Length), "N", out var parentId)
                && vault?.Folders.FirstOrDefault(item => item.Id == parentId) is { } parent)
                name = VaultFolderHierarchy.ChildNamePrefix(parent);
            setFolderDialog(new(session!.AccountId, folder, name, NewFolderPrefix: id == Guid.Empty ? name : null));
        }

        void DeleteFolder(Guid id)
        {
            if (!CanWriteFolder()) return;
            var tag = FolderPrefix + id.ToString("N");
            WriteVault(value => value.DeleteFolderAsync(id, CancellationToken.None), t.Get("Vault.FolderDeleted"),
                () =>
                {
                    if (page == tag) Navigate(FolderGroup);
                    var collapsed = _preferences.CollapsedSidebarGroups;
                    if (collapsed.Contains(tag))
                        SavePreferences(_preferences with { CollapsedSidebarGroups = collapsed.Where(key => key != tag).ToArray() });
                });
        }

        void OpenSharedFolder(Guid id)
        {
            if (!IsCurrentUnlockedView() || vault is null || VaultSharedFolders.FindVisible(vault, id) is not { } folder) return;
            var route = TryReadPinnedFolderRoute(visiblePage, out var root, out _)
                && VaultSharedFolders.IsInPinnedBranch(vault, pinnedSharedFolders, root, folder)
                ? PinnedFolderRoute(root, id) : SharedFolderRoute(id);
            Navigate(route);
        }

        void SetSharedFolderPinned(Guid id, bool pinned)
        {
            if (pinScope is null || !IsCurrentUnlockedView() || vault is null
                || VaultSharedFolders.FindVisible(vault, id) is not { IsDefault: false }) return;
            var currentPreferences = _preferences;
            var current = currentPreferences.PinnedSharedFolders.GetValueOrDefault(pinScope) ?? [];
            if (current.Contains(id) == pinned) return;
            var next = new Dictionary<string, Guid[]>(currentPreferences.PinnedSharedFolders);
            var updated = pinned ? [.. current, id] : current.Where(folder => folder != id).ToArray();
            if (updated.Length == 0) next.Remove(pinScope);
            else next[pinScope] = updated;
            SavePreferences(currentPreferences with { PinnedSharedFolders = next });
            if (!pinned && visiblePage.StartsWith($"{PinnedCollectionPrefix}{id:N}/", StringComparison.Ordinal))
                setPage(contentPage);
        }

        var invokingFolder = UseRef<NavigationViewItem?>(null);
        UseEffect(() =>
        {
            if (navigationRef.Current is not { } control) return () => { };

            void OnItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
            {
                var item = args.InvokedItemContainer;
                var tag = item?.Tag as string;
                if (sender.IsPaneOpen && tag is not null
                    && (tag == FolderGroup || tag.StartsWith(FolderPrefix, StringComparison.Ordinal)
                        || tag.StartsWith(PinnedCollectionPrefix, StringComparison.Ordinal)
                        || tag.StartsWith(CollectionPrefix, StringComparison.Ordinal) || tag.StartsWith(OrganizationPrefix, StringComparison.Ordinal))
                    && item is NavigationViewItem { MenuItems.Count: > 0 } folder)
                {
                    invokingFolder.Current = folder;
                    SidebarGroupMotion.PreserveExpansionOnInvoke(folder, () => invokingFolder.Current = null);
                }
                Navigate(tag);
            }

            control.ItemInvoked += OnItemInvoked;
            return () => control.ItemInvoked -= OnItemInvoked;
        }, page, unlocked, trayViewReleased);

        void SaveSidebarExpansion(string? tag, bool expanded)
        {
            if (!IsCurrentUnlockedView() || tag is null || Equals(invokingFolder.Current?.Tag, tag)
                || _preferences.CollapsedSidebarGroups.Contains(tag) == !expanded) return;
            SavePreferences(_preferences with
            {
                CollapsedSidebarGroups = expanded ? _preferences.CollapsedSidebarGroups.Where(key => key != tag).ToArray()
                    : [.. _preferences.CollapsedSidebarGroups, tag],
            });
        }

        var sidebarItems = UseMemo(() => vault is not null
            ? VaultNavigation(t, vault, hasCodes, preferences, sharedFolderTrees, pinnedSharedFolders) : LockedNavigation(t),
            vault ?? (object)"locked", hasCodes, t.Culture, preferences.HiddenSidebarItems, preferences.SidebarItemOrder,
            sharedFolderTrees, pinnedSharedFolders);
        var footerItems = UseMemo<NavigationViewItemData[]>(() => unlocked
            ? [SidebarItem(t.Get("Common.ManageAccounts"), "\uE77B", Accounts), SidebarItem(t.Get("Common.Settings"), "\uE713", Settings)]
            : [], unlocked, preferences.Language);
        UseEffect(() =>
        {
            if (navigationRef.Current is not { } control) return;
            RestoreSidebarExpansion(control.MenuItems, new HashSet<string>(preferences.CollapsedSidebarGroups, StringComparer.Ordinal));
            if (control.FooterMenuItems.OfType<NavigationViewItem>().FirstOrDefault(item => Equals(item.Tag, Settings))
                is { Icon: not Microsoft.UI.Xaml.Controls.AnimatedIcon } settings)
                settings.Icon = WindowsIcons.CreateSettings();
        }, sidebarItems, footerItems, preferences.CollapsedSidebarGroups, trayViewReleased);
        UseEffect(() =>
        {
            if (!trayViewReleased) return () => { };
            invokingFolder.Current = null;
            _activity.Dispose();
            WebsiteIconCache.Clear();
            var reclaim = new CancellationTokenSource();
            _ = TrayMemory.ReclaimAsync(reclaim.Token);
            return () =>
            {
                reclaim.Cancel();
                reclaim.Dispose();
            };
        }, trayViewReleased);

        if (trayViewReleased)
            return Border(null).WithKey("tray-standby").Backdrop(BackdropKind.None)
                .Background(Theme.Ref("SolidBackgroundFillColorBaseBrush")).RequestedTheme(preferences.Theme);

        var pageKey = (account?.Id ?? Guid.Empty, contentPage);
        if (!_pageScrollPositions.TryGetValue(pageKey, out var pageScroll))
            _pageScrollPositions.Add(pageKey, pageScroll = new PageScrollPosition());

        Element content = contentPage switch
        {
            Settings => SettingsPage(t, preferences, next =>
            {
                if (IsCurrentUnlockedView()) SavePreferences(next);
            }, startup, ChangeStartup,
                _browserRegistrations, browserToggleRevision, enabled => ChangeBrowserIntegration(enabled), sshAgentUnavailable,
                enabled => { if (CanChangeSecurity()) SavePreferences(_preferences with { SshAgentEnabled = enabled }); },
                mode => { if (CanChangeSecurity() && _preferences.SshAgentEnabled) SavePreferences(_preferences with { SshAgentPromptMode = mode }); },
                new SecuritySettings(helloEnabled, pinEnabled, securityPolicy.BlocksNewPin,
                    !vaultBusy, unlocked, _vaultRevision, ChangeHello, ChangePin, ChangeShortcut, accountTimeout, timeoutPolicy, SaveSessionTimeout,
                    capturePolicy.Failed, capturePolicy.Revision, ChangeScreenCapture, () => Navigate(DeviceRequests)), account!, pageScroll,
                _expandedSettingsSections, change =>
                {
                    if (IsCurrentUnlockedView()) PersistPreferences(change(_preferences), preserveNotice: true);
                }, change =>
                {
                    if (!IsCurrentUnlockedView()) return;
                    SavePreferences(_preferences with
                    {
                        Accounts = _preferences.Accounts.Select(profile => profile.Id == session!.AccountId ? change(profile) : profile).ToArray(),
                    });
                }),
            DeviceRequests when unlocked => new ComponentElement(typeof(DeviceLoginPage),
                new DeviceLoginProps(t, account!, session!, preferences.DeviceId, deviceLoginRevision, pageScroll,
                    () => Navigate(deviceBackPage.Current), IsCurrentUnlockedView, Notify,
                    id => deviceLoginNotifications.Current?.Remove(id))).WithKey(account!.Id.ToString("N")),
            Login => new ComponentElement(typeof(LoginPage), new LoginProps(t, loginAccount, preferences.RememberedEmail, preferences.Theme,
                _client, preferences.DeviceId, startRegistration, SignIn, RequestLoginVerificationEmail, RequestPasswordHint,
                () => Navigate(HasUnlockedActiveAccount() ? Accounts : Vault), Notify, _notifications, UnlockAuthenticated))
                .WithKey(loginAccount?.Id.ToString() ?? "new-account"),
            Accounts => AccountsPage(t, preferences, pageScroll, () => OpenLogin(null), SelectAccount, RemoveAccount, EditProfile, Notify),
            Generator => new ComponentElement(typeof(GeneratorPage),
                new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session!, IsCurrentUnlockedView, session!.GeneratorPolicy,
                    AliasSettings: _aliasSettings, OptionsStore: _generatorOptions, ScrollPosition: pageScroll))
                .WithKey(session!.AccountId.ToString("N")),
            Import when unlocked && session!.IsOffline => CenteredPage(Surface(VStack(16,
                Tile("\uE753", 40), Title(t.Get("Vault.OfflineMode")),
                Description(t.Get("Vault.OperationNeedsConnection")),
                IconButton(t.Get("Vault.ReconnectAndSync"), "\uE895", () => SyncVault()).IsEnabled(!vaultBusy))).MaxWidth(440)),
            Send when session?.IsUnlocked == true => new ComponentElement(typeof(SendPage),
                new SendProps(t, session, CopyField, Notify, preferences.Theme, session.GetSendRestrictions(allowOffline: true), sendRevision, pageScroll,
                    RefreshVault, () => SyncVault(), syncing))
                .WithKey(session.AccountId.ToString("N")),
            Import or Export when unlocked => new ComponentElement(typeof(TransferPage),
                new TransferProps(t, session!, visiblePage == Export, Notify, RefreshVault, vault!, pageScroll))
                .WithKey($"{session!.AccountId:N}:{visiblePage}"),
            VerificationCodes when vault is not null => CodesPage(t, session!, account!, vault, pageScroll, CopyField, id =>
            {
                Navigate(vault.Items.Any(item => item.Id == id && item.IsArchived) ? Archive : Vault);
                setOpenItem(id);
            }),
            FolderGroup when vault is not null => new ComponentElement(typeof(PersonalFoldersPage),
                new PersonalFoldersProps(t, vault, pageScroll, Navigate, () => EditFolder(Guid.Empty), canEditFolders && !vaultBusy))
                .WithKey(session!.AccountId.ToString("N")),
            SharedFoldersPageRoute when vault is not null => new ComponentElement(typeof(SharedFoldersPage),
                new SharedFoldersProps(t, vault, sharedFolderTrees, pageScroll, OpenSharedFolder, pinnedSharedFolders, SetSharedFolderPinned))
                .WithKey(session!.AccountId.ToString("N")),
            _ when vault is not null => new ComponentElement(typeof(UnlockedVault),
                new VaultProps(t, session!, vault, account!, contentPage, _vaultBrowse, pageScroll, vaultBusy, syncing, Lock, () => SyncVault(), CopyPassword, CopyField,
                    (id, change, settled) => WriteVault(value => value.ModifyItemAsync(id, change, CancellationToken.None),
                        change == VaultMutation.PermanentDelete ? t.Get("Vault.ItemPermanentlyDeleted")
                            : t.Get("Vault.ItemUpdated"), settled: settled),
                    (ids, change, settled) => WriteVault(value => value.ModifyItemsAsync(ids, change, CancellationToken.None),
                        change == VaultMutation.PermanentDelete ? t.Get("Vault.SelectedItemsPermanentlyDeleted")
                            : t.Get("Vault.SelectedItemsUpdated"), settled: settled),
                    (ids, folder, name, completed, settled) => WriteVault(
                        value => value.MoveItemsToFolderAsync(ids, folder, name, CancellationToken.None),
                        ids.Length == 1 ? t.Get("Vault.ItemMovedToFolder") : t.Get("Vault.ItemsMovedToFolder"),
                        completed, settled),
                    RunEditorSave,
                    EditFolder, Navigate, OpenSharedFolder, sharedFolderTrees, pinnedSharedFolders, SetSharedFolderPinned,
                    (change, completed, settled) =>
                    {
                        var item = change.Items[0];
                        var personal = change.Items.All(value => value.OrganizationId is null);
                        var targets = change.Items.Select(value => (value.Id, value.Modified)).ToArray();
                        WriteVault(value => personal
                            ? value.MoveItemsToOrganizationAsync(targets, change.Organization, change.Collections, CancellationToken.None)
                            : targets.Length == 1
                                ? value.UpdateItemCollectionsAsync(item.Id, item.Modified, change.Collections, CancellationToken.None)
                                : value.AssignItemsToCollectionsAsync(targets, change.Organization, change.Collections,
                                    change.RemoveFromCollection, CancellationToken.None),
                            t.Get(personal ? targets.Length > 1 ? "Ownership.ItemsAssigned" : "Vault.MovedToOrganization"
                                : "Vault.CollectionsUpdated"),
                            completed, settled, synchronize: false);
                    },
                    Notify, openItem, new(preferences.VaultSortField, preferences.VaultSortDescending),
                    sort =>
                    {
                        if (IsCurrentUnlockedView() && !busyNow.Current)
                            PersistPreferences(_preferences with { VaultSortField = sort.Field, VaultSortDescending = sort.Descending },
                                preserveNotice: true);
                    },
                    new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session!, IsCurrentUnlockedView, session!.GeneratorPolicy,
                        AliasSettings: _aliasSettings, OptionsStore: _generatorOptions),
                    preferences.Material, preferences.VaultPaneWidth,
                    width => SavePreferences(_preferences with { VaultPaneWidth = width }),
                    retain => retainVaultView.Current = retain))
                .WithKey($"{session!.AccountId:N}:{contentPage}"),
            _ when account is not null && (canUnlockWithPassword || canUnlockPasskey) =>
                new ComponentElement(typeof(CacheUnlockPage),
                new CacheUnlockProps(t, account, UnlockWithPassword, () => OpenLogin(account), vaultBusy, canUnlockWithPassword, canUnlockLive,
                    quickUnlockAvailable && helloEnabled ? () => VerifyHello(false) : null,
                    quickUnlockAvailable && pinEnabled ? () => VerifyPin(false) : null,
                    canUnlockPasskey ? UnlockWithPasskey : null)).WithKey($"unlock:{account.Id}:{renderSecurityEpoch}"),
            _ => VaultPage(t, account, () => OpenLogin(account), () => OpenLogin(null, create: true), quickUnlockAvailable && helloEnabled
                ? () => VerifyHello(false) : null, quickUnlockAvailable && pinEnabled ? () => VerifyPin(false) : null, vaultBusy),
        };

        var animated = Border(content).WithKey($"{pageKey.Item1:N}:{contentPage}:{unlocked}").Set(control =>
        {
            if (control.Transitions is null or { Count: 0 })
                control.Transitions = new TransitionCollection { new EntranceThemeTransition { FromVerticalOffset = 10 } };
        });
        var navigation = NavigationView(sidebarItems, animated)
            .PaneDisplayMode(NavigationViewPaneDisplayMode.Left)
            .CompactPaneLength(CompactSidebarWidth).OpenPaneLength(252)
            .PaneToggleButtonVisible(false)
            .TitleBarAutoPadding(false).AlwaysShowHeader(false).BackButtonVisible(false)
            .PaneFooter(SidebarBoundary())
            .FooterMenuItems(footerItems)
            .IsPaneOpen(preferences.PaneOpen, open => SavePreferences(_preferences with { PaneOpen = open }))
            .ItemExpanding(tag => SaveSidebarExpansion(tag, expanded: true))
            .ItemCollapsed(tag => SaveSidebarExpansion(tag, expanded: false))
            .Ref(navigationRef);
        var selectedTag = visiblePage switch
        {
            Login => unlocked ? Accounts : Vault,
            DeviceRequests => Settings,
            _ => visiblePage,
        };
        navigation = navigation with { IsSettingsVisible = false, SelectedTag = selectedTag };
        UseEffect(() =>
        {
            if (navigationRef.Current is { IsPaneOpen: true } control)
                control.DispatcherQueue.TryEnqueue(() => RevealSidebarSelection(control));
        }, selectedTag, preferences.PaneOpen, trayViewReleased);

        void ChangeZoom(int percent)
        {
            if (!IsCurrentUnlockedView()) return;
            var next = Math.Clamp(percent, Preferences.ZoomOptions[0], Preferences.ZoomOptions[^1]);
            if (next != _preferences.ZoomPercent) SavePreferences(_preferences with { ZoomPercent = next });
        }

        var workspace = Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
            // The locked and unlocked trees place the same selected tag at different hierarchy levels.
            navigation.WithKey(unlocked ? "unlocked-navigation" : "locked-navigation").Grid(row: 0, column: 0),
            notice is null ? null : Border((InfoBar(message: notice.Message).Closed(() => DismissNotice(notice.Id)) with
                { IsOpen = true, IsClosable = true, Severity = notice.Severity })
                .Ref(noticeRef).CornerRadius(Radius)
                .Set(control => control.IsIconVisible = notice.Severity != InfoBarSeverity.Informational))
                .Ref(noticeSurface).CornerRadius(Radius).Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"))
                .WithKey(notice.Id.ToString()).MaxWidth(460).HAlign(HorizontalAlignment.Right)
                .VAlign(VerticalAlignment.Bottom).Margin(20).Grid(row: 0, column: 0));
        var zoom = preferences.ZoomPercent / 100d;
        void LayoutWorkspace(Canvas viewport, double width, double height)
        {
            if (viewport.Children.FirstOrDefault() is not Grid work || width <= 0 || height <= 0) return;
            work.Width = width / zoom;
            work.Height = height / zoom;
            if (work.RenderTransform is not ScaleTransform scale) work.RenderTransform = scale = new ScaleTransform();
            scale.ScaleX = scale.ScaleY = zoom;
            if (viewport.Clip is not RectangleGeometry clip) viewport.Clip = clip = new RectangleGeometry();
            clip.Rect = new Windows.Foundation.Rect(0, 0, width, height);
        }

        var viewport = new CanvasElement([workspace]);
        var shell = Border(Grid(
            columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
            folderDialog is { } folder && canEditFolders && folder.AccountId == session!.AccountId
                ? FolderDialog(t, folder, preferences.Theme, ChangeFolderDialog, SaveFolder, DeleteFolder)
                : null,
            accountFingerprint is { } fingerprint && CanShowAccountFingerprint(fingerprint.Session, fingerprint.Epoch)
                ? DialogChrome.Create(t, t.Get("Accounts.FingerprintPhrase"), VStack(12,
                    Description(t.Get("Accounts.FingerprintHint")),
                    Surface(BodyStrong(fingerprint.Phrase).TextWrapping().Set(control =>
                        control.FontFamily = new FontFamily("Cascadia Mono, Consolas"))),
                    IconButton(t.Get("Common.Copy"), "\uE8C8", () =>
                    {
                        if (CanShowAccountFingerprint(fingerprint.Session, fingerprint.Epoch)) CopyField(fingerprint.Phrase);
                    }).HAlign(HorizontalAlignment.Left)),
                    preferences.Theme, canShow: () => CanShowAccountFingerprint(fingerprint.Session, fingerprint.Epoch))
                    .Closed(_ => setAccountFingerprint(null)).WithKey("account-fingerprint")
                : null,
            sshApproval is { } request && unlocked && request.Epoch == _securityEpoch
                ? (ContentDialog(t.Get("SshAgent.Authorize"), VStack(12,
                    Body(t.Format("SshAgent.AllowRequest", request.Client, request.Key.Name)).TextWrapping(),
                    Description(request.Key.Fingerprint),
                    request.Context.Forwarded ? Description(t.Get("SshAgent.Forwarded")) : null,
                    request.Context.HostFingerprint is { } host ? Description(t.Format("SshAgent.Destination", host)).TextWrapping() : null,
                    request.Context.SignatureNamespace is { } signatureNamespace
                        ? Description(t.Format("SshAgent.SignatureNamespace", signatureNamespace)).TextWrapping() : null,
                    request.Key.RequiresMasterPassword
                        ? PasswordBox().Header(t.Get("Common.MasterPassword")).Ref(sshApprovalPassword).MaxLength(1024)
                            .CornerRadius(Radius).Set(control => EnterToSubmit.Bind(control, () =>
                            {
                                if (control.Password.Length > 0) request.Result.TrySetResult(control.Password);
                                control.Password = "";
                            }))
                        : null), t.Get(request.Remember ? "SshAgent.AllowUntilLocked" : "SshAgent.AllowOnce")).Closed(result =>
                    {
                        var input = sshApprovalPassword.Current;
                        request.Result.TrySetResult(result == ContentDialogResult.Primary
                            ? request.Key.RequiresMasterPassword ? input?.Password : ""
                            : null);
                        if (input is not null) input.Password = "";
                    }) with
                    {
                        IsOpen = true,
                        CloseButtonText = t.Get("Common.Cancel"),
                        DefaultButton = ContentDialogButton.Close,
                    }).Set((ContentDialog native) => native.RequestedTheme = preferences.Theme).WithKey(request.Id.ToString("N"))
                : null,
            browserSwitch is { } switchEpoch && unlocked && switchEpoch == _securityEpoch
                ? (ContentDialog(t.Get("Settings.SwitchBrowserHost"), Description(t.Get("Settings.ConfirmBrowserHostSwitch")),
                    t.Get("Settings.SwitchBrowserHost")).Closed(result =>
                    {
                        setBrowserSwitch(null);
                        if (result == ContentDialogResult.Primary && switchEpoch == _securityEpoch)
                            ChangeBrowserIntegration(true, replaceExisting: true);
                    }) with
                    {
                        IsOpen = true,
                        CloseButtonText = t.Get("Common.Cancel"),
                        DefaultButton = ContentDialogButton.Close,
                    }).Set((ContentDialog dialog) => dialog.RequestedTheme = preferences.Theme).WithKey("browser-host-switch")
                : null,
            confirmReload && unlocked ? (ContentDialog(t.Get("Vault.ReloadTitle"), Description(t.Get("Vault.ReloadConfirmation")),
                t.Get("Vault.ReloadAction")).Closed(result =>
                {
                    setConfirmReload(false);
                    if (result == ContentDialogResult.Primary && IsCurrentUnlockedView()) _ = ShutdownAsync(restart: true);
                }) with
                {
                    IsOpen = true,
                    CloseButtonText = t.Get("Common.Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = preferences.Theme)
                .WithKey("reload-confirmation") : null,
            Header(t, account, preferences.Accounts, () => OpenLogin(null), unlocked ? () => Navigate(Accounts) : null,
                unlocked ? () => Navigate(DeviceRequests) : null, unlocked ? ShowAccountFingerprint : null, SelectAccount,
                () => SavePreferences(_preferences with { PaneOpen = !_preferences.PaneOpen }), accountTrigger, window?.AppWindow)
                .Grid(row: 0, column: 0),
            viewport.Set(control => LayoutWorkspace(control, control.ActualWidth, control.ActualHeight))
                .OnSizeChanged((control, args) => LayoutWorkspace((Canvas)control, args.NewSize.Width, args.NewSize.Height))
                .Grid(row: 1, column: 0)))
            .RequestedTheme(preferences.Theme).Set(control =>
            {
                _activity.Attach(control);
                DesktopAccelerators.Update(control,
                [
                    new(VirtualKey.L, Lock, Enabled: _sessions.Values.Any(active => active.IsUnlocked)),
                    new(DesktopAccelerators.Comma, () => Navigate(Settings), Enabled: unlocked),
                    new(VirtualKey.G, () => Navigate(Generator), Enabled: unlocked),
                    new(DesktopAccelerators.Plus, () => ChangeZoom(_preferences.ZoomPercent + Preferences.ZoomStep), Enabled: unlocked),
                    new(DesktopAccelerators.Plus, () => ChangeZoom(_preferences.ZoomPercent + Preferences.ZoomStep), Enabled: unlocked, Shift: true),
                    new(VirtualKey.Add, () => ChangeZoom(_preferences.ZoomPercent + Preferences.ZoomStep), Enabled: unlocked),
                    new(DesktopAccelerators.Minus, () => ChangeZoom(_preferences.ZoomPercent - Preferences.ZoomStep), Enabled: unlocked),
                    new(VirtualKey.Subtract, () => ChangeZoom(_preferences.ZoomPercent - Preferences.ZoomStep), Enabled: unlocked),
                    new(VirtualKey.Number0, () => ChangeZoom(Preferences.DefaultZoom), Enabled: unlocked),
                    new(VirtualKey.NumberPad0, () => ChangeZoom(Preferences.DefaultZoom), Enabled: unlocked),
                    new(VirtualKey.R, () => { if (IsCurrentUnlockedView()) setConfirmReload(true); },
                        Enabled: unlocked && !vaultBusy && !_vaultOperationPending, Shift: true),
                    new(VirtualKey.Q, Exit),
                    new(VirtualKey.W, () => { if (_preferences.CloseToTray) HideToTray(); else Exit(); }),
                    new(VirtualKey.M, () => (window?.AppWindow.Presenter as OverlappedPresenter)?.Minimize()),
                    new(VirtualKey.M, HideToTray, Enabled: !_preferences.HideTrayIcon, Shift: true),
                    new(VirtualKey.T, () =>
                    {
                        if (window?.AppWindow.Presenter is OverlappedPresenter presenter)
                            presenter.IsAlwaysOnTop = !presenter.IsAlwaysOnTop;
                    }, Shift: true),
                    new(VirtualKey.F11, () =>
                    {
                        if (window?.AppWindow is { } app)
                            app.SetPresenter(app.Presenter.Kind == AppWindowPresenterKind.FullScreen
                                ? AppWindowPresenterKind.Default : AppWindowPresenterKind.FullScreen);
                    }, Control: false),
                ]);
            });
        return shell.Backdrop(preferences.WindowBackdrop).Background(Theme.Ref(preferences.Material == Material.Solid
            ? "SolidBackgroundFillColorBaseBrush" : "SubtleFillColorTransparentBrush"));
    }

    private static async Task ReclaimAfterLargeCacheWriteAsync(CancellationToken cancellation)
    {
        // A completed cache write can leave large temporary buffers on an otherwise idle heap.
        const long LargeHeap = 128L * 1024 * 1024;
        if (GC.GetTotalMemory(forceFullCollection: false) < LargeHeap) return;
        var generation = GC.MaxGeneration;
        var collections = GC.CollectionCount(generation);
        await Task.Delay(TimeSpan.FromSeconds(2), cancellation).ConfigureAwait(false);
        if (!cancellation.IsCancellationRequested && GC.CollectionCount(generation) == collections
            && GC.GetTotalMemory(forceFullCollection: false) >= LargeHeap)
            GC.Collect(generation, GCCollectionMode.Optimized, blocking: false);
    }

    private static Element Header(UiText t, AccountProfile? account, AccountProfile[] profiles,
        Action login, Action? manage, Action? devices, Action? showFingerprint, Action<Guid> select, Action togglePane,
        ElementRef<Microsoft.UI.Xaml.Controls.Button> accountTrigger, AppWindow? appWindow)
    {
        Element accountButton = IconButton(t.Get("Common.SignIn"), "\uE77B", login);
        if (account is { } active)
        {
            var switchLabel = t.Get("Vault.SwitchAccount");
            void CloseThen(Action action)
            {
                if (accountTrigger.Current is { } anchor)
                    (anchor.Flyout ?? FlyoutBase.GetAttachedFlyout(anchor))?.Hide();
                action();
            }

            var accounts = profiles.OrderByDescending(profile => profile.Id == active.Id).Select(profile =>
            {
                var selected = profile.Id == active.Id;
                var name = profile.DisplayName ?? profile.Email.Split('@', 2)[0];
                return Button(Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        Avatar(profile, 32).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        VStack(3, BodyStrong(name).TextTrimming(TextTrimming.CharacterEllipsis),
                                Caption(ServerLabel(t, profile)).Foreground(Theme.SecondaryText).TextTrimming(TextTrimming.CharacterEllipsis))
                            .Margin(10, 0).Grid(row: 0, column: 1),
                        selected ? Glyph("\uE73E", 14).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2) : null),
                        () => CloseThen(() => { if (!selected) select(profile.Id); }))
                    .SubtleButton().CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch)
                    .HorizontalContentAlignment(HorizontalAlignment.Stretch)
                    .AutomationName($"{ProfileName(profile)} · {ServerLabel(t, profile)}");
            }).ToArray();
            accountButton = Flyout(
                Button(Avatar(active, 28)).Padding(4).CornerRadius(Radius).SubtleButton().Ref(accountTrigger)
                    .AutomationName($"{switchLabel}, {ProfileName(active)}").ToolTip(switchLabel),
                VStack(6, Caption(switchLabel).Foreground(Theme.SecondaryText).Margin(6, 0),
                    ScrollView(VStack(2, accounts)).MaxHeight(300),
                    IconButton(t.Get("Accounts.AddAccount"), "\uE710", () => CloseThen(login)).SubtleButton(),
                    devices is null ? null : IconButton(t.Get("DeviceLogin.Devices"), "\uE7F4", () => CloseThen(devices)).SubtleButton(),
                    showFingerprint is null ? null : IconButton(t.Get("Accounts.FingerprintPhrase"), "\uE928", () => CloseThen(showFingerprint)).SubtleButton(),
                    manage is null ? null : IconButton(t.Get("Accounts.ManageAction"), "\uE713", () => CloseThen(manage)).SubtleButton()).Width(265))
                with { Placement = FlyoutPlacementMode.BottomEdgeAlignedRight };
        }

        return TitleBar("Arcwarden").Icon(Logo).Tall().AutoRefreshDragRegions()
            .PaneToggleButtonVisible(true).PaneToggleRequested(togglePane)
            .Set(control =>
            {
                control.Resources["TitleBarMinDragRegionWidth"] = 4d;
                control.Resources["TitleBarPaneToggleButtonWidth"] = CompactSidebarButtonWidth;
                control.Resources["TitleBarIconMaxWidth"] = 24d;
                control.Resources["TitleBarIconMaxHeight"] = 24d;
            })
            .OnMountAdd(element => AlignTitleBarPaneButton((TitleBar)element))
            .RightHeader(Border(accountButton).IsDragRegion(false).HAlign(HorizontalAlignment.Right)
                .Set(anchor => CaptionInsets.Attach(anchor, appWindow)));
    }

    private sealed class CaptionInsets
    {
        private static readonly ConditionalWeakTable<Border, CaptionInsets> Guards = new();
        private AppWindow? _window;

        public static void Attach(Border anchor, AppWindow? window) =>
            Guards.GetValue(anchor, static element => new CaptionInsets(element))._window = window;

        private CaptionInsets(Border anchor)
        {
            anchor.LayoutUpdated += (_, _) =>
            {
                if (_window is null || anchor.XamlRoot is not { } xaml
                    || VisualTreeHelper.GetParent(anchor) is not ContentPresenter { Name: "PART_RightHeaderPresenter" } header
                    || VisualTreeHelper.GetParent(header) is not Grid { Name: "PART_LayoutRoot" } layout
                    || Microsoft.UI.Xaml.Controls.Grid.GetColumn(header) != layout.ColumnDefinitions.Count - 3) return;
                var inset = _window.TitleBar.RightInset / xaml.RasterizationScale;
                if (inset <= 0) inset = 144;
                // AppWindow reports physical pixels; the TitleBar template measures in DIPs.
                var padding = layout.ColumnDefinitions[^1];
                if (!padding.Width.IsAbsolute || Math.Abs(padding.Width.Value - inset) > 0.5)
                    padding.Width = new GridLength(inset);
            };
        }
    }

    private static ButtonElement IconButton(string label, string glyph, Action? action = null) =>
        Button(HStack(ActionSpacing, Glyph(glyph), ActionLabel(label)), action)
            .AutomationName(label).CornerRadius(Radius);

    private static Element BusyRing() => ProgressRing().Width(16).Height(16).IsActive(true).AccessibilityHidden();

    private static Element Tile(string glyph, double size) => Border(Glyph(glyph, size < 45 ? 16 : 23)
        .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
        .Width(size).Height(size).CornerRadius(Radius).Background(Theme.ControlFillSecondary);

    private static bool HasUsableNetwork(AccountServer server)
    {
        var level = NetworkInformation.GetInternetConnectionProfile()?.GetNetworkConnectivityLevel() ?? NetworkConnectivityLevel.None;
        if (level == NetworkConnectivityLevel.InternetAccess) return true;
        return server == AccountServer.SelfHosted && (level != NetworkConnectivityLevel.None
            || NetworkInformation.GetConnectionProfiles().Any(profile => profile.GetNetworkConnectivityLevel() != NetworkConnectivityLevel.None));
    }

    private static TextBlockElement Description(string text) => Body(text).TextWrapping().Foreground(Theme.SecondaryText);

    private static Element Surface(Element content, double padding = 20) => Border(content)
        .Padding(padding).CornerRadius(Radius).Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));
}
