using Bytewarden.Core;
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
using static Bytewarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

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
    private static readonly WindowIcon TrayIcon = WindowIcon.FromPath(Program.AssetPath("Bytewarden.ico"));
    private static readonly WindowIcon LockedTrayIcon = WindowIcon.FromPath(Program.AssetPath("Bytewarden.Locked.ico"));
    private static readonly string Logo = new Uri(Program.AssetPath("Bytewarden.png")).AbsoluteUri;
    private readonly WindowsClipboard _clipboard = new();
    private readonly BitwardenClient _client = new();
    private readonly VaultCacheStore _cache = new(Path.Combine(Preferences.StorageDirectory, "vaults"));
    private readonly AliasSettingsStore _aliasSettings = new(Path.Combine(Preferences.StorageDirectory, "aliases"));
    private readonly GeneratorOptionsStore _generatorOptions = new(Path.Combine(Preferences.StorageDirectory, "generator"));
    private readonly Dictionary<Guid, VaultSession> _sessions = [];
    private readonly Dictionary<Guid, SessionUnlockKey> _unlockKeys = [];
    private readonly Dictionary<Guid, int> _failedPins = [];
    private readonly SessionActivity _activity = new();
    private readonly GeneratorHistory _generatorHistory = new();
    private WindowSignals? _signals;
    private readonly StartupState _initialStartup = StartupRegistration.Read();
    private BrowserRegistrations _browserRegistrations = BrowserBridge.Read();
    private Preferences _preferences = Preferences.Load();
    private bool _exitRequested;
    private int _securityEpoch;
    private int _vaultRevision;
    private long _notificationId;
    private bool _browserPromptOpen;
    private bool _vaultOperationPending;
    private DateTimeOffset _lastAutoSyncAttempt;

    private sealed record Notice(long Id, string Message, InfoBarSeverity Severity);
    private enum SyncTrigger { Manual, Periodic, Unlock, Reconnect }

    public override Element Render()
    {
        var window = UseWindow();
        var accountTrigger = this.UseElementRef<Microsoft.UI.Xaml.Controls.Button>();
        var noticeRef = this.UseElementRef<Microsoft.UI.Xaml.Controls.InfoBar>();
        var noticeSurface = this.UseElementRef<Microsoft.UI.Xaml.Controls.Border>();
        var navigationRef = this.UseElementRef<Microsoft.UI.Xaml.Controls.NavigationView>();
        var unlockSync = UseRef(new UnlockSyncGate<VaultSession>());
        var (_, renderPreferences) = UseState(_preferences);
        var preferences = _preferences;
        var (startup, setStartup) = UseState(_initialStartup);
        var (_, renderBrowserRegistrations) = UseState(_browserRegistrations);
        var (page, setPage) = UseState(Vault);
        var (openItem, setOpenItem) = UseState<Guid?>(null);
        var (sort, setSort) = UseState(VaultSort.Name);
        var (loginAccount, setLoginAccount) = UseState<AccountProfile?>(null);
        var (notice, setNotice) = UseState<Notice?>(null);
        var (_, renderVault) = UseState(0);
        var (vaultBusy, setVaultBusy) = UseState(false);
        var busyNow = UseRef(false);
        busyNow.Current = vaultBusy;
        var (syncing, setSyncing) = UseState(false);
        var (confirmReload, setConfirmReload) = UseState(false);
        var (browserSwitch, setBrowserSwitch) = UseState<int?>(null);
        var (folderDialog, setFolderDialog) = UseState<FolderDialogState?>(null);
        var (capturePolicy, setCapturePolicy) = UseState((Failed: false, Revision: 0));
        var systemDark = UseIsDarkTheme();
        var t = new UiText(preferences.Language);
        var account = preferences.Accounts.FirstOrDefault(profile => profile.Id == preferences.ActiveAccountId);
        var session = account is null ? null : _sessions.GetValueOrDefault(account.Id);
        var helloEnabled = account?.WindowsHelloEnabled == true;
        var pinEnabled = !string.IsNullOrEmpty(account?.ProtectedPinVerifier);
        var quickUnlockAvailable = session is not null && _unlockKeys.ContainsKey(session.AccountId);
        var unlocked = session?.IsUnlocked == true;
        var vault = UseMemo(() => unlocked ? session!.ReadItems(includeSearchFields: true) : null, session, unlocked, session?.Revision ?? 0);
        var hasCodes = vault?.Items.Any(item => item.HasTotp && !item.IsDeleted) == true;
        var visiblePage = CanOpenPage(page, unlocked) && (page != VerificationCodes || hasCodes) ? page : Vault;
        var renderSecurityEpoch = _securityEpoch;

        bool HasUnlockedActiveAccount() => !_exitRequested && _preferences.ActiveAccountId is { } active
            && _sessions.GetValueOrDefault(active)?.IsUnlocked == true;

        bool IsCurrentUnlockedView() => renderSecurityEpoch == _securityEpoch && HasUnlockedActiveAccount()
            && session?.AccountId == _preferences.ActiveAccountId;

        static bool CanOpenPage(string target, bool isUnlocked) => isUnlocked || target is Vault or Login;
        var tray = UseTrayIcon(new TrayIconSpec(unlocked ? TrayIcon : LockedTrayIcon,
            unlocked ? t.Get("Vault.BytewardenVaultUnlocked")
                : t.Get("Vault.BytewardenVaultLocked"),
            WindowKey.Of("bytewarden-tray"), IsVisible: !preferences.HideTrayIcon));

        void RefreshVault() => renderVault(++_vaultRevision);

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

        bool PersistPreferences(Preferences next)
        {
            if (next == _preferences) return true;
            _preferences = next;
            renderPreferences(next);
            var text = new UiText(next.Language);
            var saved = next.TrySave();
            Notify(saved ? "" : text.Get("Vault.ChangeAppliedCouldNotSaveItToThisDevice"),
                InfoBarSeverity.Error);
            return saved;
        }

        void SavePreferences(Preferences next) => PersistPreferences(next);

        bool CanChangeSecurity() => IsCurrentUnlockedView() && !vaultBusy && !_vaultOperationPending;

        void SaveSecurityPreferences(Func<Preferences, Preferences> change)
        {
            if (CanChangeSecurity()) SavePreferences(change(_preferences));
        }

        bool SaveUnlockOptions(Guid accountId, Func<AccountProfile, AccountProfile> change)
        {
            if (_preferences.Accounts.FirstOrDefault(item => item.Id == accountId) is not { } previous) return false;
            var profile = change(previous);
            if (!profile.WindowsHelloEnabled && string.IsNullOrEmpty(profile.ProtectedPinVerifier))
                DropUnlockKey(profile.Id);
            return PersistPreferences(_preferences with
            {
                Accounts = _preferences.Accounts.Select(item => item.Id == profile.Id ? profile : item).ToArray(),
            });
        }

        void Navigate(string? nextPage)
        {
            if (nextPage is null || nextPage == page || IsSidebarHeading(nextPage)
                || !CanOpenPage(nextPage, HasUnlockedActiveAccount())) return;
            setOpenItem(null);
            setPage(nextPage);
            Notify("");
        }

        void OpenLogin(AccountProfile? profile)
        {
            setLoginAccount(profile);
            Navigate(Login);
        }

        async Task UnlockCached(string password, CancellationToken cancellation)
        {
            if (account is null || vaultBusy) return;
            var epoch = _securityEpoch;
            setVaultBusy(true);
            VaultSession? restored = null;
            try
            {
                restored = await _cache.UnlockAsync(_client, account, password, cancellation);
                cancellation.ThrowIfCancellationRequested();
                if (epoch != _securityEpoch || _exitRequested) return;
                if (restored is null)
                {
                    Notify(t.Get("Vault.IncorrectPasswordOrCacheInvalid"), InfoBarSeverity.Error);
                    return;
                }
                _ = LockVaultAsync();
                if (_sessions.Remove(account.Id, out var previous)) previous.Dispose();
                DropUnlockKey(account.Id);
                _failedPins.Remove(account.Id);
                _sessions.Add(account.Id, restored);
                if (account.WindowsHelloEnabled || !string.IsNullOrEmpty(account.ProtectedPinVerifier)) ProtectUnlockKey(restored);
                restored = null;
                _activity.Mark();
                setPage(Vault);
                RefreshVault();
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or BitwardenException or CryptographicException or FormatException)
            {
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.OfflineUnlockRequiresSignIn"), InfoBarSeverity.Error);
            }
            finally { restored?.Dispose(); setVaultBusy(false); }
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
            if (!unlocked || session is null || session.IsOffline || _exitRequested) return () => { };
            var pending = new CancellationTokenSource();
            var epoch = _securityEpoch;
            async Task SaveCache()
            {
                try { await _cache.SaveAsync(session, pending.Token); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or BitwardenException
                    or VaultInputException or CryptographicException or OperationCanceledException)
                {
                    if (!pending.IsCancellationRequested && epoch == _securityEpoch)
                        Notify(t.Get("Vault.OfflineCacheSaveFailed"), InfoBarSeverity.Error);
                }
            }
            _ = SaveCache();
            return () => { pending.Cancel(); };
        }, session, unlocked, session?.Revision ?? 0);

        UseEffect(() =>
        {
            if (unlockSync.Current.ShouldSync(session, unlocked, session?.IsOffline == true, vaultBusy || _vaultOperationPending))
                SyncVault(SyncTrigger.Unlock);
            return () => { };
        }, session, unlocked, vaultBusy);

        Task LockVaultAsync()
        {
            _securityEpoch++;
            setFolderDialog(null);
            setBrowserSwitch(null);
            setConfirmReload(false);
            setOpenItem(null);
            foreach (var vault in _sessions.Values) vault.Lock();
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

        async Task SignIn(string email, AccountServer server, string url, ServerOverrides? endpoints, string password,
            VerificationCode? code, bool rememberEmail, CancellationToken cancellation)
        {
            var current = _preferences;
            var existing = current.Accounts.FirstOrDefault(profile => profile.Matches(email, url) && profile.Endpoints == endpoints);
            var profile = existing ?? new AccountProfile(Guid.NewGuid(), email, server, url) { Endpoints = endpoints };
            var epoch = _securityEpoch;
            var signedIn = await _client.SignInAsync(profile, password, current.DeviceId, code, cancellation);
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
            if (current.Accounts.Any(account => account.Id == profile.Id &&
                (account.WindowsHelloEnabled || !string.IsNullOrEmpty(account.ProtectedPinVerifier))))
                ProtectUnlockKey(signedIn);
            _activity.Mark();
            var saved = PersistPreferences(current with
            {
                Accounts = existing is null ? [.. current.Accounts, profile with { MinimumSecurityVersion = signedIn.AccountSecurityVersion }]
                    : current.Accounts.Select(item => item.Id == profile.Id
                        ? item with { MinimumSecurityVersion = Math.Max(item.MinimumSecurityVersion, signedIn.AccountSecurityVersion) }
                        : item).ToArray(),
                ActiveAccountId = profile.Id,
                RememberedEmail = rememberEmail ? email : null,
            });
            setPage(Vault);
            RefreshVault();
            if (saved) Notify(t.Get("Vault.VaultUnlocked"), InfoBarSeverity.Success);
        }

        async void RemoveAccount(Guid id)
        {
            if (!IsCurrentUnlockedView()) return;
            var current = _preferences;
            var accounts = current.Accounts.Where(profile => profile.Id != id).ToArray();
            var removed = current.Accounts.FirstOrDefault(profile => profile.Id == id);
            _securityEpoch++;
            if (_sessions.Remove(id, out var sessionToRemove)) sessionToRemove.Dispose();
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

        async void SyncVault(SyncTrigger trigger = SyncTrigger.Manual)
        {
            if (session?.IsUnlocked != true || _vaultOperationPending) return;
            var epoch = _securityEpoch;
            _vaultOperationPending = true;
            if (trigger != SyncTrigger.Manual) _lastAutoSyncAttempt = DateTimeOffset.UtcNow;
            setVaultBusy(true);
            setSyncing(true);
            try
            {
                await session.SyncAsync(CancellationToken.None);
                if (epoch != _securityEpoch) return;
                var version = session.AccountSecurityVersion;
                var saved = !_preferences.Accounts.Any(item => item.Id == session.AccountId && item.MinimumSecurityVersion < version)
                    || PersistPreferences(_preferences with
                    {
                        Accounts = _preferences.Accounts.Select(item => item.Id == session.AccountId
                            ? item with { MinimumSecurityVersion = Math.Max(item.MinimumSecurityVersion, version) } : item).ToArray(),
                    });
                if (saved && trigger != SyncTrigger.Periodic)
                    Notify(trigger switch
                    {
                        SyncTrigger.Unlock => t.Get("Vault.VaultUnlocked"),
                        SyncTrigger.Reconnect => t.Get("Vault.ConnectionRestoredVaultSynced"),
                        _ => t.Get("Vault.VaultSynced"),
                    }, InfoBarSeverity.Success);
            }
            catch (Exception error) when (error is BitwardenException or HttpRequestException or OperationCanceledException)
            {
                if (epoch != _securityEpoch) return;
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
                or VaultCreationUnconfirmedException or VaultFolderMoveIncompleteException)
            {
                if (epoch != _securityEpoch) return;
                if (error is BitwardenException { Problem: BitwardenProblem.SessionExpired }
                    or VaultFolderMoveIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } })
                {
                    session.Dispose();
                    _sessions.Remove(session.AccountId);
                    DropUnlockKey(session.AccountId);
                    await ClearCache(session.CacheAccount);
                }
                Notify(error is VaultFolderMoveIncompleteException ? t.Get("Vault.FolderMoveIncomplete")
                    : error is VaultCreationUnconfirmedException ? t.Get("Vault.FolderCreationUnconfirmed")
                    : saved || error is VaultOperationCommittedException ? t.Get("Vault.TheServerSavedTheChangeSyncAgain")
                    : error is VaultInputException ? t.Get("Vault.CheckTheInputOrSyncAndTryAgain")
                    : t.Get("Vault.VaultOperationFailed"),
                    InfoBarSeverity.Error);
            }
            finally { _vaultOperationPending = false; settled?.Invoke(); setVaultBusy(false); RefreshVault(); }
        }

        UseEffect(() =>
        {
            if (session is null || !unlocked || !preferences.AutomaticSync) return () => { };
            var interval = TimeSpan.FromMinutes(15);
            var timer = DispatcherQueue.GetForCurrentThread().CreateTimer();
            timer.Interval = TimeSpan.FromMinutes(1);
            timer.Tick += (_, _) =>
            {
                var now = DateTimeOffset.UtcNow;
                if (now - session.LastSynced >= interval && now - _lastAutoSyncAttempt >= interval) SyncVault(SyncTrigger.Periodic);
            };
            timer.Start();
            return timer.Stop;
        }, session, unlocked, preferences.AutomaticSync);

        UseEffect(() =>
        {
            if (window is null || session is null || account is null || !unlocked) return () => { };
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
                    timer.Start();
                }
            }

            void NetworkChanged(object sender) => dispatcher.TryEnqueue(() =>
            {
                if (IsCurrent()) ObserveNetwork(HasUsableNetwork(account.Server));
            });

            timer.Tick += (_, _) =>
            {
                if (!IsCurrent() || pendingSince is not { } previousSync) return;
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
            NetworkInformation.NetworkStatusChanged += NetworkChanged;
            return () =>
            {
                subscribed = false;
                NetworkInformation.NetworkStatusChanged -= NetworkChanged;
                timer.Stop();
            };
        }, window, session, unlocked);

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
            SaveUnlockOptions(account.Id, profile => profile with { WindowsHelloEnabled = false });
            RefreshVault();
        }

        async void VerifyPin(bool enroll)
        {
            if (session is null || window is null || account is null || vaultBusy || _browserPromptOpen) return;
            if (enroll && !session.IsUnlocked) return;
            var cached = _unlockKeys.GetValueOrDefault(session.AccountId);
            if (!enroll && (cached is null || account.ProtectedPinVerifier is null)) return;

            var epoch = _securityEpoch;
            setVaultBusy(true);
            byte[]? key = null;
            try
            {
                var pin = await PinUnlock.PromptAsync(window.NativeWindow, t, enroll, _activity.Mark);
                if (pin is null || epoch != _securityEpoch) return;
                if (enroll)
                {
                    var verifier = await PinUnlock.CreateVerifierAsync(pin);
                    if (epoch != _securityEpoch || !session.IsUnlocked) return;
                    if (!ProtectUnlockKey(session)) throw new CryptographicException();
                    _failedPins.Remove(account.Id);
                    if (SaveUnlockOptions(account.Id, profile => profile with { ProtectedPinVerifier = verifier }))
                        Notify(t.Get("Vault.PINUnlockEnabled"), InfoBarSeverity.Success);
                }
                else
                {
                    key = await cached!.OpenWithPinAsync(account.ProtectedPinVerifier!, pin);
                    if (epoch != _securityEpoch) return;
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

        void ChangeStartup(bool enabled)
        {
            if (!IsCurrentUnlockedView()) return;
            var result = StartupRegistration.Set(enabled);
            setStartup(result);
            Notify(result switch
            {
                StartupState.On => t.Get("Vault.BytewardenWillStartWhenYouSignInToWindows"),
                StartupState.Off => t.Get("Vault.StartupAtWindowsSignInIsOff"),
                StartupState.OtherInstallation => t.Get("Vault.StartupRegistrationConflict"),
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
            if (!CanChangeSecurity()) return;
            var result = BrowserBridge.Set(enabled, replaceExisting);
            _browserRegistrations = BrowserBridge.Read();
            renderBrowserRegistrations(_browserRegistrations);
            if (result == BrowserRegistration.Unavailable)
                Notify(t.Get("Vault.CouldNotUpdateBrowserIntegration"), InfoBarSeverity.Error);
            else if (enabled && result == BrowserRegistration.Conflict)
                Notify(t.Get("Vault.BrowserHostConflict"), InfoBarSeverity.Error);
            else if (enabled && result == BrowserRegistration.On)
                Notify(t.Get("Vault.BrowserHostRegistered"), InfoBarSeverity.Success);
        }

        void HideToTray()
        {
            window?.SavePlacement();
            window?.Hide();
        }

        void Exit() => _ = ShutdownAsync(restart: false);

        async Task ShutdownAsync(bool restart)
        {
            if (_exitRequested || window is null || restart && (busyNow.Current || _vaultOperationPending)) return;
            _exitRequested = true;
            await LockVaultAsync();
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

        async void ExpireSession()
        {
            if (_exitRequested || !_sessions.Values.Any(value => value.IsUnlocked)) return;
            Lock();
            var text = new UiText(_preferences.Language);
            var signOut = _preferences.SessionTimeoutAction == TimeoutAction.SignOut;
            if (signOut)
            {
                foreach (var active in _sessions.Values) active.Dispose();
                _sessions.Clear();
                foreach (var key in _unlockKeys.Values) key.Dispose();
                _unlockKeys.Clear();
                _failedPins.Clear();
                RefreshVault();
                var cleaned = true;
                foreach (var profile in _preferences.Accounts) cleaned &= await ClearCache(profile);
                if (!cleaned) return;
            }
            Notify(signOut ? text.Get("Vault.SessionTimedOutSignedOut")
                : text.Get("Vault.SessionTimedOutVaultLocked"));
        }

        UseEffect(() =>
        {
            if (window is null) return () => { };
            var signals = new WindowSignals(window.NativeWindow);
            _signals = signals;
            if (!signals.TrySetScreenCaptureAllowed(_preferences.AllowScreenCapture))
            {
                setCapturePolicy((true, capturePolicy.Revision));
                Notify(t.Get("Settings.ScreenCaptureSettingFailed"),
                    InfoBarSeverity.Error);
            }
            signals.HotkeyPressed += Lock;
            signals.DeviceTimeout += trigger => { if (trigger == _preferences.SessionTimeoutMinutes) ExpireSession(); };
            if (!signals.SetShortcut(_preferences.QuickLockShortcut))
                Notify(t.Get("Vault.TheSavedQuickLockShortcutIsUnavailable"),
                    InfoBarSeverity.Error);
            var timer = window.NativeWindow.DispatcherQueue.CreateTimer();
            timer.Interval = TimeSpan.FromSeconds(1);
            timer.Tick += (_, _) =>
            {
                var minutes = _preferences.SessionTimeoutMinutes;
                if (minutes == Preferences.CustomTimeout) minutes = _preferences.CustomTimeoutMinutes;
                if ((minutes > 0 && _activity.HasElapsed(TimeSpan.FromMinutes(minutes))) ||
                    (minutes == Preferences.WhenSystemIdle && WindowSignals.SystemIdle(TimeSpan.FromMinutes(5))))
                    ExpireSession();
            };
            timer.Start();
            return () => { timer.Stop(); _activity.Dispose(); signals.Dispose(); _signals = null; };
        }, window ?? (object)"no-window");

        UseEffect(() =>
        {
            if (window is null || visiblePage != Settings) return () => { };
            var nativeWindow = window.NativeWindow;
            void RefreshBrowserRegistrations()
            {
                var registrations = BrowserBridge.Read();
                if (registrations == _browserRegistrations) return;
                _browserRegistrations = registrations;
                renderBrowserRegistrations(registrations);
            }
            void OnActivated(object sender, WindowActivatedEventArgs args)
            {
                if (args.WindowActivationState != WindowActivationState.Deactivated) RefreshBrowserRegistrations();
            }
            nativeWindow.Activated += OnActivated;
            RefreshBrowserRegistrations();
            return () => nativeWindow.Activated -= OnActivated;
        }, window ?? (object)"no-window", visiblePage == Settings);

        Action ListenBrowser(BrowserFamily family)
        {
            if (window is null || _browserRegistrations[family] != BrowserRegistration.On) return () => { };
            var dispatcher = window.NativeWindow.DispatcherQueue;
            var lifetime = new CancellationTokenSource();
            var version = typeof(VaultWindow).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            Task<int> Status(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => Task.FromResult(BrowserStatus(family, user)), cancellation);
            Task<bool> Authenticate(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => AuthenticateBrowserAsync(family, user, cancellation), cancellation);
            Task<bool> AuthenticateActive(CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => _preferences.ActiveAccountId is { } id && _sessions.TryGetValue(id, out var active)
                    ? AuthenticateBrowserAsync(family, active.UserId, cancellation) : Task.FromResult(false), cancellation);
            Task<byte[]?> Unlock(Guid user, CancellationToken cancellation) => DispatchAsync(dispatcher,
                () => UnlockBrowserAsync(family, user, cancellation), cancellation);
            var listener = BrowserBridge.ListenAsync(family, () => new BrowserUnlockConnection(
                new BrowserUnlockProtocol(Status, Authenticate, Unlock),
                new BrowserSdkProtocol(Status, AuthenticateActive, Unlock, version)), lifetime.Token);
            return () =>
            {
                lifetime.Cancel();
                _ = listener.ContinueWith(_ => lifetime.Dispose(), TaskScheduler.Default);
            };
        }
        UseEffect(() => ListenBrowser(BrowserFamily.Chromium), window ?? (object)"no-window", _browserRegistrations.Chromium);
        UseEffect(() => ListenBrowser(BrowserFamily.Firefox), window ?? (object)"no-window", _browserRegistrations.Firefox);

        UseEffect(() =>
        {
            if (window is not null) window.NativeWindow.SystemBackdrop = preferences.CreateBackdrop();
        }, window ?? (object)"no-window", preferences.Material);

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

        UseEffect(() =>
        {
            if (window is null) return () => { };
            var trayMenu = new TrayContextMenu();
            var dispatcher = window.NativeWindow.DispatcherQueue;

            void OpenWindow()
            {
                if (_exitRequested) return;
                window.Show();
                if (window.AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } presenter)
                    presenter.Restore();
                window.Activate();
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
            if (folder is not null) setFolderDialog(new(session!.AccountId, folder, folder.Name));
        }

        void DeleteFolder(Guid id)
        {
            if (!CanWriteFolder()) return;
            var tag = FolderPrefix + id.ToString("N");
            WriteVault(value => value.DeleteFolderAsync(id, CancellationToken.None), t.Get("Vault.FolderDeleted"),
                () =>
                {
                    if (page == tag) Navigate(Vault);
                    var collapsed = _preferences.CollapsedSidebarGroups;
                    if (collapsed.Contains(tag))
                        SavePreferences(_preferences with { CollapsedSidebarGroups = collapsed.Where(key => key != tag).ToArray() });
                });
        }

        Element content = visiblePage switch
        {
            Settings => SettingsPage(t, preferences, next =>
            {
                if (IsCurrentUnlockedView()) SavePreferences(next);
            }, startup, ChangeStartup,
                _browserRegistrations, enabled => ChangeBrowserIntegration(enabled),
                () =>
                {
                    if (CanChangeSecurity()) setBrowserSwitch(_securityEpoch);
                }, new SecuritySettings(helloEnabled, pinEnabled,
                    !vaultBusy, unlocked, _vaultRevision, ChangeHello, ChangePin, ChangeShortcut, SaveSecurityPreferences,
                    capturePolicy.Failed, capturePolicy.Revision, ChangeScreenCapture), account!, change =>
                {
                    if (!IsCurrentUnlockedView()) return;
                    SavePreferences(_preferences with
                    {
                        Accounts = _preferences.Accounts.Select(profile => profile.Id == session!.AccountId ? change(profile) : profile).ToArray(),
                    });
                }),
            Login => new ComponentElement(typeof(LoginPage), new LoginProps(t, loginAccount, preferences.RememberedEmail,
                SignIn, () => Navigate(HasUnlockedActiveAccount() ? Accounts : Vault), Notify))
                .WithKey(loginAccount?.Id.ToString() ?? "new-account"),
            Accounts => AccountsPage(t, preferences, () => OpenLogin(null), SelectAccount, RemoveAccount, EditProfile, Notify),
            Generator => new ComponentElement(typeof(GeneratorPage),
                new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session!, IsCurrentUnlockedView,
                    AliasSettings: _aliasSettings, OptionsStore: _generatorOptions))
                .WithKey(session!.AccountId.ToString("N")),
            Send or Import when unlocked && session!.IsOffline => CenteredPage(Surface(VStack(16,
                Tile("\uE753", 40), Title(t.Get("Vault.OfflineMode")),
                Description(t.Get("Vault.OperationNeedsConnection")),
                IconButton(t.Get("Vault.ReconnectAndSync"), "\uE895", () => SyncVault()).IsEnabled(!vaultBusy))).MaxWidth(440)),
            Send when session?.IsUnlocked == true => new ComponentElement(typeof(SendPage),
                new SendProps(t, session, CopyField, Notify, preferences.Theme)).WithKey(session.AccountId.ToString("N")),
            Import or Export when unlocked => new ComponentElement(typeof(TransferPage),
                new TransferProps(t, session!, visiblePage == Export, Notify, RefreshVault, vault!))
                .WithKey($"{session!.AccountId:N}:{visiblePage}"),
            VerificationCodes when vault is not null => CodesPage(t, session!, account!, vault, CopyField, id =>
            {
                Navigate(vault.Items.Any(item => item.Id == id && item.IsArchived) ? Archive : Vault);
                setOpenItem(id);
            }),
            _ when vault is not null => new ComponentElement(typeof(UnlockedVault),
                new VaultProps(t, session!, vault, account!, visiblePage, vaultBusy, syncing, Lock, () => SyncVault(), CopyPassword, CopyField,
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
                    EditFolder,
                    (change, completed, settled) => WriteVault(value => change.Item.OrganizationId is null
                        ? value.MoveItemToOrganizationAsync(change.Item.Id, change.Item.Modified, change.Organization, change.Collections, CancellationToken.None)
                        : value.UpdateItemCollectionsAsync(change.Item.Id, change.Item.Modified, change.Collections, CancellationToken.None),
                        change.Item.OrganizationId is null ? t.Get("Vault.MovedToOrganization")
                            : t.Get("Vault.CollectionsUpdated"), completed, settled, synchronize: false),
                    Notify, openItem, sort, setSort,
                    new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session!, IsCurrentUnlockedView,
                        AliasSettings: _aliasSettings, OptionsStore: _generatorOptions),
                    preferences.Material, preferences.VaultPaneWidth,
                    width => SavePreferences(_preferences with { VaultPaneWidth = width })))
                .WithKey($"{session!.AccountId:N}:{visiblePage}"),
            _ when account is not null && _cache.Exists(account) => new ComponentElement(typeof(CacheUnlockPage),
                new CacheUnlockProps(t, account, UnlockCached, () => OpenLogin(account), vaultBusy,
                    quickUnlockAvailable && helloEnabled ? () => VerifyHello(false) : null,
                    quickUnlockAvailable && pinEnabled ? () => VerifyPin(false) : null)).WithKey("unlock:" + account.Id),
            _ => VaultPage(t, account, () => OpenLogin(account), quickUnlockAvailable && helloEnabled
                ? () => VerifyHello(false) : null, quickUnlockAvailable && pinEnabled ? () => VerifyPin(false) : null, vaultBusy),
        };

        var animated = Border(content).WithKey(visiblePage).Set(control =>
        {
            if (control.Transitions is null or { Count: 0 })
                control.Transitions = new TransitionCollection { new EntranceThemeTransition { FromVerticalOffset = 10 } };
        });
        var invokingFolder = UseRef<NavigationViewItem?>(null);
        UseEffect(() =>
        {
            if (navigationRef.Current is not { } control) return () => { };

            void OnItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
            {
                var item = args.InvokedItemContainer;
                var tag = item?.Tag as string;
                if (sender.IsPaneOpen && tag?.StartsWith(FolderPrefix, StringComparison.Ordinal) == true
                    && item is NavigationViewItem { MenuItems.Count: > 0 } folder)
                {
                    invokingFolder.Current = folder;
                    SidebarGroupMotion.PreserveExpansionOnInvoke(folder, () => invokingFolder.Current = null);
                }
                Navigate(tag);
            }

            control.ItemInvoked += OnItemInvoked;
            return () => control.ItemInvoked -= OnItemInvoked;
        }, page);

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

        var sidebarItems = UseMemo(() => vault is not null ? VaultNavigation(t, vault, hasCodes, preferences) : LockedNavigation(t),
            vault ?? (object)"locked", hasCodes, t.Culture, preferences.HiddenSidebarItems);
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
        }, sidebarItems, footerItems, preferences.CollapsedSidebarGroups);
        var navigation = NavigationView(sidebarItems, animated)
            .PaneDisplayMode(NavigationViewPaneDisplayMode.Left)
            .CompactPaneLength(48).OpenPaneLength(232)
            .PaneToggleButtonVisible(false)
            .TitleBarAutoPadding(false).AlwaysShowHeader(false).BackButtonVisible(false)
            .PaneFooter(SidebarBoundary())
            .FooterMenuItems(footerItems)
            .IsPaneOpen(preferences.PaneOpen, open => SavePreferences(_preferences with { PaneOpen = open }))
            .ItemExpanding(tag => SaveSidebarExpansion(tag, expanded: true))
            .ItemCollapsed(tag => SaveSidebarExpansion(tag, expanded: false))
            .Ref(navigationRef);
        var selectedTag = visiblePage == Login ? (unlocked ? Accounts : Vault) : visiblePage;
        navigation = navigation with { IsSettingsVisible = false, SelectedTag = selectedTag };

        void ChangeZoom(int percent)
        {
            if (!IsCurrentUnlockedView()) return;
            var next = Math.Clamp(percent, Preferences.ZoomOptions[0], Preferences.ZoomOptions[^1]);
            if (next != _preferences.ZoomPercent) SavePreferences(_preferences with { ZoomPercent = next });
        }

        var workspace = Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
            navigation.Grid(row: 0, column: 0),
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
            Header(t, account, preferences.Accounts, () => OpenLogin(null), unlocked ? () => Navigate(Accounts) : null, SelectAccount,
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
        return shell.Background(Theme.Ref(preferences.Material == Material.Solid
            ? "SolidBackgroundFillColorBaseBrush" : "SubtleFillColorTransparentBrush"));
    }

    private static Element Header(UiText t, AccountProfile? account, AccountProfile[] profiles,
        Action login, Action? manage, Action<Guid> select, Action togglePane,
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
                    manage is null ? null : IconButton(t.Get("Accounts.ManageAction"), "\uE713", () => CloseThen(manage)).SubtleButton()).Width(265))
                with { Placement = FlyoutPlacementMode.BottomEdgeAlignedRight };
        }

        return TitleBar("Bytewarden").Icon(Logo).Tall().AutoRefreshDragRegions()
            .PaneToggleButtonVisible(true).PaneToggleRequested(togglePane)
            .Set(control =>
            {
                control.Resources["TitleBarMinDragRegionWidth"] = 4d;
                control.Resources["TitleBarIconMaxWidth"] = 24d;
                control.Resources["TitleBarIconMaxHeight"] = 24d;
            })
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
