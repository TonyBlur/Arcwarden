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
    private const string PasswordHealth = "password-health";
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
    private readonly HashSet<Guid> _accountCleanups = [];
    private readonly Dictionary<Guid, SessionUnlockKey> _unlockKeys = [];
    private readonly Dictionary<Guid, int> _failedPins = [];
    private readonly Dictionary<(Guid Account, string Page), PageScrollPosition> _pageScrollPositions = [];
    private readonly VaultBrowseState _vaultBrowse = new();
    private readonly HashSet<string> _expandedSettingsSections = [];
    private readonly SidebarDrag _sidebarDrag = new();
    private readonly SessionActivity _activity = new();
    private readonly GeneratorHistory _generatorHistory = new();
    private readonly AuxWindowHub _auxWindows = new();

    private Preferences _preferences;
    private bool _exitRequested;
    private int _securityEpoch;
    private int _vaultRevision;
    private long _notificationId;
    private readonly VaultOperations _vaultOperations = new();
    private CancellationTokenSource? _trayReclaim;

    internal VaultWindow(Preferences preferences) => _preferences = preferences;

    private sealed record Notice(long Id, string Message, InfoBarSeverity Severity);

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
        _activity.ActiveAccountId = preferences.ActiveAccountId;
        var (startup, setStartup) = UseState(StartupState.Unavailable);
        var startupUpdating = UseRef(false);
        var startupRevision = UseRef(0);
        var (_, renderBrowserRegistrations) = UseState(_browserRegistrations);
        var (browserToggleRevision, setBrowserToggleRevision) = UseState(0);
        var (browserLockSyncChecking, setBrowserLockSyncChecking) = UseState(false);
        var (browserLockSyncRevision, setBrowserLockSyncRevision) = UseState(0);
        var (browserLockSyncConnected, setBrowserLockSyncConnected) = UseState(_sharedUnlock?.HasActivePeers == true);
        var browserLockSyncCts = UseRef<CancellationTokenSource?>(null);
        UseEffect(() => () =>
        {
            browserLockSyncCts.Current?.Cancel();
            browserLockSyncCts.Current?.Dispose();
            browserLockSyncCts.Current = null;
        }, []);
        var (updateChecking, setUpdateChecking) = UseState(false);
        var (updateResult, setUpdateResult) = UseState<UpdateCheckResult?>(null);
        var updateCheckCts = UseRef<CancellationTokenSource?>(null);
        UseEffect(() => () =>
        {
            updateCheckCts.Current?.Cancel();
            updateCheckCts.Current?.Dispose();
            updateCheckCts.Current = null;
        }, []);
        var (sshAgentUnavailable, setSshAgentUnavailable) = UseState(false);
        var (sshApproval, setSshApproval) = UseState<SshApproval?>(null);
        var (page, setPage) = UseState(Vault);
        var (trayViewReleased, setTrayViewReleased) = UseState(false);
        var workspaceReleased = UseRef(false);
        workspaceReleased.Current = trayViewReleased;
        var showWorkspaceRequested = UseRef(!Program.PasskeyActivation);
        var canReleaseView = UseRef(false);
        var retainVaultView = UseRef<Func<bool>?>(null);
        var deviceBackPage = UseRef(Settings);
        var (openItem, setOpenItem) = UseState<OpenItemRequest?>(null);
        var routedShortcut = UseRef<(VaultSession Session, int Epoch, VaultShortcut Command)?>(null);
        var (startRegistration, setStartRegistration) = UseState(false);
        var (loginAccount, setLoginAccount) = UseState<AccountProfile?>(null);
        var (notice, setNotice) = UseState<Notice?>(null);
        var (vaultRevision, renderVault) = UseState(0);
        var (authenticationBusy, setVaultBusy) = UseState(false);
        var (_, renderOperationStatus) = UseState(VaultOperationStatus.Idle);
        var vaultBusy = authenticationBusy || _vaultOperations.IsWriting;
        var busyNow = UseRef(false);
        busyNow.Current = vaultBusy;
        var syncing = _vaultOperations.IsSyncing;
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
        var (shortcutsDialogOpen, setShortcutsDialogOpen) = UseState(false);
        var (minimalPane, setMinimalPane) = UseState(false);
        var (minimalPaneOpen, setMinimalPaneOpen) = UseState(false);
        var latestMinimalPane = UseRef(false);
        var restoreSizeBeforeCompact = UseRef<Windows.Graphics.SizeInt32?>(null);
        var (browserSwitch, setBrowserSwitch) = UseState<int?>(null);
        var (accountFingerprint, setAccountFingerprint) = UseState<(VaultSession Session, int Epoch, string Phrase)?>(null);
        var (folderDialog, setFolderDialog) = UseState<FolderDialogState?>(null);
        var (newCollection, setNewCollection) = UseState<NewCollectionState?>(null);
        var (deleteCollection, setDeleteCollection) = UseState<DeleteCollectionState?>(null);
        var (editCollection, setEditCollection) = UseState<EditCollectionState?>(null);
        var (collectionAccess, setCollectionAccess) = UseState<CollectionAccessState?>(null);
        var (passwordChangeSession, setPasswordChangeSession) = UseState<VaultSession?>(null);
        var (passkeySession, setPasskeySession) = UseState<VaultSession?>(null);
        var (capturePolicy, setCapturePolicy) = UseState((Failed: false, Revision: 0));
        var systemDark = UseIsDarkTheme();
        var t = new UiText(preferences.Language);
        var account = preferences.Accounts.FirstOrDefault(profile => profile.Id == preferences.ActiveAccountId);
        var session = account is null ? null : _sessions.GetValueOrDefault(account.Id);
        var helloEnabled = account?.WindowsHelloEnabled == true;
        var helloRestartEnabled = helloEnabled && account?.UnlockWithHelloOnRestart == true
            && RestartHelloUnlock.HasKey(AppStorage.DirectoryPath, account);
        var securityPolicy = session?.SecurityPolicy ?? default;
        var timeoutPolicy = TimeoutPolicyFor(session);
        var pinEnabled = securityPolicy.AllowsConfiguredPin && !string.IsNullOrEmpty(account?.ProtectedPinVerifier);
        var quickUnlockAvailable = session is not null && _unlockKeys.ContainsKey(session.AccountId);
        var unlocked = session?.IsUnlocked == true;
        Volatile.Write(ref _sitePasskeySession, session);
        var accountStatuses = UseMemo(() => preferences.Accounts.ToDictionary(profile => profile.Id, AccountStatus),
            preferences.Accounts, vaultRevision);
        var accountTimeout = timeoutPolicy.Apply(preferences.TimeoutFor(account));
        var canUnlockLive = session?.HasMasterPassword == true;
        var canUnlockPasskey = UseMemo(() => !unlocked && session?.HasPasskeyUnlock == true && WindowsWebAuthn.SupportsPrf,
            session ?? (object)"no-session", unlocked, session?.Revision ?? 0);
        var canUnlockWithPassword = !unlocked && (canUnlockLive
            || account is { RequireOnlineSignIn: false } && !accountTimeout.SignsOut && _cache.Exists(account));
        var canUnlockHelloRestart = !unlocked && !canUnlockLive && helloRestartEnabled
            && account is { RequireOnlineSignIn: false } && !accountTimeout.SignsOut && _cache.Exists(account);
        var vault = UseMemo(() =>
            {
                if (!unlocked || trayViewReleased) return null;
                var items = session!.ReadItemsForDisplay();
                if (items.Items.Count >= 500) TrayMemory.ScheduleIdleReclaim();
                return items;
            },
            session ?? (object)"no-session", unlocked, trayViewReleased, session?.Revision ?? 0, CultureInfo.CurrentCulture);
        var sharedFolderTrees = UseMemo(() => vault is null ? [] : VaultSharedFolders.Build(vault,
            StringComparer.Create(t.Culture, ignoreCase: true)), vault?.Collections ?? (object)"no-collections",
            vault?.Organizations ?? (object)"no-organizations", t.Culture);
        UseEffect(() =>
        {
            if (sshApproval is not null && (!unlocked || sshApproval.Epoch != _securityEpoch))
                sshApproval.Result.TrySetResult(null);
        }, sshApproval, unlocked, _securityEpoch);
        var canShowCollectionEditor = editCollection is { } editedFolder && unlocked && editedFolder.AccountId == session!.AccountId
            && vault is not null && VaultSharedFolders.FindVisible(vault, editedFolder.Folder.Id) is { CanEdit: true } editable
            && editable.Name == editedFolder.Folder.Name;
        UseEffect(() =>
        {
            if (editCollection is not null && !canShowCollectionEditor) setEditCollection(null);
        }, editCollection, canShowCollectionEditor);
        var canShowCollectionAccess = collectionAccess is { } accessFolder && unlocked && accessFolder.AccountId == session!.AccountId
            && vault is not null && accessFolder.Folders.All(folder =>
                VaultSharedFolders.FindVisible(vault, folder.Id) is { CanEdit: true } withAccess
                && withAccess.OrganizationId == folder.OrganizationId && withAccess.Name == folder.Name);
        UseEffect(() =>
        {
            if (collectionAccess is not null && !canShowCollectionAccess) setCollectionAccess(null);
        }, collectionAccess, canShowCollectionAccess);
        var hasCodes = vault?.Items.Any(item => item.HasTotp && !item.IsDeleted) == true;
        var pinScope = UseMemo(() => account is not null && session is not null
            ? VaultSharedFolderPins.ScopeKey(account, session.UserId) : null, account, session ?? (object)"no-session");
        Guid[] pinnedSharedFolders = pinScope is null ? [] : preferences.PinnedSharedFolders.GetValueOrDefault(pinScope) ?? [];
        var availablePage = CanOpenPage(page, unlocked) && (page != VerificationCodes || hasCodes) ? page : Vault;
        var visiblePage = ResolveVaultPage(availablePage, vault, pinnedSharedFolders, out var contentPage);
        var renderSecurityEpoch = _securityEpoch;
        var trayMenuRef = UseRef<TrayContextMenu?>(null);
        canReleaseView.Current = (visiblePage is Vault or Accounts or Settings or VerificationCodes or PasswordHealth
            or FolderGroup or SharedFoldersPageRoute or Generator
            || visiblePage.StartsWith("vault:", StringComparison.Ordinal))
            && folderDialog is null && newCollection is null && deleteCollection is null && editCollection is null && collectionAccess is null
            && browserSwitch is null && accountFingerprint is null && passwordChangeSession is null && passkeySession is null
            && !confirmReload && !shortcutsDialogOpen;

        bool HasUnlockedActiveAccount() => !_exitRequested && _preferences.ActiveAccountId is { } active
            && _sessions.GetValueOrDefault(active)?.IsUnlocked == true;

        bool IsCurrentUnlockedView() => renderSecurityEpoch == _securityEpoch && HasUnlockedActiveAccount()
            && session?.AccountId == _preferences.ActiveAccountId;

        static bool CanOpenPage(string target, bool isUnlocked) => isUnlocked || target is Vault or Login;
        var trayStatusText = unlocked
            ? (session?.PendingChangeCount is > 0 and var pendingCount
                ? $"Arcwarden · {t.Format(session.IsOffline ? "Vault.OfflinePendingSync" : "Vault.PendingSyncCount", pendingCount)}"
                : t.Get("Vault.ArcwardenVaultUnlocked"))
            : t.Get("Vault.ArcwardenVaultLocked");
        var trayTooltip = account is not null ? $"{trayStatusText}\n{ProfileName(account)}" : trayStatusText;
        if (trayTooltip.Length > 120) trayTooltip = trayTooltip[..119] + "…";
        var tray = UseTrayIcon(new TrayIconSpec(unlocked ? TrayIcon : LockedTrayIcon,
            trayTooltip, WindowKey.Of("arcwarden-tray"), IsVisible: !preferences.HideTrayIcon));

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
            var paletteEnabledChanged = next.CommandPaletteEnabled != _preferences.CommandPaletteEnabled;
            var paletteShortcutConflict = false;
            if (paletteEnabledChanged)
            {
                if (!next.CommandPaletteEnabled)
                {
                    _auxWindows.ClosePaletteWindow();
                    _ = _signals?.SetCommandPaletteShortcut(null);
                }
                else if (next.EffectiveCommandPaletteShortcut is { } desiredPalette
                    && _signals is not null && !_signals.SetCommandPaletteShortcut(desiredPalette))
                {
                    next = next with { CommandPaletteShortcut = null, CommandPaletteShortcutDisabled = true };
                    paletteShortcutConflict = true;
                }
            }
            _preferences = next;
            _activity.ActiveAccountId = next.ActiveAccountId;
            renderPreferences(next);
            var text = new UiText(next.Language);
            var saved = next.TrySave();
            if (!saved) Notify(text.Get("Vault.ChangeAppliedCouldNotSaveItToThisDevice"), InfoBarSeverity.Error);
            else if (paletteShortcutConflict) Notify(text.Format("Shortcuts.AutoDisabledOnConflict", text.Get("Settings.CommandPaletteShortcut")), InfoBarSeverity.Warning);
            else if (!preserveNotice) Notify("");
            return saved;
        }

        void SavePreferences(Preferences next) => PersistPreferences(next);

        bool CanChangeSecurity() => IsCurrentUnlockedView() && !vaultBusy && !_vaultOperations.IsPending;

        void SaveSessionTimeout(Func<SessionTimeoutSettings, SessionTimeoutSettings> change)
        {
            if (account is null || !CanChangeSecurity()) return;
            var currentAccount = account;
            var policy = TimeoutPolicyFor(_sessions.GetValueOrDefault(currentAccount.Id));
            var updatedTimeout = policy.Apply(change(policy.Apply(_preferences.TimeoutFor(currentAccount))).Normalize());
            SaveUnlockOptions(currentAccount.Id, profile => profile with
            {
                SessionTimeout = updatedTimeout,
                UnlockWithHelloOnRestart = updatedTimeout.SignsOut ? false : profile.UnlockWithHelloOnRestart,
            });
            if (updatedTimeout.SignsOut && currentAccount.UnlockWithHelloOnRestart)
                CrashGuard.Run("VaultWindow.ClearRestartHelloOnTimeout",
                    () => RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, currentAccount));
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
            routedShortcut.Current = null;
            setOpenItem(null);
            setPage(nextPage);
            Notify("");
        }

        var shortcutsNeedNavigation = contentPage is Settings or Accounts or DeviceRequests or Generator or Send
            or Import or Export or VerificationCodes or PasswordHealth or FolderGroup or SharedFoldersPageRoute;
        var canRouteVaultShortcut = unlocked && shortcutsNeedNavigation;

        void RouteVaultShortcut(VaultShortcut command)
        {
            if (!canRouteVaultShortcut || !IsCurrentUnlockedView() || session is null) return;
            if (command == VaultShortcut.NewLogin && (busyNow.Current
                || !(session.CanWriteLegacyActions || session.CanCreatePersonalBlobItems || vault?.Collections.Any(folder => folder.CanAddItems) == true))) return;

            routedShortcut.Current = (session, _securityEpoch, command);
            setOpenItem(null);
            setPage(Vault);
            Notify("");
        }

        VaultShortcut? TakeVaultShortcut()
        {
            if (contentPage != Vault || routedShortcut.Current is not { } request) return null;
            routedShortcut.Current = null;
            return request.Epoch == _securityEpoch && ReferenceEquals(request.Session, session)
                && IsCurrentUnlockedView() ? request.Command : null;
        }

        void OpenLogin(AccountProfile? profile, bool create = false)
        {
            if (profile is not null && _accountCleanups.Contains(profile.Id)) return;
            setLoginAccount(profile);
            setStartRegistration(create);
            Navigate(Login);
        }

        async Task UnlockWithPassword(string password, CancellationToken cancellation)
        {
            if (account is null || account.RequireOnlineSignIn || busyNow.Current || vaultBusy || _accountCleanups.Contains(account.Id)) return;
            var epoch = _securityEpoch;
            busyNow.Current = true;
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
                _ = ResetActiveVaultViewAsync();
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
            finally
            {
                restored?.Dispose();
                busyNow.Current = _vaultOperations.IsWriting;
                if (!_exitRequested) setVaultBusy(false);
            }
        }

        async Task UnlockWithPasskey(CancellationToken cancellation)
        {
            if (account is null || session is null || window is null || busyNow.Current || vaultBusy || _browserPromptOpen
                || renderSecurityEpoch != _securityEpoch || session.BeginPasskeyUnlock() is not { } attempt) return;
            var epoch = _securityEpoch;
            busyNow.Current = true;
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
            finally
            {
                busyNow.Current = _vaultOperations.IsWriting;
                if (!_exitRequested) setVaultBusy(false);
            }
        }

        void RememberAccountUserId(AccountProfile profile, VaultSession current)
        {
            if (profile.UserId == current.UserId || current.UserId == Guid.Empty) return;
            SaveUnlockOptions(profile.Id, item => item with { UserId = current.UserId });
        }

        void CompleteLocalUnlock(AccountProfile profile, VaultSession current, bool notifyBrowser = true)
        {
            RememberAccountUserId(profile, current);
            DropUnlockKey(profile.Id);
            _failedPins.Remove(profile.Id);
            if (profile.WindowsHelloEnabled
                || current.SecurityPolicy.AllowsConfiguredPin && !string.IsNullOrEmpty(profile.ProtectedPinVerifier))
                ProtectUnlockKey(current);
            _activity.MarkAccount(profile.Id);
            _activity.Mark();
            if (_preferences.ActiveAccountId == profile.Id) setPage(Vault);
            RefreshVault();
            if (notifyBrowser) NotifyBrowserUnlock(current.UserId);
        }

        void LockAccountFromBrowser(Guid accountId)
        {
            if (_exitRequested || !_sessions.TryGetValue(accountId, out var target) || !target.IsUnlocked) return;
            target.Lock();
            _activity.Forget(accountId);
            if (_preferences.ActiveAccountId == accountId)
            {
                _ = ResetActiveVaultViewAsync();
                setPage(Vault);
            }
            RefreshVault();
        }

        async Task<bool> UnlockAccountFromBrowserAsync(Guid accountId, byte[] userKey, CancellationToken cancellation)
        {
            if (_exitRequested || _accountCleanups.Contains(accountId)) return false;
            var profile = _preferences.Accounts.FirstOrDefault(item => item.Id == accountId);
            if (profile is null || profile.RequireOnlineSignIn) return false;
            if (_preferences.TimeoutFor(profile).SignsOut) return false;

            if (_sessions.TryGetValue(accountId, out var existing))
            {
                if (existing.IsUnlocked) return true;
                if (!existing.Unlock(userKey)) return false;
                CompleteLocalUnlock(profile, existing, notifyBrowser: false);
                return true;
            }

            if (!_cache.Exists(profile)) return false;
            var epoch = _securityEpoch;
            VaultSession? restored = null;
            try
            {
                restored = await _cache.UnlockWithKeyAsync(_client, profile, userKey, cancellation);
                if (restored is null || _exitRequested || cancellation.IsCancellationRequested) return false;
                var effective = TimeoutPolicyFor(restored).Apply(_preferences.TimeoutFor(profile));
                if (effective.SignsOut) return false;
                if (_sessions.TryGetValue(accountId, out var raced))
                {
                    if (raced.IsUnlocked) return true;
                    raced.Dispose();
                    _sessions.Remove(accountId);
                }
                if (_preferences.ActiveAccountId == accountId && epoch == _securityEpoch)
                    _ = ResetActiveVaultViewAsync();
                else if (_preferences.ActiveAccountId != accountId)
                    restored.DeactivateView();
                _sessions.Add(accountId, restored);
                CompleteLocalUnlock(profile, restored, notifyBrowser: false);
                restored = null;
                return true;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or BitwardenException or CryptographicException or FormatException)
            { return false; }
            finally { restored?.Dispose(); }
        }

        _browserSyncCallbacks = new BrowserSyncCallbacks(LockAccountFromBrowser, UnlockAccountFromBrowserAsync);

        async Task<bool> ClearCache(AccountProfile profile, bool revoked = false)
        {
            if (!_accountCleanups.Add(profile.Id)) return false;
            var cleared = true;
            try
            {
                await Remove(() => revoked ? _cache.RevokeAsync(profile, CancellationToken.None)
                    : _cache.DeleteAsync(profile, CancellationToken.None));
                await Remove(() => _aliasSettings.DeleteAsync(profile, null, CancellationToken.None));
                await Remove(() => _generatorOptions.DeleteAsync(profile));
                await RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, profile);
                if (!cleared && !revoked) Notify(t.Get("Vault.LocalAccountRemovalFailed"), InfoBarSeverity.Error);
                return cleared;
            }
            finally { _accountCleanups.Remove(profile.Id); }

            async Task Remove(Func<Task> action)
            {
                try { await action(); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { cleared = false; }
            }
        }

        UseEffect(() =>
        {
            if (account is null || _exitRequested) return () => { };
            if (!accountTimeout.SignsOut && (!unlocked || session is null || (session.IsOffline && !session.HasLocalCacheChanges))) return () => { };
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
        }, account?.Id ?? Guid.Empty, (object?)session ?? "no-session", unlocked, session?.Revision ?? 0,
            session?.PendingChangeCount ?? 0, accountTimeout.SignsOut);

        UseEffect(() =>
        {
            if (unlockSync.Current.ShouldSync(session, unlocked, session?.IsOffline == true, vaultBusy || _vaultOperations.IsPending))
                SyncVault(SyncTrigger.Unlock);
            return () => { };
        }, session, unlocked, vaultBusy);

        Task ResetActiveVaultViewAsync(bool closing = false)
        {
            _securityEpoch++;
            _auxWindows.CloseAllItemWindows();
            _auxWindows.CloseStandbyPaletteWindow();
            ClearSshAuthorizations();
            sshApproval?.Result.TrySetResult(null);
            setFolderDialog(null);
            setNewCollection(null);
            setDeleteCollection(null);
            setEditCollection(null);
            setCollectionAccess(null);
            setBrowserSwitch(null);
            setAccountFingerprint(null);
            setPasswordChangeSession(null);
            setPasskeySession(null);
            setConfirmReload(false);
            setShortcutsDialogOpen(false);
            setOpenItem(null);
            routedShortcut.Current = null;
            _vaultBrowse.Clear();
            _sidebarDrag.Clear();

            WebsiteIconCache.Clear();
            AccountAvatar.Clear();
            ClearDateFormatCache();
            VaultActionMenu.ReleaseIdleHost((window?.NativeWindow.Content as FrameworkElement)?.XamlRoot);
            deviceLoginNotifications.Current?.Clear();
            _generatorHistory.Clear();
            if (!closing) TrayMemory.ScheduleIdleReclaim(force: true);
            if (window?.NativeWindow.Content is FrameworkElement { XamlRoot: { } root })
            {
                try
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
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException) { }
            }
            Notify("");
            return _clipboard.ClearIfOwnedAsync(closing);
        }

        void Lock()
        {
            if (_preferences.ActiveAccountId is not { } id || !_sessions.TryGetValue(id, out var active)) return;
            var userId = active.UserId;
            active.Lock();
            _activity.Forget(id);
            _ = ResetActiveVaultViewAsync();
            setPage(Vault);
            RefreshVault();
            NotifyBrowserLock(userId);
        }

        void LockAll()
        {
            var lockedUsers = _sessions.Values.Select(active => active.UserId).Distinct().ToArray();
            foreach (var active in _sessions.Values)
            {
                active.Lock();
                _activity.Forget(active.AccountId);
            }
            _ = ResetActiveVaultViewAsync();
            setPage(Vault);
            RefreshVault();
            foreach (var userId in lockedUsers) NotifyBrowserLock(userId);
        }

        void SelectAccount(Guid id)
        {
            if (_exitRequested || _preferences.ActiveAccountId == id || authenticationBusy
                || _vaultOperations.Status == VaultOperationStatus.Writing || !_preferences.Accounts.Any(profile => profile.Id == id))
                return;
            CheckSessionTimeout();
            if (_preferences.ActiveAccountId is { } previous)
                _sessions.GetValueOrDefault(previous)?.DeactivateView();
            _ = ResetActiveVaultViewAsync();
            SavePreferences(_preferences with { ActiveAccountId = id });
            setPage(Vault);
            ActivateAccountView(id);
            RefreshVault();
        }

        void ActivateAccountView(Guid id)
        {
            if (!_sessions.TryGetValue(id, out var next)) return;
            next.ActivateView();
            if (!next.IsUnlocked) return;
            _activity.MarkAccount(id);
            unlockSync.Current.RequestOnActivation(next);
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
            if (existing is not null && _accountCleanups.Contains(existing.Id)) throw new VaultInputException();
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
            if (_preferences.ActiveAccountId is { } previousId && previousId != profile.Id)
                _sessions.GetValueOrDefault(previousId)?.DeactivateView();
            _ = ResetActiveVaultViewAsync();
            if (_sessions.Remove(profile.Id, out var previous)) previous.Dispose();
            DropUnlockKey(profile.Id);
            _failedPins.Remove(profile.Id);
            _sessions.Add(profile.Id, signedIn);
            current = _preferences;
            var currentProfile = current.Accounts.FirstOrDefault(item => item.Id == profile.Id) ?? profile;
            var policy = signedIn.SecurityPolicy;
            var updated = currentProfile with
            {
                UserId = signedIn.UserId,
                MinimumSecurityVersion = Math.Max(currentProfile.MinimumSecurityVersion, signedIn.AccountSecurityVersion),
                SessionTimeout = TimeoutPolicyFor(signedIn).Apply(current.TimeoutFor(currentProfile)),
                ProtectedPinVerifier = policy.BlocksNewPin ? null : currentProfile.ProtectedPinVerifier,
                RequireOnlineSignIn = false,
            };
            if (updated.WindowsHelloEnabled || !string.IsNullOrEmpty(updated.ProtectedPinVerifier))
                ProtectUnlockKey(signedIn);
            _activity.MarkAccount(profile.Id);
            if (deviceLogin is null && authenticated is null) current = current.WithRememberedTwoFactor(tokenKey, protectedTwoFactor);
            var saved = PersistPreferences(current with
            {
                Accounts = existing is null ? [.. current.Accounts, updated]
                    : current.Accounts.Select(item => item.Id == profile.Id ? updated : item).ToArray(),
                ActiveAccountId = profile.Id,
                RememberedEmail = rememberEmail ? email : null,
            });
            _activity.Mark();
            setPage(Vault);
            RefreshVault();
            NotifyBrowserUnlock(signedIn.UserId);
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

        void RemoveAccount(Guid id) => CrashGuard.Run("VaultWindow.RemoveAccount", async () =>
        {
            if (!IsCurrentUnlockedView() || _accountCleanups.Contains(id)) return;
            var current = _preferences;
            if (current.Accounts.FirstOrDefault(profile => profile.Id == id) is not { } removed) return;
            if (current.ActiveAccountId == id) _ = ResetActiveVaultViewAsync();
            if (_sessions.Remove(id, out var sessionToRemove))
            {
                ForgetBrowserUser(sessionToRemove.UserId);
                sessionToRemove.Dispose();
            }
            else if (removed.UserId is { } removedUserId) ForgetBrowserUser(removedUserId);
            _activity.Forget(id);
            foreach (var key in _pageScrollPositions.Keys.Where(key => key.Account == id).ToArray())
                _pageScrollPositions.Remove(key);
            DropUnlockKey(id);
            _failedPins.Remove(id);
            RefreshVault();
            if (!await ClearCache(removed)) { if (!_exitRequested) RefreshVault(); return; }
            if (_exitRequested) return;
            current = _preferences;
            var accounts = current.Accounts.Where(profile => profile.Id != id).ToArray();
            var active = current.ActiveAccountId;
            if (active == id)
            {
                active = accounts.FirstOrDefault()?.Id;
                CheckSessionTimeout();
                if (active is { } next) ActivateAccountView(next);
                setPage(Vault);
            }
            if (PersistPreferences(current with { Accounts = accounts, ActiveAccountId = active }))
                AccountAvatar.Remove(removed.AvatarId);
        });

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

        void DiscardAccountSession(VaultSession expired)
        {
            expired.Dispose();
            _sessions.Remove(expired.AccountId);
            _activity.Forget(expired.AccountId);
            DropUnlockKey(expired.AccountId);
            _failedPins.Remove(expired.AccountId);
        }

        async Task ExpireOperationSession(VaultSession expired)
        {
            if (_exitRequested || !ReferenceEquals(_sessions.GetValueOrDefault(expired.AccountId), expired)) return;
            var profile = expired.CacheAccount;
            var active = _preferences.ActiveAccountId == profile.Id;
            if (active)
            {
                _ = ResetActiveVaultViewAsync();
                setPage(Vault);
            }
            ForgetBrowserUser(expired.UserId);
            DiscardAccountSession(expired);
            var tokenKey = RememberedDevice.StorageKey(profile, _preferences.DeviceId);
            var next = _preferences.WithRememberedTwoFactor(tokenKey, null);
            var saved = PersistPreferences(next with
            {
                Accounts = next.Accounts.Select(item => item.Id == profile.Id
                    ? item with { RequireOnlineSignIn = true, ProtectedPinVerifier = null, UnlockWithHelloOnRestart = false } : item).ToArray(),
            }, preserveNotice: true);
            var epoch = _securityEpoch;
            RefreshVault();

            var cleared = await ClearCache(profile, revoked: true);
            if (!active || epoch != _securityEpoch || _exitRequested || _preferences.ActiveAccountId != profile.Id) return;
            if (!cleared) Notify(t.Get(saved ? "Vault.SessionRevokedCleanupFailed" : "Vault.SessionRevokedStorageFailed"),
                InfoBarSeverity.Error);
            else if (saved) Notify(t.Get("Vault.SessionRevoked"), InfoBarSeverity.Error);
        }

        async Task SignOutAfterPinFailures(AccountProfile profile, VaultSession current)
        {
            _ = ResetActiveVaultViewAsync();
            setPage(Vault);
            ForgetBrowserUser(current.UserId);
            DiscardAccountSession(current);
            // Persist the requirement before deleting cache files so a cleanup failure cannot offer offline unlock.
            var tokenKey = RememberedDevice.StorageKey(profile, _preferences.DeviceId);
            var preferences = _preferences.WithRememberedTwoFactor(tokenKey, null);
            var saved = PersistPreferences(preferences with
            {
                Accounts = preferences.Accounts.Select(item => item.Id == profile.Id
                    ? item with { ProtectedPinVerifier = null, RequireOnlineSignIn = true, UnlockWithHelloOnRestart = false } : item).ToArray(),
            }, preserveNotice: true);
            var epoch = _securityEpoch;
            RefreshVault();
            if (await ClearCache(profile) && saved && epoch == _securityEpoch && !_exitRequested)
                Notify(t.Get("Pin.SignedOutAfterFailedAttempts"), InfoBarSeverity.Error);
        }

        async Task<string?> ChangeMasterPassword(string current, string replacement, string hint, CancellationToken cancellation)
        {
            if (!CanChangeSecurity() || session is not { CanChangeMasterPassword: true } changing || account is null
                || _accountCleanups.Contains(account.Id))
                return "MasterPassword.Unavailable";

            busyNow.Current = true;
            setVaultBusy(true);
            var finishSignIn = false;
            var id = account.Id;
            try
            {
                // Persist the login requirement before the server can commit. A restart
                // after a lost response must never offer the old encrypted cache.
                if (!SaveUnlockOptions(id, profile => profile with { RequireOnlineSignIn = true }, preserveNotice: true))
                    return "MasterPassword.PrepareFailed";

                var result = await changing.ChangeMasterPasswordAsync(current, replacement, hint, cancellation);
                finishSignIn = result is MasterPasswordChangeResult.Changed or MasterPasswordChangeResult.Unconfirmed;
                if (!finishSignIn)
                    return result switch
                    {
                        MasterPasswordChangeResult.IncorrectCurrentPassword => "MasterPassword.IncorrectCurrent",
                        MasterPasswordChangeResult.PolicyRejected => "MasterPassword.InvalidReplacement",
                        MasterPasswordChangeResult.Unsupported => "MasterPassword.Unavailable",
                        _ => "MasterPassword.ServerRejected",
                    };

                if (ReferenceEquals(_sessions.GetValueOrDefault(id), changing))
                {
                    ForgetBrowserUser(changing.UserId);
                    DiscardAccountSession(changing);
                }
                var auth = _preferences.WithRememberedTwoFactor(RememberedDevice.StorageKey(account, _preferences.DeviceId), null);
                PersistPreferences(auth with
                {
                    Accounts = auth.Accounts.Select(profile => profile.Id == id
                        ? profile with { ProtectedPinVerifier = null, RequireOnlineSignIn = true, UnlockWithHelloOnRestart = false } : profile).ToArray(),
                }, preserveNotice: true);
                if (_preferences.ActiveAccountId == id && !_exitRequested)
                {
                    _ = ResetActiveVaultViewAsync();
                    OpenLogin(account);
                    RefreshVault();
                }
                await RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, account);
                try { await _cache.DeleteAsync(account, CancellationToken.None); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    if (!_exitRequested && _preferences.ActiveAccountId == id)
                        Notify(t.Get("MasterPassword.CacheCleanupFailed"), InfoBarSeverity.Error);
                    return null;
                }

                if (!_exitRequested && _preferences.ActiveAccountId == id && !_sessions.ContainsKey(id))
                    Notify(t.Get(result == MasterPasswordChangeResult.Changed ? "MasterPassword.Changed" : "MasterPassword.Unconfirmed"),
                        result == MasterPasswordChangeResult.Changed ? InfoBarSeverity.Success : InfoBarSeverity.Error);
                return null;
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return null; }
            catch (Exception error) when (error is BitwardenException or VaultInputException or CryptographicException or FormatException
                or IOException or HttpRequestException or OperationCanceledException)
            {
                return "MasterPassword.Unavailable";
            }
            finally
            {
                if (!finishSignIn && ReferenceEquals(_sessions.GetValueOrDefault(id), changing))
                    SaveUnlockOptions(id, profile => profile with { RequireOnlineSignIn = account.RequireOnlineSignIn }, preserveNotice: true);
                busyNow.Current = _vaultOperations.IsWriting;
                if (!_exitRequested) setVaultBusy(false);
            }
        }


        bool PersistSecurityVersion(VaultSession current)
        {
            var version = current.AccountSecurityVersion;
            return !_preferences.Accounts.Any(item => item.Id == current.AccountId && item.MinimumSecurityVersion < version)
                || PersistPreferences(_preferences with
                {
                    Accounts = _preferences.Accounts.Select(item => item.Id == current.AccountId
                        ? item with { MinimumSecurityVersion = Math.Max(item.MinimumSecurityVersion, version) } : item).ToArray(),
                });
        }

        VaultOperationScope OperationScope() => new(session, t,
            () => !_exitRequested && renderSecurityEpoch == _securityEpoch && _preferences.ActiveAccountId == session?.AccountId,
            target => ReferenceEquals(_sessions.GetValueOrDefault(target.AccountId), target),
            renderOperationStatus, RefreshVault, PersistSecurityVersion, ExpireOperationSession, Notify);

        void SyncVault(SyncTrigger trigger = SyncTrigger.Manual, CancellationToken cancellation = default,
            VaultIncrementalChanges? changes = null) => _vaultOperations.Sync(OperationScope(), trigger, cancellation, changes);

        Task RunEditorSave(Func<Task> save, CancellationToken cancellation) =>
            _vaultOperations.SaveEditorAsync(OperationScope(), save, cancellation);

        void WriteVault(Func<VaultSession, Task> write, string success, Action? completed = null, Action? settled = null,
            bool synchronize = true, Func<VaultSession, string?>? unconfirmed = null) =>
            _vaultOperations.Write(OperationScope(), write, success, completed, settled, synchronize, unconfirmed);

        void WriteItemMutation(Guid[] ids, VaultMutation change, Action? settled)
        {
            var single = ids.Length == 1;
            var success = t.Get(change switch
            {
                VaultMutation.PermanentDelete => single ? "Vault.ItemPermanentlyDeleted" : "Vault.SelectedItemsPermanentlyDeleted",
                VaultMutation.Restore => single ? "Vault.ItemRestored" : "Vault.SelectedItemsRestored",
                VaultMutation.Archive => single ? "Vault.ItemArchived" : "Vault.SelectedItemsArchived",
                VaultMutation.Unarchive => single ? "Vault.ItemUnarchived" : "Vault.SelectedItemsUnarchived",
                _ => single ? "Vault.ItemUpdated" : "Vault.SelectedItemsUpdated",
            });
            string? Unconfirmed(VaultSession current)
            {
                var confirmed = current.CountConfirmedArchiveAndRestore(ids, change);
                if (confirmed == ids.Length) return null;
                var key = change switch
                {
                    VaultMutation.Restore => "Vault.RestoreConfirmationCount",
                    VaultMutation.Archive => "Vault.ArchiveConfirmationCount",
                    _ => "Vault.UnarchiveConfirmationCount",
                };
                return t.Format(key, confirmed, ids.Length);
            }

            WriteVault(value => single ? value.ModifyItemAsync(ids[0], change, CancellationToken.None)
                : value.ModifyItemsAsync(ids, change, CancellationToken.None), success, settled: settled,
                unconfirmed: change is VaultMutation.Restore or VaultMutation.Archive or VaultMutation.Unarchive ? Unconfirmed : null);
        }

        async void VerifyHello(bool enroll)
        {
            if (session is null || window is null || account is null || busyNow.Current || _browserPromptOpen) return;
            var epoch = _securityEpoch;
            busyNow.Current = true;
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
                    if (epoch != _securityEpoch || _exitRequested || session.IsUnlocked
                        || !ReferenceEquals(_unlockKeys.GetValueOrDefault(session.AccountId), sealedKey)) return;
                    if (key is null || !session.Unlock(key))
                        Notify(t.Get("Vault.WindowsHelloCouldNotUnlockTheVault"), InfoBarSeverity.Error);
                    else
                    {
                        RememberAccountUserId(account, session);
                        _activity.Mark();
                        NotifyBrowserUnlock(session.UserId);
                    }
                }
            }
            catch (Exception error) when (error is CryptographicException or System.Runtime.InteropServices.COMException
                or UnauthorizedAccessException or InvalidOperationException)
            {
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.WindowsHelloIsUnavailable"), InfoBarSeverity.Error);
            }
            catch (Exception error)
            {
                CrashGuard.Record(error, "VaultWindow.VerifyHello");
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.WindowsHelloIsUnavailable"), InfoBarSeverity.Error);
            }
            finally
            {
                if (key is not null) CryptographicOperations.ZeroMemory(key);
                busyNow.Current = _vaultOperations.IsWriting;
                if (!_exitRequested)
                {
                    setVaultBusy(false);
                    RefreshVault();
                }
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
            var currentAccount = account;
            _securityEpoch++;
            ClearSshAuthorizations();
            SaveUnlockOptions(currentAccount.Id, profile => profile with { WindowsHelloEnabled = false, UnlockWithHelloOnRestart = false });
            CrashGuard.Run("VaultWindow.ClearRestartHello",
                () => RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, currentAccount));
            RefreshVault();
        }

        void ChangeHelloRestart(bool enabled)
        {
            if (account is null || session is null || window is null || !CanChangeSecurity() || !helloEnabled) return;
            var currentAccount = account;
            var currentSession = session;
            var currentWindow = window.NativeWindow;
            if (!enabled)
            {
                _securityEpoch++;
                SaveUnlockOptions(currentAccount.Id, profile => profile with { UnlockWithHelloOnRestart = false });
                CrashGuard.Run("VaultWindow.DisableRestartHello",
                    () => RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, currentAccount));
                RefreshVault();
                return;
            }
            if (accountTimeout.SignsOut || _browserPromptOpen || busyNow.Current) return;
            CrashGuard.Run("VaultWindow.EnableRestartHello", async () =>
            {
                var epoch = _securityEpoch;
                busyNow.Current = true;
                setVaultBusy(true);
                byte[]? key = null;
                try
                {
                    key = currentSession.ExportUnlockKey();
                    if (key is null)
                    {
                        Notify(t.Get("Vault.CouldNotEnableWindowsHello"), InfoBarSeverity.Error);
                        return;
                    }
                    var outcome = await RestartHelloUnlock.EnrollAsync(
                        AppStorage.DirectoryPath, currentWindow, currentAccount, key, CancellationToken.None);
                    if (epoch != _securityEpoch || _exitRequested)
                    {
                        if (outcome == RestartHelloOutcome.Success)
                            await RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, currentAccount);
                        return;
                    }
                    switch (outcome)
                    {
                        case RestartHelloOutcome.Success:
                            if (SaveUnlockOptions(currentAccount.Id, profile => profile with { UnlockWithHelloOnRestart = true }))
                                Notify(t.Get("Vault.WindowsHelloRestartEnabled"), InfoBarSeverity.Success);
                            break;
                        case RestartHelloOutcome.Unsupported:
                            Notify(t.Get("Vault.WindowsHelloRestartUnsupported"), InfoBarSeverity.Warning);
                            break;
                        case RestartHelloOutcome.Canceled:
                            Notify(t.Get("WindowsHello.VerificationCanceled"), InfoBarSeverity.Informational);
                            break;
                        default:
                            Notify(t.Get("Vault.CouldNotEnableWindowsHello"), InfoBarSeverity.Error);
                            break;
                    }
                }
                finally
                {
                    if (key is not null) CryptographicOperations.ZeroMemory(key);
                    busyNow.Current = _vaultOperations.IsWriting;
                    if (!_exitRequested)
                    {
                        setVaultBusy(false);
                        RefreshVault();
                    }
                }
            });
        }

        void VerifyHelloRestart()
        {
            if (window is null || account is null || busyNow.Current || vaultBusy || _browserPromptOpen || !canUnlockHelloRestart) return;
            var currentAccount = account;
            var currentWindow = window.NativeWindow;
            CrashGuard.Run("VaultWindow.VerifyHelloRestart", async () =>
            {
                var epoch = _securityEpoch;
                busyNow.Current = true;
                setVaultBusy(true);
                byte[]? key = null;
                VaultSession? restored = null;
                try
                {
                    var result = await RestartHelloUnlock.UnlockAsync(
                        AppStorage.DirectoryPath, currentWindow, currentAccount, CancellationToken.None);
                    key = result.VaultKey;
                    if (epoch != _securityEpoch || _exitRequested) return;
                    if (result.Outcome == RestartHelloOutcome.NotEnrolled)
                    {
                        SaveUnlockOptions(currentAccount.Id, profile => profile with { UnlockWithHelloOnRestart = false }, preserveNotice: true);
                        Notify(t.Get("Vault.WindowsHelloRestartNotFound"), InfoBarSeverity.Warning);
                        return;
                    }
                    if (result.Outcome == RestartHelloOutcome.Canceled)
                    {
                        Notify(t.Get("WindowsHello.VerificationCanceled"), InfoBarSeverity.Informational);
                        return;
                    }
                    if (result.Outcome != RestartHelloOutcome.Success || key is null)
                    {
                        Notify(t.Get("Vault.WindowsHelloCouldNotUnlockTheVault"), InfoBarSeverity.Error);
                        return;
                    }

                    restored = await _cache.UnlockWithKeyAsync(_client, currentAccount, key, CancellationToken.None);
                    if (epoch != _securityEpoch || _exitRequested) return;
                    if (restored is null)
                    {
                        Notify(t.Get("Vault.WindowsHelloCouldNotUnlockTheVault"), InfoBarSeverity.Error);
                        return;
                    }
                    var effectiveTimeout = TimeoutPolicyFor(restored).Apply(_preferences.TimeoutFor(currentAccount));
                    if (effectiveTimeout.SignsOut)
                    {
                        await RestartHelloUnlock.ClearAsync(AppStorage.DirectoryPath, currentAccount);
                        SaveUnlockOptions(currentAccount.Id, profile => profile with { UnlockWithHelloOnRestart = false }, preserveNotice: true);
                        Notify(t.Get("Settings.UnlockWithHelloOnRestartSignOutHint"), InfoBarSeverity.Warning);
                        return;
                    }
                    if (_sessions.Remove(currentAccount.Id, out var existing)) existing.Dispose();
                    _sessions.Add(currentAccount.Id, restored);
                    var unlockedSession = restored;
                    restored = null;
                    CompleteLocalUnlock(currentAccount, unlockedSession);
                }
                catch (Exception error) when (error is CryptographicException or IOException or UnauthorizedAccessException
                    or BitwardenException or FormatException or System.Runtime.InteropServices.COMException)
                {
                    if (epoch == _securityEpoch && !_exitRequested)
                        Notify(t.Get("Vault.WindowsHelloCouldNotUnlockTheVault"), InfoBarSeverity.Error);
                }
                finally
                {
                    restored?.Dispose();
                    if (key is not null) CryptographicOperations.ZeroMemory(key);
                    busyNow.Current = _vaultOperations.IsWriting;
                    if (!_exitRequested)
                    {
                        setVaultBusy(false);
                        RefreshVault();
                    }
                }
            });
        }

        async void VerifyPin(bool enroll)
        {
            if (session is null || window is null || account is null || busyNow.Current || _browserPromptOpen) return;
            if (!PinAllowed()) return;
            var cached = _unlockKeys.GetValueOrDefault(session.AccountId);
            if (!enroll && (cached is null || account.ProtectedPinVerifier is null)) return;

            bool PinAllowed()
            {
                var policy = session.SecurityPolicy;
                return enroll ? session.IsUnlocked && !policy.BlocksNewPin : policy.AllowsConfiguredPin;
            }

            var epoch = _securityEpoch;
            busyNow.Current = true;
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
                    if (epoch != _securityEpoch || _exitRequested || !PinAllowed() || session.IsUnlocked
                        || !ReferenceEquals(_unlockKeys.GetValueOrDefault(session.AccountId), cached)) return;
                    if (key is not null)
                    {
                        if (!session.Unlock(key)) throw new CryptographicException();
                        RememberAccountUserId(account, session);
                        _failedPins.Remove(account.Id);
                        _activity.Mark();
                        NotifyBrowserUnlock(session.UserId);
                        return;
                    }
                    var attempts = _failedPins.GetValueOrDefault(account.Id) + 1;
                    _failedPins[account.Id] = attempts;
                    if (attempts >= PinUnlock.MaxAttempts)
                    {
                        await SignOutAfterPinFailures(account, session);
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
            catch (Exception error)
            {
                CrashGuard.Record(error, "VaultWindow.VerifyPin");
                if (epoch == _securityEpoch)
                    Notify(t.Get("Vault.PINUnlockIsUnavailable"), InfoBarSeverity.Error);
            }
            finally
            {
                if (key is not null) CryptographicOperations.ZeroMemory(key);
                busyNow.Current = _vaultOperations.IsWriting;
                if (!_exitRequested)
                {
                    setVaultBusy(false);
                    RefreshVault();
                }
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
            if (current.MinimizeOnCopy)
            {
                try { (window?.AppWindow.Presenter as OverlappedPresenter)?.Minimize(); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }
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

        void ChangeStartup(bool enabled) => CrashGuard.Run("VaultWindow.ChangeStartup", async () =>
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
        });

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

            var result = UpdateBrowserRegistration(enabled, replaceExisting, renderBrowserRegistrations);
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

        void ChangeBrowserLockSync(bool enabled)
        {
            if (enabled == _preferences.BrowserLockSync) return;
            if (!CanChangeSecurity() || account is null || _browserRegistrations.Combined is not (BrowserRegistration.On or BrowserRegistration.Repair))
            {
                setBrowserLockSyncRevision(browserLockSyncRevision + 1);
                return;
            }
            if (!enabled)
            {
                browserLockSyncCts.Current?.Cancel();
                setBrowserLockSyncChecking(false);
                SavePreferences(_preferences with { BrowserLockSync = false });
                return;
            }
            if (_sharedUnlock?.HasActivePeers == true)
            {
                SavePreferences(_preferences with { BrowserLockSync = true });
                return;
            }

            browserLockSyncCts.Current?.Cancel();
            browserLockSyncCts.Current?.Dispose();
            var cts = new CancellationTokenSource();
            var token = cts.Token;
            browserLockSyncCts.Current = cts;
            var targetAccount = account;
            var epoch = _securityEpoch;
            setBrowserLockSyncChecking(true);
            CrashGuard.Run("VaultWindow.ChangeBrowserLockSync", async () =>
            {
                try
                {
                    var supported = await _client.ServerSupportsSharedUnlockAsync(targetAccount, token);
                    if (token.IsCancellationRequested || epoch != _securityEpoch || _exitRequested) return;
                    if (supported)
                    {
                        SavePreferences(_preferences with { BrowserLockSync = true });
                    }
                    else
                    {
                        setBrowserLockSyncRevision(browserLockSyncRevision + 1);
                        Notify(t.Get("Settings.BrowserLockSyncUnsupported"), InfoBarSeverity.Warning);
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                catch (Exception error) when (error is HttpRequestException or OperationCanceledException or BitwardenException or System.Text.Json.JsonException)
                {
                    if (!token.IsCancellationRequested && epoch == _securityEpoch && !_exitRequested)
                    {
                        setBrowserLockSyncRevision(browserLockSyncRevision + 1);
                        Notify(t.Get("Settings.BrowserLockSyncVerifyFailed"), InfoBarSeverity.Error);
                    }
                }
                finally
                {
                    if (ReferenceEquals(browserLockSyncCts.Current, cts))
                        setBrowserLockSyncChecking(false);
                }
            });
        }

        void HideToTray()
        {
            if (window is null) return;
            _auxWindows.CloseStandbyPaletteWindow();
            trayMenuRef.Current?.ReleaseIdleWindow();
            var dialogsOpen = window.NativeWindow.Content is FrameworkElement { XamlRoot: { } root }
                && VisualTreeHelper.GetOpenPopupsForXamlRoot(root).Count != 0;
            if (canReleaseView.Current && retainVaultView.Current?.Invoke() != true && !busyNow.Current &&
                !_vaultOperations.IsPending && !_browserPromptOpen && !_sshApprovalOpen && !dialogsOpen)
                setTrayViewReleased(true);
            else ScheduleTrayReclaim();
            window.SavePlacement();
            window.Hide();
        }

        void Exit() => _ = ShutdownAsync(restart: false);

        async Task ShutdownAsync(bool restart)
        {
            if (_exitRequested || window is null || restart && (busyNow.Current || _vaultOperations.IsPending)) return;
            _exitRequested = true;
            try
            {
                _auxWindows.CloseAll();
                foreach (var active in _sessions.Values) active.Lock();
                try { await StopSitePasskeyDiscoveryAsync(); }
                catch (Exception error) { CrashGuard.Record(error, "VaultWindow.Shutdown.StopSitePasskeyDiscovery"); }
                try { await ResetActiveVaultViewAsync(closing: true); }
                catch (Exception error) { CrashGuard.Record(error, "VaultWindow.Shutdown.ResetActiveVaultView"); }
                foreach (var profile in _preferences.Accounts.Where(profile =>
                    TimeoutPolicyFor(_sessions.GetValueOrDefault(profile.Id)).Apply(_preferences.TimeoutFor(profile)).SignsOut
                    && (_sessions.ContainsKey(profile.Id) || _cache.Exists(profile))))
                {
                    try { await ClearCache(profile); }
                    catch (Exception error) { CrashGuard.Record(error, "VaultWindow.Shutdown.ClearCache"); }
                }
            }
            finally
            {
                foreach (var active in _sessions.Values)
                {
                    try { active.Dispose(); }
                    catch (Exception error) { CrashGuard.Record(error, "VaultWindow.Shutdown.DisposeSession"); }
                }
                _sessions.Clear();
                foreach (var key in _unlockKeys.Values)
                {
                    try { key.Dispose(); }
                    catch (Exception error) { CrashGuard.Record(error, "VaultWindow.Shutdown.DisposeUnlockKey"); }
                }
                _unlockKeys.Clear();
            }
            await _generatorOptions.FlushAsync().ConfigureAwait(ConfigureAwaitOptions.ContinueOnCapturedContext | ConfigureAwaitOptions.SuppressThrowing);
            if (restart)
            {
                setPage(Vault);
                window.SavePlacement();
                try { _ = AppInstance.Restart(""); }
                catch (System.Runtime.InteropServices.COMException) { }
                _exitRequested = false;
                RestartSitePasskeyDiscovery();
                Notify(t.Get("Vault.ReloadFailed"), InfoBarSeverity.Error);
                return;
            }
            try { window.Close(); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
        }

        void ChangeOpenWindowShortcut() => CrashGuard.Run("VaultWindow.ChangeOpenWindowShortcut", async () =>
        {
            if (window is null || _signals is null || !CanChangeSecurity()) return;
            var epoch = _securityEpoch;
            var result = await LockShortcutDialog.PromptAsync(window.NativeWindow, t,
                _preferences.EffectiveOpenWindowShortcut, t.Get("Settings.OpenWindowShortcut"),
                Preferences.DefaultOpenWindowShortcut,
                otherShortcuts: [_preferences.EffectiveCommandPaletteShortcut, _preferences.EffectiveQuickLockShortcut, _preferences.EffectiveExitAppShortcut]);
            if (!result.Accepted || epoch != _securityEpoch || !CanChangeSecurity() || _signals is not { } signals) return;
            if (!signals.SetOpenWindowShortcut(result.Shortcut))
            {
                Notify(t.Get("Vault.QuickLockShortcutUnavailable"), InfoBarSeverity.Error);
                return;
            }
            SavePreferences(_preferences with
            {
                OpenWindowShortcut = result.Shortcut,
                OpenWindowShortcutDisabled = result.Shortcut is null,
            });
        });

        void ChangeShortcut() => CrashGuard.Run("VaultWindow.ChangeShortcut", async () =>
        {
            if (window is null || _signals is null || !CanChangeSecurity()) return;
            var epoch = _securityEpoch;
            var result = await LockShortcutDialog.PromptAsync(window.NativeWindow, t,
                _preferences.EffectiveQuickLockShortcut, t.Get("Settings.QuickLockVault"),
                Preferences.DefaultQuickLockShortcut,
                otherShortcuts: [_preferences.EffectiveOpenWindowShortcut, _preferences.EffectiveCommandPaletteShortcut, _preferences.EffectiveExitAppShortcut]);
            if (!result.Accepted || epoch != _securityEpoch || !CanChangeSecurity() || _signals is not { } signals) return;
            if (!signals.SetShortcut(result.Shortcut))
            {
                Notify(t.Get("Vault.QuickLockShortcutUnavailable"),
                    InfoBarSeverity.Error);
                return;
            }
            SavePreferences(_preferences with
            {
                QuickLockShortcut = result.Shortcut,
                QuickLockShortcutDisabled = result.Shortcut is null,
            });
        });

        void ChangeCommandPaletteShortcut() => CrashGuard.Run("VaultWindow.ChangeCommandPaletteShortcut", async () =>
        {
            if (window is null || _signals is null || !CanChangeSecurity()) return;
            var epoch = _securityEpoch;
            var result = await LockShortcutDialog.PromptAsync(window.NativeWindow, t,
                _preferences.EffectiveCommandPaletteShortcut, t.Get("Settings.CommandPaletteShortcut"),
                Preferences.DefaultCommandPaletteShortcut,
                otherShortcuts: [_preferences.EffectiveOpenWindowShortcut, _preferences.EffectiveQuickLockShortcut, _preferences.EffectiveExitAppShortcut]);
            if (!result.Accepted || epoch != _securityEpoch || !CanChangeSecurity() || _signals is not { } signals) return;
            if (!signals.SetCommandPaletteShortcut(result.Shortcut))
            {
                Notify(t.Get("Vault.QuickLockShortcutUnavailable"), InfoBarSeverity.Error);
                return;
            }
            SavePreferences(_preferences with
            {
                CommandPaletteShortcut = result.Shortcut,
                CommandPaletteShortcutDisabled = result.Shortcut is null,
            });
        });

        void ChangeExitAppShortcut() => CrashGuard.Run("VaultWindow.ChangeExitAppShortcut", async () =>
        {
            if (window is null || _signals is null || !CanChangeSecurity()) return;
            var epoch = _securityEpoch;
            var result = await LockShortcutDialog.PromptAsync(window.NativeWindow, t,
                _preferences.EffectiveExitAppShortcut, t.Get("Settings.ExitAppShortcut"),
                Preferences.DefaultExitAppShortcut,
                otherShortcuts: [_preferences.EffectiveOpenWindowShortcut, _preferences.EffectiveCommandPaletteShortcut, _preferences.EffectiveQuickLockShortcut]);
            if (!result.Accepted || epoch != _securityEpoch || !CanChangeSecurity() || _signals is not { } signals) return;
            if (!signals.SetExitAppShortcut(result.Shortcut))
            {
                Notify(t.Get("Vault.QuickLockShortcutUnavailable"), InfoBarSeverity.Error);
                return;
            }
            SavePreferences(_preferences with
            {
                ExitAppShortcut = result.Shortcut,
                ExitAppShortcutDisabled = result.Shortcut is null,
            });
        });

        void CheckSessionTimeout(int? deviceEvent = null)
        {
            if (_exitRequested) return;
            var expired = FindExpiredAccounts(deviceEvent);
            if (expired.Length == 0) return;
            var activeId = _preferences.ActiveAccountId;
            var activeExpired = expired.Any(entry => entry.Profile.Id == activeId);
            if (activeExpired)
            {
                _ = ResetActiveVaultViewAsync();
                setPage(Vault);
            }
            foreach (var (profile, owner, timeout) in expired)
            {
                var userId = owner.UserId;
                _activity.Forget(profile.Id);
                if (timeout.SignsOut)
                {
                    _sessions.Remove(profile.Id);
                    owner.Dispose();
                    DropUnlockKey(profile.Id);
                    _failedPins.Remove(profile.Id);
                    ForgetBrowserUser(userId);
                    _ = FinishTimeoutSignOut(profile, _securityEpoch);
                }
                else
                {
                    owner.Lock();
                    NotifyBrowserLock(userId);
                    if (profile.Id == activeId) Notify(t.Get("Vault.SessionTimedOutVaultLocked"));
                }
            }
            RefreshVault();
        }

        async Task FinishTimeoutSignOut(AccountProfile profile, int epoch)
        {
            if (await ClearCache(profile) && epoch == _securityEpoch && !_exitRequested
                && _preferences.ActiveAccountId == profile.Id)
                Notify(t.Get("Vault.SessionTimedOutSignedOut"));
        }

        void PublishAuxSnapshot() => _auxWindows.Publish(new AuxWindowSnapshot(
            _securityEpoch, t, preferences, account, session, vault, unlocked, vaultBusy, syncing, accountStatuses,
            CopyField, CopyPassword, Notify, RunEditorSave,
            (id, change, settled) => WriteItemMutation([id], change, settled),
            WriteItemMutation,
            () => SyncVault(), Lock,
            preferences.Accounts.Length > 1 && accountStatuses.Values.Contains("Accounts.StatusUnlocked") ? LockAll : null,
            SelectAccount, OpenWindow,
            pinned => PersistPreferences(_preferences with { CommandPaletteAlwaysOnTop = pinned }, preserveNotice: true),
            autoClose => PersistPreferences(_preferences with { CommandPaletteAutoClose = autoClose }, preserveNotice: true),
            appearance => PersistPreferences(_preferences with { Appearance = appearance }, preserveNotice: true),
            autoSync => PersistPreferences(_preferences with { AutomaticSync = autoSync }, preserveNotice: true),
            OpenItemPopout, OpenDraftPopout, OpenNewItemPopout,
            (w, h) =>
            {
                if (_preferences.PopoutWindowWidth != w || _preferences.PopoutWindowHeight != h)
                    PersistPreferences(_preferences with { PopoutWindowWidth = w, PopoutWindowHeight = h }, preserveNotice: true);
            },
            (w, h) =>
            {
                if (_preferences.CommandPaletteWindowWidth != w || _preferences.CommandPaletteWindowHeight != h)
                    PersistPreferences(_preferences with { CommandPaletteWindowWidth = w, CommandPaletteWindowHeight = h }, preserveNotice: true);
            },
            percent =>
            {
                var next = Math.Clamp(percent, Preferences.ZoomOptions[0], Preferences.ZoomOptions[^1]);
                if (next != _preferences.ZoomPercent) SavePreferences(_preferences with { ZoomPercent = next });
            },
            () => unlocked && session is not null
                ? new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session,
                    () => session.IsUnlocked && _securityEpoch == renderSecurityEpoch, session.GeneratorPolicy,
                    AliasSettings: _aliasSettings, OptionsStore: _generatorOptions)
                : null,
            GenerateQuickPasswordAsync));

        void OpenItemPopout(Guid itemId, bool startInEdit)
        {
            if (_exitRequested || !unlocked || session is not { IsUnlocked: true }) return;
            CancelTrayReclaim();
            _windowEfficiency?.PrepareForInteraction();
            var paletteTopmost = _auxWindows.IsPaletteVisible && _preferences.CommandPaletteAlwaysOnTop;
            var key = WindowKey.Of($"item-popout:{itemId:N}");
            if (!startInEdit && ReactorApp.FindWindow(key) is { } existing)
            {
                PublishAuxSnapshot();
                if (paletteTopmost)
                {
                    if (existing.AppWindow.Presenter is OverlappedPresenter p) p.IsAlwaysOnTop = true;
                    _auxWindows.RequestPin(key);
                }
                existing.Show();
                existing.Activate();
                return;
            }
            if (startInEdit && ReactorApp.FindWindow(key) is { } old)
            {
                try { old.Close(); }
                catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
            }
            PublishAuxSnapshot();
            var popoutWidth = _preferences.PopoutWindowWidth ?? 520;
            var popoutHeight = _preferences.PopoutWindowHeight ?? 680;
            var popout = ReactorApp.OpenWindow(new WindowSpec
            {
                Title = "Arcwarden",
                Width = popoutWidth,
                Height = popoutHeight,
                MinWidth = 420,
                MinHeight = 480,
                StartPosition = WindowStartPosition.CenterOnCurrent,
                CornerStyle = WindowCornerStyle.Rounded,
                Level = paletteTopmost ? WindowLevel.AlwaysOnTop : WindowLevel.Normal,
                Backdrop = BackdropChoice.Of(_preferences.WindowBackdrop),
                Icon = TrayIcon,
                Key = key,
            }, () => new ItemPopoutWindow(_auxWindows, key, _securityEpoch, itemId, null, startInEdit, paletteTopmost, popoutWidth, popoutHeight));
            _auxWindows.TrackItemWindow(popout);
            popout.Activate();
        }

        void OpenDraftPopout(VaultEditDraft editDraft)
        {
            if (_exitRequested || !unlocked || session is not { IsUnlocked: true }) return;
            CancelTrayReclaim();
            _windowEfficiency?.PrepareForInteraction();
            var paletteTopmost = _auxWindows.IsPaletteVisible && _preferences.CommandPaletteAlwaysOnTop;
            var key = editDraft.Id != Guid.Empty
                ? WindowKey.Of($"item-popout:{editDraft.Id:N}")
                : WindowKey.Of($"new-item-popout:{Guid.NewGuid():N}");
            if (ReactorApp.FindWindow(key) is { } old)
            {
                try { old.Close(); }
                catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
            }
            PublishAuxSnapshot();
            var popoutWidth = _preferences.PopoutWindowWidth ?? 520;
            var popoutHeight = _preferences.PopoutWindowHeight ?? 680;
            var popout = ReactorApp.OpenWindow(new WindowSpec
            {
                Title = "Arcwarden",
                Width = popoutWidth,
                Height = popoutHeight,
                MinWidth = 420,
                MinHeight = 480,
                StartPosition = WindowStartPosition.CenterOnCurrent,
                CornerStyle = WindowCornerStyle.Rounded,
                Level = paletteTopmost ? WindowLevel.AlwaysOnTop : WindowLevel.Normal,
                Backdrop = BackdropChoice.Of(_preferences.WindowBackdrop),
                Icon = TrayIcon,
                Key = key,
            }, () => new ItemPopoutWindow(_auxWindows, key, _securityEpoch,
                editDraft.Id == Guid.Empty ? null : editDraft.Id, editDraft, startInEdit: true, paletteTopmost, popoutWidth, popoutHeight));
            _auxWindows.TrackItemWindow(popout);
            popout.Activate();
        }

        void OpenNewItemPopout(int type)
        {
            if (_exitRequested || !unlocked || session is not { IsUnlocked: true }) return;
            OpenDraftPopout(VaultSession.NewDraft(type, null, null, null));
        }

        void ToggleCommandPaletteWindow(bool toggleIfActive)
        {
            if (_exitRequested || !_preferences.CommandPaletteEnabled) return;
            CancelTrayReclaim();
            _windowEfficiency?.PrepareForInteraction();
            if (_auxWindows.PaletteWindow is { } existing)
            {
                if (_auxWindows.IsPaletteVisible)
                {
                    if (toggleIfActive && existing.IsActive)
                    {
                        _auxWindows.SetPaletteVisible(false);
                        return;
                    }
                    PublishAuxSnapshot();
                    existing.Show();
                    ForegroundWindowHelper.ForceActivate(existing.NativeWindow, _preferences.CommandPaletteAlwaysOnTop);
                    return;
                }
                PublishAuxSnapshot();
                _auxWindows.SetPaletteVisible(true);
                return;
            }
            PublishAuxSnapshot();
            var paletteWidth = _preferences.CommandPaletteWindowWidth ?? 640;
            var paletteHeight = _preferences.CommandPaletteWindowHeight ?? 480;
            var palette = ReactorApp.OpenWindow(new WindowSpec
            {
                Title = t.Get("CommandPalette.Title"),
                Width = paletteWidth,
                Height = paletteHeight,
                MinWidth = 480,
                MinHeight = 360,
                StartPosition = WindowStartPosition.CenterOnCurrent,
                CornerStyle = WindowCornerStyle.Rounded,
                Level = _preferences.CommandPaletteAlwaysOnTop ? WindowLevel.AlwaysOnTop : WindowLevel.Normal,
                ShowInTaskbar = false,
                ShowInSwitcher = true,
                Backdrop = BackdropChoice.Of(_preferences.WindowBackdrop),
                Icon = TrayIcon,
                Key = WindowKey.Of("arcwarden-command-palette"),
            }, () => new CommandPaletteWindow(_auxWindows, paletteWidth, paletteHeight));
            if (palette.AppWindow.Presenter is OverlappedPresenter palettePresenter)
            {
                palettePresenter.SetBorderAndTitleBar(true, false);
                palettePresenter.IsMinimizable = false;
                palettePresenter.IsMaximizable = false;
                palettePresenter.IsResizable = true;
            }
            _auxWindows.TrackPaletteWindow(palette);
            ForegroundWindowHelper.ForceActivate(palette.NativeWindow, _preferences.CommandPaletteAlwaysOnTop);
        }

        var openMainFromHotkey = UseRef<Action>(() => { });
        openMainFromHotkey.Current = OpenWindow;
        var toggleLockFromHotkey = UseRef<Action>(() => { });
        toggleLockFromHotkey.Current = () =>
        {
            if (_exitRequested) return;
            if (_sessions.Values.Any(active => active.IsUnlocked))
                LockAll();
            else
            {
                setPage(Vault);
                OpenWindow();
            }
        };
        var togglePaletteFromHotkey = UseRef<Action>(() => { });
        togglePaletteFromHotkey.Current = () => ToggleCommandPaletteWindow(toggleIfActive: true);
        var exitFromHotkey = UseRef<Action>(() => { });
        exitFromHotkey.Current = Exit;

        UseEffect(() => window is null ? () => { } : BindWindowSignals(window.NativeWindow, RefreshVault, () =>
        {
            setCapturePolicy((true, capturePolicy.Revision));
            Notify(t.Get("Settings.ScreenCaptureSettingFailed"), InfoBarSeverity.Error);
        }, (openWindowFailed, paletteFailed, quickLockFailed, exitAppFailed) =>
        {
            var updated = _preferences;
            var disabledNames = new List<string>(4);
            if (openWindowFailed)
            {
                updated = updated with { OpenWindowShortcut = null, OpenWindowShortcutDisabled = true };
                disabledNames.Add(t.Get("Settings.OpenWindowShortcut"));
            }
            if (paletteFailed)
            {
                updated = updated with { CommandPaletteShortcut = null, CommandPaletteShortcutDisabled = true };
                disabledNames.Add(t.Get("Settings.CommandPaletteShortcut"));
            }
            if (quickLockFailed)
            {
                updated = updated with { QuickLockShortcut = null, QuickLockShortcutDisabled = true };
                disabledNames.Add(t.Get("Settings.QuickLockVault"));
            }
            if (exitAppFailed)
            {
                updated = updated with { ExitAppShortcut = null, ExitAppShortcutDisabled = true };
                disabledNames.Add(t.Get("Settings.ExitAppShortcut"));
            }
            if (updated != _preferences)
            {
                PersistPreferences(updated, preserveNotice: true);
                var sep = t.Culture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase) ? "、" : ", ";
                Notify(t.Format("Shortcuts.AutoDisabledOnConflict", string.Join(sep, disabledNames)), InfoBarSeverity.Warning);
            }
        }, () => openMainFromHotkey.Current(), () => toggleLockFromHotkey.Current(), () => togglePaletteFromHotkey.Current(), () => exitFromHotkey.Current(),
            trigger => CheckSessionTimeout(trigger), () => CheckSessionTimeout(), () =>
            {
                if (_exitRequested) return;
                WebsiteIconCache.Clear();
                AccountAvatar.Clear();
                ClearDateFormatCache();
                trayMenuRef.Current?.ReleaseIdleWindow();
                foreach (var active in _sessions.Values) active.ReleaseTrayViewCaches();
            }), window ?? (object)"no-window");

        void SignOutRevokedSession()
        {
            if (session is { IsOffline: false } && IsCurrentUnlockedView())
                _ = ExpireOperationSession(session);
        }

        void ReviewDeviceLogins(Func<bool> isCurrent, CancellationToken listener, CancellationToken lifetime)
        {
            if (window is null || account is null || session is null) return;
            _ = ShowDeviceLoginNotificationsAsync(window.AppWindow, account, session, preferences.DeviceId, t,
                deviceLoginNotifications.Current, () => setDeviceLoginRevision(++remoteDeviceLoginRevision.Current),
                isCurrent, Notify, listener, lifetime);
        }

        UseVaultSynchronization(window?.NativeWindow, account, OperationScope(), renderSecurityEpoch,
            () => _vaultOperations.IsPending || busyNow.Current,
            new VaultPushHandlers(SignOutRevokedSession, () => setSendRevision(++remoteSendRevision.Current),
                ReviewDeviceLogins, (cancellation, changes) => SyncVault(SyncTrigger.ServerNotification, cancellation, changes)));

        UseEffect(() =>
        {
            if (window is null || NextAccountTimeout() is null) return () => { };
            return ScheduleSessionTimeout(window.NativeWindow.DispatcherQueue, NextAccountTimeout, () => CheckSessionTimeout());
        }, window ?? (object)"no-window", preferences.Accounts, vaultRevision);

        UseEffect(() =>
        {
            if (window is null || visiblePage != Settings) return () => { };
            var nativeWindow = window.NativeWindow;
            var active = true;
            void RefreshStartup() => CrashGuard.Run("VaultWindow.RefreshStartup", async () =>
            {
                var revision = startupRevision.Current;
                var state = await StartupRegistration.ReadAsync();
                if (active && !startupUpdating.Current && revision == startupRevision.Current) setStartup(state);
            });

            void RefreshBrowserRegistrations() => ReadBrowserRegistrations(renderBrowserRegistrations);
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
                _sidebarDrag.Clear();
                try { nativeWindow.Activated -= OnActivated; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            };
        }, window ?? (object)"no-window", visiblePage == Settings);

        UseEffect(() => ListenBrowser(window?.NativeWindow.DispatcherQueue, BrowserFamily.Chromium), window ?? (object)"no-window", _browserRegistrations.Chromium);
        UseEffect(() => ListenBrowser(window?.NativeWindow.DispatcherQueue, BrowserFamily.Firefox), window ?? (object)"no-window", _browserRegistrations.Firefox);
        UseEffect(() => StartBrowserSharedUnlockSync(window?.NativeWindow.DispatcherQueue), window ?? (object)"no-window", _browserRegistrations.Chromium, _browserRegistrations.Firefox);
        UseEffect(() =>
        {
            if (window is null) return () => { };
            var dispatcher = window.NativeWindow.DispatcherQueue;
            var hub = EnsureSharedUnlockHub();
            setBrowserLockSyncConnected(hub.HasActivePeers);
            void OnPeersChanged() => dispatcher.TryEnqueue(() => setBrowserLockSyncConnected(hub.HasActivePeers));
            hub.ActivePeersChanged += OnPeersChanged;
            return () => hub.ActivePeersChanged -= OnPeersChanged;
        }, window ?? (object)"no-window");


        UseEffect(() =>
        {
            if (accountTrigger.Current is { } anchor
                && (anchor.Flyout ?? FlyoutBase.GetAttachedFlyout(anchor)) is Flyout flyout)
                ApplyAccountMenuMaterial(flyout, preferences);
        }, account?.Id ?? Guid.Empty, preferences.Material, trayViewReleased, unlocked, preferences.CommandPaletteEnabled);

        UseEffect(() =>
        {
            if (window is null || !AppWindowTitleBar.IsCustomizationSupported()) return;
            var dark = preferences.Appearance == Appearance.Dark || (preferences.Appearance == Appearance.System && systemDark);
            window.AppWindow.TitleBar.PreferredTheme = dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
        }, window ?? (object)"no-window", preferences.Appearance, systemDark);

        UseEffect(() =>
        {
            if (window is null) return () => { };
            return StartSitePasskeyServer(window.NativeWindow, () =>
            {
                if (workspaceReleased.Current)
                {
                    showWorkspaceRequested.Current = true;
                    setTrayViewReleased(false);
                }
                else ShowWorkspace();
            }, () => !workspaceReleased.Current && !showWorkspaceRequested.Current, () => RefreshVault());
        }, window ?? (object)"no-window");

        UseEffect(() => _sitePasskeyDiscovery?.Update(unlocked ? session : null),
            session ?? (object)"no-session", session?.SitePasskeyVersion ?? default, unlocked);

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

        UseEffect(() => window is null || !preferences.SshAgentEnabled || session is null ? () => { }
            : StartSshAgent(window.NativeWindow.DispatcherQueue, ShowSshApproval, setSshAgentUnavailable),
            window ?? (object)"no-window", preferences.SshAgentEnabled, session is not null);

        void ShowWorkspace()
        {
            if (window is null || _exitRequested) return;
            CancelTrayReclaim();
            _windowEfficiency?.PrepareForInteraction();
            window.Show();
            var keepTopmost = false;
            if (window.AppWindow.Presenter is OverlappedPresenter presenter)
            {
                keepTopmost = presenter.IsAlwaysOnTop;
                if (presenter.State == OverlappedPresenterState.Minimized) presenter.Restore();
            }
            ForegroundWindowHelper.ForceActivate(window.NativeWindow, keepTopmost);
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

        void OpenWindow()
        {
            if (_exitRequested) return;
            CancelTrayReclaim();
            if (workspaceReleased.Current)
            {
                showWorkspaceRequested.Current = true;
                setTrayViewReleased(false);
            }
            else if (!showWorkspaceRequested.Current) ShowWorkspace();
        }

        var jumpActionHandler = UseRef<Action<JumpListAction?>>(_ => { });
        jumpActionHandler.Current = action =>
        {
            if (_exitRequested) return;
            if (action == JumpListAction.LockAll)
            {
                LockAll();
                return;
            }
            OpenWindow();
            if (!unlocked) return;
            switch (action)
            {
                case JumpListAction.NewLogin:
                    RouteVaultShortcut(VaultShortcut.NewLogin);
                    break;
                case JumpListAction.Generator:
                    Navigate(Generator);
                    break;
                case JumpListAction.Settings:
                    Navigate(Settings);
                    break;
            }
        };

        UseEffect(() =>
        {
            TaskbarJumpList.SyncForLanguage(t, preferences.Language);
        }, preferences.Language);

        UseEffect(() =>
        {
            if (window is null) return;
            if (Program.ConsumePendingJumpAction() is { } action)
                window.NativeWindow.DispatcherQueue.TryEnqueue(() => jumpActionHandler.Current(action));
        }, window ?? (object)"no-window");

        var openPaletteFromTray = UseRef<Action>(() => { });
        openPaletteFromTray.Current = () => ToggleCommandPaletteWindow(toggleIfActive: false);

        UseEffect(() =>
        {
            if (window is null) return () => { };
            var trayMenu = new TrayContextMenu();
            trayMenuRef.Current = trayMenu;
            var dispatcher = window.NativeWindow.DispatcherQueue;

            void ShowMenu(object? sender, EventArgs args)
            {
                if (_exitRequested) return;
                var unlockedNow = _preferences.ActiveAccountId is { } id && _sessions.GetValueOrDefault(id)?.IsUnlocked == true;
                trayMenu.Show(_preferences, OpenWindow, unlockedNow, () =>
                {
                    if (unlockedNow) Lock();
                    else { setPage(Vault); OpenWindow(); }
                }, Exit, _preferences.CommandPaletteEnabled ? () => openPaletteFromTray.Current() : null);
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
                trayMenu.AttachTrayMonitor();
                tray.Click += OnClick;
                tray.RightClick += ShowMenu;
            }
            window.AppWindow.Closing += OnClosing;
            var activationWait = ThreadPool.RegisterWaitForSingleObject(Program.ActivationRequest,
                (_, _) => dispatcher.TryEnqueue(() => jumpActionHandler.Current(Program.ConsumePendingJumpAction())),
                null, Timeout.Infinite, executeOnlyOnce: false);
            return () =>
            {
                trayMenuRef.Current = null;
                activationWait.Unregister(null);
                if (tray is not null)
                {
                    tray.Click -= OnClick;
                    tray.RightClick -= ShowMenu;
                }
                try { window.AppWindow.Closing -= OnClosing; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                trayMenu.Dispose();
            };
        }, tray ?? (object)"no-tray", window ?? (object)"no-window");

        var canEditFolders = unlocked && session!.CanWriteFolders;
        var folderDialogEpoch = _securityEpoch;
        void ChangeFolderDialog(FolderDialogState? next)
        {
            if (folderDialogEpoch == _securityEpoch) setFolderDialog(next);
        }

        bool CanWriteFolder() => folderDialogEpoch == _securityEpoch && !_exitRequested && !_vaultOperations.IsPending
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

        var canCreateCollections = unlocked && vault?.Organizations.Any(organization => organization.CanCreateCollections) == true;
        void OpenCollectionCreation(Guid? organization, Guid? parent)
        {
            if (!canCreateCollections || !IsCurrentUnlockedView() || _vaultOperations.IsPending || session is null) return;
            setNewCollection(new(session.AccountId, organization, parent));
        }

        void CreateSharedFolder(Guid organization, VaultCollection? parent, string name)
        {
            if (!IsCurrentUnlockedView()) return;
            var created = Guid.Empty;
            WriteVault(async current =>
                {
                    created = await current.CreateOrganizationCollectionAsync(organization, parent, name, CancellationToken.None);
                },
                t.Get("Vault.SharedFolderCreated"), unconfirmed: current =>
                    current.ReadItems().Collections.Any(folder => folder.Id == created && folder.OrganizationId == organization)
                        ? null : t.Get("Vault.TheServerSavedTheChangeSyncAgain"));
        }

        void OpenCollectionAccess(Guid id) => OpenSharedFolderAccess([id]);

        void OpenSharedFolderAccess(Guid[] ids)
        {
            if (!IsCurrentUnlockedView() || _vaultOperations.IsPending || session is null || vault is null || ids.Length == 0) return;
            var folders = ids.Select(id => VaultSharedFolders.FindVisible(vault, id))
                .Where(folder => folder is { CanEdit: true }).Select(folder => folder!).ToArray();
            if (folders.Length != ids.Length || folders.Any(folder => folder.OrganizationId != folders[0].OrganizationId)) return;
            setCollectionAccess(new(session.AccountId, folders));
        }

        void SaveCollectionAccess(CollectionAccessSnapshot basis, CollectionGrant[] grants, bool keepExisting, Action close, Action settled) =>
            WriteVault(current => current.SaveCollectionAccessAsync(basis, grants, CancellationToken.None, keepExisting),
                basis.Entries.Length == 1 ? t.Get("CollectionAccess.Saved")
                    : t.Format("CollectionAccess.BulkSaved", basis.Entries.Length), close, settled);

        void OpenCollectionEditor(Guid id)
        {
            if (!IsCurrentUnlockedView() || _vaultOperations.IsPending || session is null || vault is null
                || VaultSharedFolders.FindVisible(vault, id) is not { CanEdit: true } folder) return;
            setEditCollection(new(session.AccountId, folder));
        }

        void UpdateSharedFolder(VaultCollection folder, string name, bool keepParent, VaultCollection? parent)
        {
            if (!IsCurrentUnlockedView()) return;
            string? updated = null;
            WriteVault(async current =>
                {
                    updated = await current.EditOrganizationCollectionAsync(folder, name, keepParent, parent, CancellationToken.None);
                },
                t.Get("Vault.SharedFolderUpdated"), unconfirmed: current =>
                    current.ReadItems().Collections.Any(value => value.Id == folder.Id && value.OrganizationId == folder.OrganizationId
                        && value.Name == updated) ? null : t.Get("Vault.EditSharedFolderUnconfirmed"));
        }

        void OpenCollectionDeletion(Guid id) => OpenSharedFolderDeletion([id]);

        void OpenSharedFolderDeletion(Guid[] ids)
        {
            if (!IsCurrentUnlockedView() || _vaultOperations.IsPending || session is null || vault is null
                || deleteCollection is not null || ids.Length == 0) return;
            var uniqueIds = ids.ToHashSet();
            var folders = vault.Collections.Where(folder => uniqueIds.Contains(folder.Id) && folder.CanDelete && !folder.IsDefault).ToArray();
            if (folders.Length != ids.Length || folders.Any(folder => folder.OrganizationId != folders[0].OrganizationId)
                || vault.Organizations.FirstOrDefault(owner => owner.Id == folders[0].OrganizationId) is not { } organization) return;
            setDeleteCollection(new(session.AccountId, folders, organization.Name));
        }

        void RemoveSharedFolders(VaultCollection[] folders)
        {
            if (!IsCurrentUnlockedView()) return;
            var bulk = folders.Length > 1;
            WriteVault(current => current.DeleteOrganizationCollectionsAsync(folders, CancellationToken.None),
                bulk ? t.Format("Vault.SharedFoldersDeleted", folders.Length) : t.Get("Vault.SharedFolderDeleted"),
                unconfirmed: current =>
                {
                    var remaining = current.ReadItems().Collections.Select(value => value.Id).ToHashSet();
                    var removed = folders.Select(folder => folder.Id).Where(id => !remaining.Contains(id)).ToHashSet();
                    if (pinScope is { } scope) RemoveSharedFolderPins(scope, removed);
                    return removed.Count == folders.Length ? null : t.Get(bulk
                        ? "Vault.BulkDeleteSharedFoldersRefreshed" : "Vault.DeleteSharedFolderUnconfirmed");
                });
        }

        void RemoveSharedFolderPins(string scope, IReadOnlySet<Guid> removed)
        {
            var current = _preferences.PinnedSharedFolders.GetValueOrDefault(scope);
            if (current is null) return;
            var updated = current.Where(id => !removed.Contains(id)).ToArray();
            if (updated.Length == current.Length) return;
            var pins = new Dictionary<string, Guid[]>(_preferences.PinnedSharedFolders);
            if (updated.Length == 0) pins.Remove(scope);
            else pins[scope] = updated;
            PersistPreferences(_preferences with { PinnedSharedFolders = pins }, preserveNotice: true);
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
            if (UpdateSharedFolderPin(pinScope, id, pinned) && !pinned
                && visiblePage.StartsWith($"{PinnedCollectionPrefix}{id:N}/", StringComparison.Ordinal))
                setPage(contentPage);
        }

        bool UpdateSharedFolderPin(string scope, Guid id, bool pinned)
        {
            var currentPreferences = _preferences;
            var current = currentPreferences.PinnedSharedFolders.GetValueOrDefault(scope) ?? [];
            if (current.Contains(id) == pinned) return false;
            var next = new Dictionary<string, Guid[]>(currentPreferences.PinnedSharedFolders);
            var updated = pinned ? [.. current, id] : current.Where(folder => folder != id).ToArray();
            if (updated.Length == 0) next.Remove(scope);
            else next[scope] = updated;
            SavePreferences(currentPreferences with { PinnedSharedFolders = next });
            return true;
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
            ? [SidebarItem(t.Get("Common.ManageAccounts"), AppIcons.Person, Accounts), SidebarItem(t.Get("Common.Settings"), AppIcons.Settings, Settings)]
            : [], unlocked, preferences.Language);
        UseEffect(() =>
        {
            if (navigationRef.Current is not { } control) return;
            RestoreSidebarExpansion(control.MenuItems, new HashSet<string>(preferences.CollapsedSidebarGroups, StringComparer.Ordinal));
            if (control.FooterMenuItems.OfType<NavigationViewItem>().FirstOrDefault(item => Equals(item.Tag, Settings))
                is { } settings)
            {
                if (settings.Icon is not Microsoft.UI.Xaml.Controls.AnimatedIcon)
                    settings.Icon = WindowsIcons.CreateSettings();
                var hasUpdate = updateResult?.Status == UpdateCheckStatus.UpdateAvailable;
                if (hasUpdate && settings.InfoBadge is null)
                    settings.InfoBadge = new Microsoft.UI.Xaml.Controls.InfoBadge();
                else if (!hasUpdate && settings.InfoBadge is not null)
                    settings.InfoBadge = null;
            }
        }, sidebarItems, footerItems, preferences.CollapsedSidebarGroups, trayViewReleased, updateResult?.Status ?? (object)"no-update");
        UseEffect(() =>
        {
            if (AppStorage.IsPackaged && !AppStorage.IsGitHubPackage) return () => { };
            var cts = new CancellationTokenSource();
            var token = cts.Token;
            var dispatcher = window?.NativeWindow.DispatcherQueue;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(15), token).ConfigureAwait(false);
                    var result = await GitHubUpdateChecker.CheckAsync(CrashGuard.CurrentVersion, token).ConfigureAwait(false);
                    if (!token.IsCancellationRequested && result.Status == UpdateCheckStatus.UpdateAvailable)
                        dispatcher?.TryEnqueue(() =>
                        {
                            if (!token.IsCancellationRequested) setUpdateResult(result);
                        });
                }
                catch (OperationCanceledException) { }
                catch (Exception error) { CrashGuard.Record(error, "VaultWindow.AutoUpdateCheck"); }
            });
            return () => { cts.Cancel(); cts.Dispose(); };
        }, []);
        UseEffect(() =>
        {
            var standbyTimer = window?.NativeWindow.DispatcherQueue.CreateTimer();
            if (standbyTimer is not null)
                standbyTimer.IsRepeating = false;

            void OnStandbyExpired(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args)
            {
                sender.Stop();
                if (_exitRequested || _auxWindows.IsPaletteVisible || _auxWindows.PaletteWindow is null) return;
                _auxWindows.CloseStandbyPaletteWindow();
                if (!workspaceReleased.Current)
                    TrayMemory.ScheduleIdleReclaim(force: true);
            }

            void OnPaletteVisibilityChanged(bool visible)
            {
                if (standbyTimer is null) return;
                if (visible)
                {
                    standbyTimer.Stop();
                    return;
                }
                if (_exitRequested || _auxWindows.PaletteWindow is null) return;
                standbyTimer.Stop();
                standbyTimer.Interval = workspaceReleased.Current
                    ? TimeSpan.FromSeconds(3)
                    : TimeSpan.FromSeconds(15);
                standbyTimer.Start();
            }

            void OnAllAuxWindowsClosed()
            {
                if (_exitRequested) return;
                if (workspaceReleased.Current)
                {
                    WebsiteIconCache.Clear();
                    AccountAvatar.Clear();
                    ClearDateFormatCache();
                    foreach (var active in _sessions.Values) active.ReleaseTrayViewCaches();
                    if (_auxWindows.PaletteWindow is null) ScheduleTrayReclaim();
                }
                else
                {
                    TrayMemory.ScheduleIdleReclaim(force: true);
                }
            }

            if (standbyTimer is not null) standbyTimer.Tick += OnStandbyExpired;
            _auxWindows.PaletteVisibilityChanged += OnPaletteVisibilityChanged;
            _auxWindows.AllWindowsClosed += OnAllAuxWindowsClosed;
            return () =>
            {
                if (standbyTimer is not null)
                {
                    standbyTimer.Stop();
                    standbyTimer.Tick -= OnStandbyExpired;
                }
                _auxWindows.PaletteVisibilityChanged -= OnPaletteVisibilityChanged;
                _auxWindows.AllWindowsClosed -= OnAllAuxWindowsClosed;
            };
        }, window ?? (object)"no-window");

        UseEffect(() =>
        {
            if (!trayViewReleased) return () => { };
            invokingFolder.Current = null;
            _activity.Dispose();
            _sidebarDrag.Clear();
            WebsiteIconCache.Clear();
            AccountAvatar.Clear();
            ClearDateFormatCache();
            VaultActionMenu.ReleaseIdleHost((window?.NativeWindow.Content as FrameworkElement)?.XamlRoot);
            trayMenuRef.Current?.ReleaseIdleWindow();
            foreach (var active in _sessions.Values) active.ReleaseTrayViewCaches();
            ScheduleTrayReclaim();
            return CancelTrayReclaim;
        }, trayViewReleased);

        UseEffect(() =>
        {
            if (!trayViewReleased) TrayMemory.ScheduleIdleReclaim();
        }, visiblePage);

        async Task<string?> GenerateQuickPasswordAsync()
        {
            if (session is not { IsUnlocked: true } activeSession) return null;
            var expectedEpoch = _securityEpoch;
            GeneratorOptions preferred = GeneratorOptions.Default;
            try
            {
                if (await _generatorOptions.LoadAsync(activeSession, CancellationToken.None) is { } saved)
                    preferred = saved;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException
                or FormatException or System.Text.Json.JsonException or BitwardenException)
            { }

            if (_securityEpoch != expectedEpoch || !ReferenceEquals(session, activeSession) || !activeSession.IsUnlocked)
                return null;

            var policy = activeSession.GeneratorPolicy;
            var options = policy.Apply(preferred);
            var mode = policy.ModeFor(options.PasswordTab);
            if (!policy.SupportsMode(mode) || (mode == 0 && options.PasswordLength > GeneratorOptions.MaximumPasswordLength))
                return null;

            var generated = mode == 1
                ? CredentialGenerator.Passphrase(EffWords.Value, options, options.Separator)
                : CredentialGenerator.Password(options);
            _generatorHistory.Add(generated);
            CopyField(generated);
            return generated;
        }

        // Keep Command Palette & pop-out windows synchronized even when the main window is hidden in tray standby.
        if (_auxWindows.HasOpenWindows) PublishAuxSnapshot();

        if (trayViewReleased)
            return Border(null).WithKey("tray-standby").Backdrop(BackdropKind.None)
                .Background(Theme.Ref("SolidBackgroundFillColorBaseBrush")).RequestedTheme(preferences.Theme);

        var pageKey = (account?.Id ?? Guid.Empty, contentPage);
        if (!_pageScrollPositions.TryGetValue(pageKey, out var pageScroll))
            _pageScrollPositions.Add(pageKey, pageScroll = new PageScrollPosition());

        void CheckForUpdates() => CrashGuard.Run("VaultWindow.CheckForUpdates", async () =>
        {
            if (updateChecking || (AppStorage.IsPackaged && !AppStorage.IsGitHubPackage)) return;
            updateCheckCts.Current?.Cancel();
            updateCheckCts.Current?.Dispose();
            var cts = new CancellationTokenSource();
            var token = cts.Token;
            updateCheckCts.Current = cts;
            setUpdateChecking(true);
            try
            {
                var result = await GitHubUpdateChecker.CheckAsync(CrashGuard.CurrentVersion, token);
                if (!token.IsCancellationRequested && ReferenceEquals(updateCheckCts.Current, cts))
                    setUpdateResult(result);
            }
            finally
            {
                if (ReferenceEquals(updateCheckCts.Current, cts))
                {
                    updateCheckCts.Current = null;
                    setUpdateChecking(false);
                }
                cts.Dispose();
            }
        });

        void ManageSitePasskeys() => CrashGuard.Run("VaultWindow.ManageSitePasskeys", async () =>
        {
            if (!CanChangeSecurity() || !_passkeyServerAvailable || _passkeyRegistration is not { } registration) return;
            if (!await Task.Run(registration.Register))
            {
                if (IsCurrentUnlockedView()) Notify(t.Get("SitePasskeys.RegistrationFailed"), InfoBarSeverity.Error);
                return;
            }
            if (!IsCurrentUnlockedView()) return;
            _sitePasskeyDiscovery?.Signal();
            await Windows.System.Launcher.LaunchUriAsync(new Uri("ms-settings:passkeys-advancedoptions"));
        });

        Element content = contentPage switch
        {
            Settings => SettingsPage(t, preferences, next =>
            {
                if (IsCurrentUnlockedView()) SavePreferences(next);
            }, startup, ChangeStartup,
                _browserRegistrations, browserToggleRevision, enabled => ChangeBrowserIntegration(enabled),
                new BrowserLockSyncUiState(browserLockSyncConnected, browserLockSyncChecking, browserLockSyncRevision, ChangeBrowserLockSync),
                sshAgentUnavailable,
                enabled => { if (CanChangeSecurity()) SavePreferences(_preferences with { SshAgentEnabled = enabled }); },
                mode => { if (CanChangeSecurity() && _preferences.SshAgentEnabled) SavePreferences(_preferences with { SshAgentPromptMode = mode }); },
                new SecuritySettings(helloEnabled, helloRestartEnabled, pinEnabled, securityPolicy.BlocksNewPin,
                    !vaultBusy, unlocked, _vaultRevision, ChangeHello, ChangeHelloRestart, ChangePin,
                    ChangeOpenWindowShortcut, ChangeShortcut, ChangeCommandPaletteShortcut, ChangeExitAppShortcut,
                    () => setShortcutsDialogOpen(true),
                    accountTimeout, timeoutPolicy, SaveSessionTimeout,
                    capturePolicy.Failed, capturePolicy.Revision, ChangeScreenCapture, () => Navigate(DeviceRequests),
                    session?.CanChangeMasterPassword == true ? () =>
                    {
                        if (CanChangeSecurity() && session.CanChangeMasterPassword) setPasswordChangeSession(session);
                    } : null, session?.CanListAccountPasskeys == true && window?.NativeWindow is not null ? () =>
                    {
                        if (CanChangeSecurity() && session.CanListAccountPasskeys) setPasskeySession(session);
                    } : null), _passkeyServerAvailable ? ManageSitePasskeys : null, account!, pageScroll,
                _expandedSettingsSections, _sidebarDrag, change =>
                {
                    if (IsCurrentUnlockedView()) PersistPreferences(change(_preferences), preserveNotice: true);
                }, change =>
                {
                    if (!IsCurrentUnlockedView()) return;
                    SavePreferences(_preferences with
                    {
                        Accounts = _preferences.Accounts.Select(profile => profile.Id == session!.AccountId ? change(profile) : profile).ToArray(),
                    });
                }, (!AppStorage.IsPackaged || AppStorage.IsGitHubPackage)
                    ? new UpdateCheckUiState(updateChecking, updateResult, CheckForUpdates) : null,
                new DiagnosticsUiState(CrashGuard.HasCrashLog(), CrashGuard.OpenLogLocation, () =>
                {
                    if (CrashGuard.TryClearLog()) RefreshVault();
                })),
            DeviceRequests when unlocked => new ComponentElement(typeof(DeviceLoginPage),
                new DeviceLoginProps(t, account!, session!, preferences.DeviceId, deviceLoginRevision, pageScroll,
                    () => Navigate(deviceBackPage.Current), IsCurrentUnlockedView, Notify,
                    id => deviceLoginNotifications.Current?.Remove(id))).WithKey(account!.Id.ToString("N")),
            Login => new ComponentElement(typeof(LoginPage), new LoginProps(t, loginAccount, preferences.RememberedEmail, preferences.Theme,
                _client, preferences.DeviceId, startRegistration, SignIn, RequestLoginVerificationEmail, RequestPasswordHint,
                () => Navigate(HasUnlockedActiveAccount() ? Accounts : Vault), Notify, _notifications, UnlockAuthenticated))
                .WithKey(loginAccount?.Id.ToString() ?? "new-account"),
            Accounts => AccountsPage(t, preferences, pageScroll, accountStatuses, () => OpenLogin(null), SelectAccount, RemoveAccount, EditProfile, Notify),
            Generator => new ComponentElement(typeof(GeneratorPage),
                new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session!, IsCurrentUnlockedView, session!.GeneratorPolicy,
                    AliasSettings: _aliasSettings, OptionsStore: _generatorOptions, ScrollPosition: pageScroll))
                .WithKey(session!.AccountId.ToString("N")),
            Import when unlocked && session!.IsOffline => CenteredPage(Surface(VStack(16,
                Tile(AppIcons.Offline, 40), Title(t.Get("Vault.OfflineMode")),
                Description(t.Get("Vault.OperationNeedsConnection")),
                IconButton(t.Get("Vault.ReconnectAndSync"), AppIcons.Sync, () => SyncVault()).IsEnabled(!vaultBusy))).MaxWidth(440)),
            Send when session?.IsUnlocked == true => new ComponentElement(typeof(SendPage),
                new SendProps(t, session, CopyField, Notify, preferences.Theme, session.GetSendRestrictions(allowOffline: true), sendRevision, pageScroll,
                    RefreshVault, () => SyncVault(), syncing))
                .WithKey(session.AccountId.ToString("N")),
            Import or Export when unlocked => new ComponentElement(typeof(TransferPage),
                new TransferProps(t, session!, visiblePage == Export, Notify, RefreshVault, vault!, pageScroll,
                    new GeneratorProps(t, CopyField, Notify, null, preferences.Theme, session!, IsCurrentUnlockedView, session!.GeneratorPolicy)))
                .WithKey($"{session!.AccountId:N}:{visiblePage}"),
            VerificationCodes when vault is not null => CodesPage(t, session!, account!, vault, pageScroll, CopyField, Notify, preferences.Theme,
                id => OpenItemPopout(id, startInEdit: false)),
            PasswordHealth when vault is not null => new ComponentElement(typeof(PasswordHealthPage),
                new PasswordHealthProps(t, session!, account!, vault, session!.Revision, pageScroll,
                    (id, startEdit) => OpenItemPopout(id, startEdit))).WithKey(session!.AccountId.ToString("N")),
            FolderGroup when vault is not null => new ComponentElement(typeof(PersonalFoldersPage),
                new PersonalFoldersProps(t, vault, pageScroll, Navigate, () => EditFolder(Guid.Empty), canEditFolders && !vaultBusy))
                .WithKey(session!.AccountId.ToString("N")),
            SharedFoldersPageRoute when vault is not null => new ComponentElement(typeof(SharedFoldersPage),
                new SharedFoldersProps(t, vault, sharedFolderTrees, pageScroll, OpenSharedFolder, pinnedSharedFolders, SetSharedFolderPinned,
                    canCreateCollections ? () => OpenCollectionCreation(null, null) : null, OpenSharedFolderDeletion, OpenSharedFolderAccess, preferences.Material, vaultBusy))
                .WithKey(session!.AccountId.ToString("N")),
            _ when vault is not null => new ComponentElement(typeof(UnlockedVault),
                new VaultProps(t, session!, vault, account!, contentPage, _vaultBrowse, pageScroll, vaultBusy, syncing, Lock, () => SyncVault(), CopyPassword, CopyField,
                    (id, change, settled) => WriteItemMutation([id], change, settled),
                    WriteItemMutation,
                    (ids, folder, name, completed, settled) => WriteVault(
                        value => value.MoveItemsToFolderAsync(ids, folder, name, CancellationToken.None),
                        ids.Length == 1 ? t.Get("Vault.ItemMovedToFolder") : t.Get("Vault.ItemsMovedToFolder"),
                        completed, settled),
                    RunEditorSave,
                    EditFolder, OpenCollectionCreation, OpenCollectionEditor, OpenCollectionAccess, OpenCollectionDeletion,
                    Navigate, OpenSharedFolder, sharedFolderTrees, pinnedSharedFolders, SetSharedFolderPinned,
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
                    Notify, openItem, TakeVaultShortcut, new(preferences.VaultSortField, preferences.VaultSortDescending),
                    sort =>
                    {
                        if (IsCurrentUnlockedView() && !busyNow.Current)
                            PersistPreferences(_preferences with { VaultSortField = sort.Field, VaultSortDescending = sort.Descending },
                                preserveNotice: true);
                    },
                    new GeneratorProps(t, CopyField, Notify, _generatorHistory, preferences.Theme, session!, IsCurrentUnlockedView, session!.GeneratorPolicy,
                        AliasSettings: _aliasSettings, OptionsStore: _generatorOptions),
                    preferences.Material, preferences.ShowVaultQuickCopy,
                    preferences.ShowVaultModifiedColumn, preferences.ShowVaultCreatedColumn,
                    (showModified, showCreated) =>
                    {
                        if (IsCurrentUnlockedView() && !busyNow.Current)
                            PersistPreferences(_preferences with
                            {
                                ShowVaultModifiedColumn = showModified,
                                ShowVaultCreatedColumn = showCreated,
                            }, preserveNotice: true);
                    },
                    preferences.VaultPaneWidth,
                    width => SavePreferences(_preferences with { VaultPaneWidth = width }),
                    retain => retainVaultView.Current = retain,
                    preferences.OpenItemsInNewWindow,
                    OpenItemPopout, OpenDraftPopout))
                .WithKey($"{session!.AccountId:N}:{contentPage}"),
            _ when account is not null && (canUnlockWithPassword || canUnlockPasskey || canUnlockHelloRestart) =>
                new ComponentElement(typeof(CacheUnlockPage),
                new CacheUnlockProps(t, account, UnlockWithPassword, () => OpenLogin(account), vaultBusy, canUnlockWithPassword, canUnlockLive,
                    quickUnlockAvailable && helloEnabled ? () => VerifyHello(false) : canUnlockHelloRestart ? VerifyHelloRestart : null,
                    quickUnlockAvailable && pinEnabled ? () => VerifyPin(false) : null,
                    canUnlockPasskey ? UnlockWithPasskey : null)).WithKey($"unlock:{account.Id}:{renderSecurityEpoch}"),
            _ => VaultPage(t, account, () => OpenLogin(account), () => OpenLogin(null, create: true), quickUnlockAvailable && helloEnabled
                ? () => VerifyHello(false) : null, quickUnlockAvailable && pinEnabled ? () => VerifyPin(false) : null, vaultBusy),
        };

        var animated = Border(content).WithKey($"{pageKey.Item1:N}:{contentPage}:{unlocked}").Set(control =>
        {
            if (control.Transitions is null or { Count: 0 })
                control.Transitions = new TransitionCollection { new EntranceThemeTransition { FromVerticalOffset = 18 } };
        });
        void ToggleCompactMode()
        {
            if (window?.AppWindow is not { } appWindow) return;
            if (appWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Maximized } maximized)
                maximized.Restore();
            var scale = (window.NativeWindow.Content as FrameworkElement)?.XamlRoot?.RasterizationScale ?? 1d;
            var current = appWindow.Size;
            var compactThreshold = (int)Math.Round(560 * scale);
            if (current.Width <= compactThreshold && restoreSizeBeforeCompact.Current is { } saved)
            {
                restoreSizeBeforeCompact.Current = null;
                appWindow.Resize(saved);
                return;
            }
            if (current.Width > compactThreshold)
                restoreSizeBeforeCompact.Current = current;
            var compactWidth = (int)Math.Round(460 * scale);
            var compactHeight = Math.Max((int)Math.Round(680 * scale), current.Height);
            appWindow.Resize(new Windows.Graphics.SizeInt32(compactWidth, compactHeight));
        }

        var effectivePaneOpen = minimalPane ? minimalPaneOpen : preferences.PaneOpen;
        var navigation = NavigationView(sidebarItems, animated)
            .PaneDisplayMode(minimalPane ? NavigationViewPaneDisplayMode.LeftMinimal : NavigationViewPaneDisplayMode.Left)
            .CompactPaneLength(CompactSidebarWidth).OpenPaneLength(252)
            .PaneToggleButtonVisible(false)
            .TitleBarAutoPadding(false).AlwaysShowHeader(false).BackButtonVisible(false)
            .PaneFooter(SidebarBoundary())
            .FooterMenuItems(footerItems)
            .IsPaneOpen(effectivePaneOpen, open =>
            {
                if (minimalPane) setMinimalPaneOpen(open);
                else if (open != _preferences.PaneOpen) SavePreferences(_preferences with { PaneOpen = open });
            })
            .Set(control =>
            {
                // Disable NavigationView's built-in 641/1008px adaptive thresholds so they never
                // fight with our explicit 680px minimalPane switch or saved PaneOpen preference.
                if (control.CompactModeThresholdWidth != 0) control.CompactModeThresholdWidth = 0;
                if (control.ExpandedModeThresholdWidth != 0) control.ExpandedModeThresholdWidth = 0;
            })
            .ItemExpanding(tag => SaveSidebarExpansion(tag, expanded: true))
            .ItemCollapsed(tag => SaveSidebarExpansion(tag, expanded: false))
            .Ref(navigationRef);
        UseEffect(() =>
        {
            if (minimalPane && minimalPaneOpen) setMinimalPaneOpen(false);
        }, visiblePage);
        var selectedTag = visiblePage switch
        {
            Login => unlocked ? Accounts : Vault,
            DeviceRequests => Settings,
            _ => ResolveSidebarSelectedTag(visiblePage, sidebarItems, vault, sharedFolderTrees,
                StringComparer.Create(t.Culture, ignoreCase: true)),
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
                .Set(control =>
                {
                    control.IsIconVisible = notice.Severity != InfoBarSeverity.Informational;
                    UiStyle.AnnounceLive(control, notice.Message, assertive: notice.Severity == InfoBarSeverity.Error);
                }))
                .Ref(noticeSurface).OnMountAdd(surface => { if (SystemMotion.AnimationsEnabled) surface.Opacity = 0; })
                .CornerRadius(Radius).Background(Theme.Ref("SolidBackgroundFillColorBaseBrush"))
                .WithKey(notice.Id.ToString()).MaxWidth(460).HAlign(HorizontalAlignment.Right)
                .VAlign(VerticalAlignment.Bottom).Margin(20).Grid(row: 0, column: 0));
        var zoom = preferences.ZoomPercent / 100d;
        DialogChrome.WorkspaceZoom = zoom;
        void LayoutWorkspace(Canvas viewport, double width, double height)
        {
            if (viewport.Children.FirstOrDefault() is not Grid work || width <= 0 || height <= 0) return;
            var logicalWidth = width / zoom;
            var logicalHeight = height / zoom;
            if (double.IsNaN(work.Width) || Math.Abs(work.Width - logicalWidth) > 0.25) work.Width = logicalWidth;
            if (double.IsNaN(work.Height) || Math.Abs(work.Height - logicalHeight) > 0.25) work.Height = logicalHeight;
            var shouldUseMinimal = logicalWidth < 680;
            if (shouldUseMinimal != latestMinimalPane.Current)
            {
                latestMinimalPane.Current = shouldUseMinimal;
                viewport.DispatcherQueue.TryEnqueue(() =>
                {
                    var target = latestMinimalPane.Current;
                    setMinimalPane(target);
                    setMinimalPaneOpen(false);
                });
            }
            if (work.RenderTransform is not ScaleTransform scale) work.RenderTransform = scale = new ScaleTransform();
            scale.ScaleX = scale.ScaleY = zoom;
            if (viewport.Clip is not RectangleGeometry clip) viewport.Clip = clip = new RectangleGeometry();
            clip.Rect = new Windows.Foundation.Rect(0, 0, width, height);
        }

        var viewport = new CanvasElement([workspace]);
        var shell = Border(Grid(
            columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
            Header(t, account, preferences.Accounts, accountStatuses, () => OpenLogin(null), unlocked ? () => Navigate(Accounts) : null,
                unlocked ? () => Navigate(DeviceRequests) : null, unlocked ? ShowAccountFingerprint : null, SelectAccount,
                preferences.Accounts.Length > 1 && accountStatuses.Values.Contains("Accounts.StatusUnlocked") ? LockAll : null,
                () =>
                {
                    if (minimalPane)
                    {
                        var nextOpen = !(navigationRef.Current?.IsPaneOpen ?? minimalPaneOpen);
                        setMinimalPaneOpen(nextOpen);
                        if (navigationRef.Current is { } nav && nav.IsPaneOpen != nextOpen)
                            nav.IsPaneOpen = nextOpen;
                    }
                    else
                    {
                        var nextOpen = !(navigationRef.Current?.IsPaneOpen ?? _preferences.PaneOpen);
                        SavePreferences(_preferences with { PaneOpen = nextOpen });
                    }
                }, accountTrigger, window?.AppWindow, preferences,
                unlocked && preferences.CommandPaletteEnabled ? () => ToggleCommandPaletteWindow(toggleIfActive: false) : null)
                .Grid(row: 0, column: 0).WithKey("window-header"),
            viewport.Set(control => LayoutWorkspace(control, control.ActualWidth, control.ActualHeight))
                .OnSizeChanged((control, args) => LayoutWorkspace((Canvas)control, args.NewSize.Width, args.NewSize.Height))
                .Grid(row: 1, column: 0).WithKey("window-viewport"),
            newCollection is { } collection && unlocked && collection.AccountId == session!.AccountId && vault is not null
                ? new ComponentElement(typeof(NewCollectionDialog), new NewCollectionProps(t, vault, collection, preferences.Theme,
                    () => { if (IsCurrentUnlockedView()) setNewCollection(null); }, CreateSharedFolder))
                    .WithKey($"new-collection:{collection.AccountId:N}")
                : null,
            canShowCollectionAccess && collectionAccess is { } access
                ? new ComponentElement(typeof(CollectionAccessDialog), new CollectionAccessProps(t, session!, access.Folders,
                    preferences.Theme, vaultBusy, IsCurrentUnlockedView,
                    () => { if (IsCurrentUnlockedView()) setCollectionAccess(null); }, SaveCollectionAccess))
                    .WithKey($"collection-access:{access.AccountId:N}:{access.Folders[0].Id:N}:{access.Folders.Length}")
                : null,
            canShowCollectionEditor && editCollection is { } editing && vault is not null
                ? new ComponentElement(typeof(EditCollectionDialog), new EditCollectionProps(t, vault, editing.Folder, preferences.Theme,
                    () => { if (IsCurrentUnlockedView()) setEditCollection(null); }, UpdateSharedFolder))
                    .WithKey($"edit-collection:{editing.AccountId:N}:{editing.Folder.Id:N}")
                : null,
            deleteCollection is { } deleting && unlocked && deleting.AccountId == session!.AccountId
                ? ConfirmSharedFolderDeletion(t, deleting, preferences.Theme,
                    () => { if (IsCurrentUnlockedView()) setDeleteCollection(null); }, RemoveSharedFolders)
                    .WithKey("delete-collection")
                : null,
            folderDialog is { } folder && canEditFolders && folder.AccountId == session!.AccountId
                ? FolderDialog(t, folder, preferences.Theme, ChangeFolderDialog, SaveFolder, DeleteFolder)
                    .WithKey("folder-dialog")
                : null,
            passwordChangeSession is { IsUnlocked: true } changing && ReferenceEquals(changing, session) && account is not null
                ? new ComponentElement(typeof(MasterPasswordDialog), new MasterPasswordDialogProps(t, preferences.Theme, account.Email,
                    changing.ReadMasterPasswordPolicy(), changing.IsOffline,
                    IsCurrentUnlockedView, ChangeMasterPassword, () => setPasswordChangeSession(null))).WithKey("change-master-password")
                : null,
            passkeySession is { IsUnlocked: true } passkeys && ReferenceEquals(passkeys, session) && account is not null
                && window?.NativeWindow is { } passkeyWindow
                ? new ComponentElement(typeof(AccountPasskeyDialog), new AccountPasskeyDialogProps(t, preferences.Theme, passkeyWindow,
                    account, passkeys, IsCurrentUnlockedView, Notify, () => SyncVault(), () => setPasskeySession(null)))
                    .WithKey("account-passkeys")
                : null,
            accountFingerprint is { } fingerprint && CanShowAccountFingerprint(fingerprint.Session, fingerprint.Epoch)
                ? DialogChrome.Create(t, t.Get("Accounts.FingerprintPhrase"), VStack(12,
                    Description(t.Get("Accounts.FingerprintHint")),
                    Surface(BodyStrong(fingerprint.Phrase).TextWrapping().Set(control =>
                        control.FontFamily = MonoFont)),
                    IconButton(t.Get("Common.Copy"), AppIcons.Copy, () =>
                    {
                        if (CanShowAccountFingerprint(fingerprint.Session, fingerprint.Epoch)) CopyField(fingerprint.Phrase);
                    }).HAlign(HorizontalAlignment.Left)),
                    preferences.Theme, canShow: () => CanShowAccountFingerprint(fingerprint.Session, fingerprint.Epoch))
                    .Closed(_ => setAccountFingerprint(null)).WithKey("account-fingerprint")
                : null,
            sshApproval is { } request && unlocked && request.Epoch == _securityEpoch
                ? new ComponentElement(typeof(SshApprovalDialog), new SshApprovalProps(t, preferences.Theme, request))
                    .WithKey(request.Id.ToString("N")) : null,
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
            shortcutsDialogOpen && unlocked
                ? ShortcutsDialog(t, preferences.CommandPaletteEnabled,
                    preferences.EffectiveOpenWindowShortcut?.KeyParts,
                    preferences.EffectiveCommandPaletteShortcut?.KeyParts,
                    preferences.EffectiveQuickLockShortcut?.KeyParts,
                    preferences.EffectiveExitAppShortcut?.KeyParts,
                    preferences.Theme,
                    () => setShortcutsDialogOpen(false)).WithKey("shortcuts-dialog")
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
                .WithKey("reload-confirmation") : null))
            .RequestedTheme(preferences.Theme).Set(control =>
            {
                _activity.Attach(control);
                DesktopAccelerators.Update(control,
                [
                    new(VirtualKey.K, () => ToggleCommandPaletteWindow(toggleIfActive: false), Enabled: unlocked && preferences.CommandPaletteEnabled),
                    new(VirtualKey.L, Lock, Enabled: unlocked),
                    new(VirtualKey.F5, () => SyncVault(), Enabled: unlocked && !vaultBusy && !_vaultOperations.IsPending, Control: false),
                    new(VirtualKey.S, () => SyncVault(), Enabled: unlocked && !vaultBusy && !_vaultOperations.IsPending, Shift: true),
                    new(DesktopAccelerators.Comma, () => Navigate(Settings), Enabled: unlocked),
                    new(VirtualKey.G, () => Navigate(Generator), Enabled: unlocked),
                    new(VirtualKey.F, () => RouteVaultShortcut(VaultShortcut.FocusSearch), Enabled: canRouteVaultShortcut),
                    new(VirtualKey.N, () => RouteVaultShortcut(VaultShortcut.NewLogin), Enabled: canRouteVaultShortcut
                        && !vaultBusy && session is { } shortcutSession
                        && (shortcutSession.CanWriteLegacyActions || shortcutSession.CanCreatePersonalBlobItems || vault?.Collections.Any(folder => folder.CanAddItems) == true)),
                    new(DesktopAccelerators.Plus, () => ChangeZoom(_preferences.ZoomPercent + Preferences.ZoomStep), Enabled: unlocked),
                    new(DesktopAccelerators.Plus, () => ChangeZoom(_preferences.ZoomPercent + Preferences.ZoomStep), Enabled: unlocked, Shift: true),
                    new(VirtualKey.Add, () => ChangeZoom(_preferences.ZoomPercent + Preferences.ZoomStep), Enabled: unlocked),
                    new(DesktopAccelerators.Minus, () => ChangeZoom(_preferences.ZoomPercent - Preferences.ZoomStep), Enabled: unlocked),
                    new(VirtualKey.Subtract, () => ChangeZoom(_preferences.ZoomPercent - Preferences.ZoomStep), Enabled: unlocked),
                    new(VirtualKey.Number0, () => ChangeZoom(Preferences.DefaultZoom), Enabled: unlocked),
                    new(VirtualKey.NumberPad0, () => ChangeZoom(Preferences.DefaultZoom), Enabled: unlocked),
                    new(VirtualKey.R, () => { if (IsCurrentUnlockedView()) setConfirmReload(true); },
                        Enabled: unlocked && !vaultBusy && !_vaultOperations.IsPending, Shift: true),
                    new(VirtualKey.Q, Exit),
                    new(VirtualKey.W, () => { if (_preferences.CloseToTray) HideToTray(); else Exit(); }),
                    new(VirtualKey.M, () =>
                    {
                        try { (window?.AppWindow.Presenter as OverlappedPresenter)?.Minimize(); }
                        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                    }),
                    new(VirtualKey.M, HideToTray, Enabled: !_preferences.HideTrayIcon, Shift: true),
                    new(VirtualKey.T, () =>
                    {
                        try
                        {
                            if (window?.AppWindow.Presenter is OverlappedPresenter presenter)
                                presenter.IsAlwaysOnTop = !presenter.IsAlwaysOnTop;
                        }
                        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                    }, Shift: true),
                    new(VirtualKey.C, ToggleCompactMode, Shift: true),
                    new(VirtualKey.F11, () =>
                    {
                        try
                        {
                            if (window?.AppWindow is { } app)
                                app.SetPresenter(app.Presenter.Kind == AppWindowPresenterKind.FullScreen
                                    ? AppWindowPresenterKind.Default : AppWindowPresenterKind.FullScreen);
                        }
                        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
                    }, Control: false),
                ]);
            });
        return shell.Backdrop(preferences.WindowBackdrop).Background(Theme.Ref(preferences.Material == Material.Solid
            ? "SolidBackgroundFillColorBaseBrush" : "SubtleFillColorTransparentBrush"));
    }
}
