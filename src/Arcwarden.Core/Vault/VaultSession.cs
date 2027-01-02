using System.Security.Cryptography;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Arcwarden.Core;

public sealed record VaultItem(Guid Id, string Name, int Type, string? UserName, string? Website, bool CanCopyPassword, bool HasTotp,
    bool Favorite, Guid? FolderId, bool IsArchived, bool IsDeleted, bool Editable, bool CanModify,
    DateTimeOffset? Modified = null, DateTimeOffset? Created = null, bool CanRead = false, bool HasPasswordHistory = false,
    bool RequiresMasterPassword = false, Guid? OrganizationId = null, string? OrganizationName = null,
    IReadOnlyList<Guid>? CollectionIds = null, VaultItemPermissions? Permissions = null, IReadOnlyList<string>? CopyFields = null,
    bool CanLoadWebsiteIcon = true, bool CanShare = false, bool IsUnassignedOrganizationItem = false)
{
    public bool CanFavorite => Permissions?.Favorite ?? CanModify;
    public bool CanArchive => Permissions?.Archive ?? CanModify;
    public bool CanDelete => Permissions?.Delete ?? CanModify;
    public bool CanRestore => Permissions?.Restore ?? CanModify;
    public bool CanEditAttachments => Permissions?.Attachments ?? CanModify;
    public bool CanDeleteAttachments => CanEditAttachments && CanDelete;
    public bool CanReadSensitive => Permissions?.Secrets ?? CanRead;
    public bool CanClone => Editable && CanReadSensitive;
}
public sealed record VaultFolder(Guid Id, string Name);
public sealed record VaultItems(IReadOnlyList<VaultItem> Items, IReadOnlyList<VaultFolder> Folders, int Unavailable)
{
    public IReadOnlyList<VaultOrganization> Organizations { get; init; } = [];
    public IReadOnlyList<VaultCollection> Collections { get; init; } = [];
}
internal sealed record VaultSnapshot(Guid UserId, JsonElement Body);

public sealed partial class VaultSession : IDisposable
{
    private readonly BitwardenClient _client;
    private readonly AccountProfile _account;
    private readonly object _state = new();
    private readonly SemaphoreSlim _syncGate = new(1);
    private VaultSnapshot _snapshot;
    private Dictionary<Guid, JsonElement> _cipherIndex;
    private JsonElement[] _unindexedCiphers;
    private int _cipherChangesSinceSync;
    private string _accessToken;
    private string? _refreshToken;
    private string _wrappedKey;
    private readonly KdfParameters? _unlockKdf;
    private readonly byte[] _unlockKeyDigest;
    private ProcessProtectedKey? _key;
    private ProcessProtectedKey? _inactiveKey;
    private bool _viewActive = true;
    private int _revision;
    private DateTimeOffset _lastSynced = DateTimeOffset.UtcNow;
    private bool _disposed;
    private bool _offline;
    private V2AccountKeys? _v2Keys;
    private ulong _accountSecurityVersion;

    internal VaultSession(BitwardenClient client, AccountProfile account, string token, string? refreshToken,
        VaultSnapshot snapshot, byte[] key, string wrappedKey, KdfParameters? unlockKdf = null, V2AccountKeys? v2Keys = null,
        bool preserveConfiguredPin = false)
    {
        if (key.Length > 64)
        {
            _v2Keys = v2Keys ?? throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
            _accountSecurityVersion = _v2Keys.Verify(key, account.MinimumSecurityVersion);
        }
        else if (account.MinimumSecurityVersion != 0 || v2Keys is not null)
            throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
        _client = client;
        _account = account;
        _accessToken = token;
        _refreshToken = refreshToken;
        _snapshot = snapshot;
        (_cipherIndex, _unindexedCiphers) = IndexCiphers(snapshot.Body);
        _key = ProcessProtectedKey.Seal(key) ?? throw new CryptographicException("Could not protect the session key.");
        _unlockKeyDigest = SHA256.HashData(key);
        CryptographicOperations.ZeroMemory(key);
        _wrappedKey = wrappedKey;
        _unlockKdf = unlockKdf;
        RefreshSessionSecurityPolicy(preserveConfiguredPin);
        RefreshGeneratorPolicy();
    }

    public Guid AccountId => _account.Id;
    public Guid UserId => _snapshot.UserId;
    public bool IsUnlocked { get { lock (_state) return _key is not null; } }
    internal bool HasUnlockedSession { get { lock (_state) return _key is not null || _inactiveKey is not null; } }
    public bool IsOffline { get { lock (_state) return _offline; } }
    public bool CanWriteLegacyActions { get { lock (_state) return _v2Keys is null; } }
    public bool CanWriteFolders { get { lock (_state) return !_offline && (_v2Keys is null || WritesPersonalBlobs); } }
    public ulong AccountSecurityVersion { get { lock (_state) return _accountSecurityVersion; } }

    private byte[] RequireVaultKey()
    {
        var key = ExportUnlockKey() ?? throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (key.Length is 32 or 64 || _v2Keys is not null) return key;
        CryptographicOperations.ZeroMemory(key);
        throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
    }
    public bool HasMasterPassword => _unlockKdf is not null;
    public int Revision { get { lock (_state) return _revision; } }
    public DateTimeOffset LastSynced { get { lock (_state) return _lastSynced; } }

    public byte[]? ExportUnlockKey()
    {
        lock (_state) return _key?.Open();
    }

    public async Task<bool> VerifyMasterPasswordAsync(string password, CancellationToken cancellation)
    {
        string wrapped;
        bool allowV2;
        if (_unlockKdf is not { } kdf) return false;
        lock (_state)
        {
            if (_key is null) return false;
            wrapped = _wrappedKey;
            allowV2 = _v2Keys is not null;
        }
        var unwrapped = await TryUnwrapMasterPasswordAsync(password, wrapped, kdf, allowV2, cancellation).ConfigureAwait(false);
        if (unwrapped is null) return false;
        byte[]? current = null;
        try
        {
            current = ExportUnlockKey();
            return current is not null && CryptographicOperations.FixedTimeEquals(current, unwrapped);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unwrapped);
            if (current is not null) CryptographicOperations.ZeroMemory(current);
        }
    }

    private static async Task<byte[]?> TryUnwrapMasterPasswordAsync(string password, string wrapped, KdfParameters kdf,
        bool allowV2, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var secret = Encoding.UTF8.GetBytes(password);
        byte[]? master = null;
        try
        {
            master = await BitwardenCrypto.DeriveMasterKeyAsync(secret, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            return BitwardenCrypto.UnwrapUserKey(wrapped, master, allowV2: allowV2);
        }
        catch (Exception error) when (error is CryptographicException or FormatException or ArgumentException
            or BitwardenException { Problem: BitwardenProblem.UnsupportedEncryption })
        { return null; }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
        }
    }

    public async Task<bool> UnlockWithMasterPasswordAsync(string password, CancellationToken cancellation)
    {
        string wrapped;
        long epoch;
        bool allowV2;
        if (_unlockKdf is not { } kdf) return false;
        lock (_state)
        {
            if (_disposed || !_viewActive || _key is not null) return false;
            wrapped = _wrappedKey;
            epoch = _itemAccessEpoch;
            allowV2 = _v2Keys is not null;
        }

        var unwrapped = await TryUnwrapMasterPasswordAsync(password, wrapped, kdf, allowV2, cancellation).ConfigureAwait(false);
        if (unwrapped is null) return false;
        try
        {
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                return _key is null && _itemAccessEpoch == epoch && Unlock(unwrapped);
            }
        }
        finally { CryptographicOperations.ZeroMemory(unwrapped); }
    }

    public bool Unlock(ReadOnlySpan<byte> key)
    {
        lock (_state)
        {
            if (_disposed || !_viewActive || (_v2Keys is null) != (key.Length is 32 or 64)) return false;
            if (_key is not null) return true;

            // A validly padded legacy CBC envelope does not authenticate the unwrapped key.
            Span<byte> digest = stackalloc byte[32];
            SHA256.HashData(key, digest);
            var matches = CryptographicOperations.FixedTimeEquals(digest, _unlockKeyDigest);
            CryptographicOperations.ZeroMemory(digest);
            if (!matches) return false;
            if (_v2Keys is not null)
            {
                try { _v2Keys.Verify(key, _accountSecurityVersion); }
                catch (Exception error) when (error is CryptographicException or FormatException) { return false; }
            }
            _key = ProcessProtectedKey.Seal(key);
            return _key is not null;
        }
    }

    public void Lock()
    {
        lock (_state)
        {
            _key?.Dispose();
            _key = null;
            _inactiveKey?.Dispose();
            _inactiveKey = null;
            ClearViewStateLocked();
        }
    }

    internal void DeactivateView()
    {
        lock (_state)
        {
            if (_disposed || !_viewActive) return;
            _viewActive = false;
            // Park the protected key outside all read, write, browser and SSH credential paths.
            _inactiveKey = _key;
            _key = null;
            ClearViewStateLocked();
        }
    }

    internal void ActivateView()
    {
        lock (_state)
        {
            if (_disposed || _viewActive) return;
            _viewActive = true;
            _key = _inactiveKey;
            _inactiveKey = null;
        }
    }

    internal void ReleaseTrayViewCaches()
    {
        lock (_state)
        {
            if (_disposed) return;
            _displayedItems = null;
            _displayDelta = null;
            ClearAdvancedSearchIndexLocked();
            _reusedPasswords = null;
            _passwordHealthReport = null;
        }
    }

    private void ClearViewStateLocked()
    {
        _displayedItems = null;
        _displayDelta = null;
        ClearAdvancedSearchIndexLocked();
        _reusedPasswords = null;
        _passwordHealthReport = null;
        ClearPasswordExposureLocked();
        ClearOrganizationKeys();
        _itemGrants.Clear();
        _itemGrantCounts.Clear();
        _itemAccessEpoch++;
        _revision++;
    }

    public void Dispose()
    {
        lock (_state)
        {
            _disposed = true;
            Lock();
            _accessToken = "";
            _refreshToken = null;
            _snapshot = new VaultSnapshot(_snapshot.UserId, default);
            _cipherIndex.Clear();
            _pendingChanges.Clear();
            _hasLocalCacheChanges = false;
            _updatedFolders = null;
            _unindexedCiphers = [];
            _wrappedKey = "";
            CryptographicOperations.ZeroMemory(_unlockKeyDigest);
        }
    }

    internal string? NotificationAccessToken()
    {
        lock (_state) return _key is null || _offline || _disposed ? null : _accessToken;
    }

    public async Task SyncAsync(CancellationToken cancellation)
    {
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        try
        {
            for (var pass = 0; pass < 4; pass++)
            {
                await FlushPendingChangesAsync(epoch, cancellation).ConfigureAwait(false);
                var applied = false;
                await WithAccessAsync(token => _client.FetchAuthenticatedVaultAsync(_account, token, _v2Keys is not null, cancellation),
                    cancellation, result => applied = ApplySnapshot(result.Snapshot, result.Keys, epoch, cancellation),
                    allowOffline: true, allowV2: true).ConfigureAwait(false);
                if (applied) return;
            }
        }
        catch (HttpRequestException error) when (error.StatusCode is null)
        {
            MarkSyncOffline(epoch);
            throw;
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            MarkSyncOffline(epoch);
            throw;
        }
    }

    private void MarkSyncOffline(long epoch)
    {
        lock (_state)
        {
            if (_disposed || _key is null || epoch != _itemAccessEpoch) return;
            _offline = true;
            ClearAdvancedSearchIndexLocked();
            _revision++;
        }
    }

    private bool ApplySnapshot(VaultSnapshot snapshot, V2AccountKeys? keys, long epoch, CancellationToken cancellation)
    {
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (_disposed || _key is null || epoch != _itemAccessEpoch) return true;
            if (_pendingChanges.Count > 0) return false;
            var latestKey = BitwardenClient.SnapshotWrappedKey(snapshot);
            if (snapshot.UserId != _snapshot.UserId || (latestKey is not null && latestKey != _wrappedKey))
            {
                Dispose();
                throw new BitwardenException(BitwardenProblem.SessionExpired);
            }
            if (_v2Keys is not null)
            {
                var userKey = _key.Open() ?? throw new BitwardenException(BitwardenProblem.SessionExpired);
                try
                {
                    if (keys is null) throw new CryptographicException();
                    BitwardenClient.VerifyV2KeyId(snapshot.Body.Object("userDecryption"), "userKeyId", userKey);
                    if (keys != _v2Keys)
                    {
                        _accountSecurityVersion = keys.Verify(userKey, _accountSecurityVersion);
                        _v2Keys = keys;
                    }
                }
                catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException)
                {
                    Dispose();
                    throw new BitwardenException(BitwardenProblem.SessionExpired);
                }
                finally { CryptographicOperations.ZeroMemory(userKey); }
            }
            _snapshot = snapshot;
            RefreshSessionSecurityPolicy(_sessionSecurityPolicy.AllowsConfiguredPin);
            RefreshGeneratorPolicy();
            ClearOrganizationKeys();
            (_cipherIndex, _unindexedCiphers) = IndexCiphers(snapshot.Body);
            _cipherChangesSinceSync = 0;
            _folderChangesSinceSync = 0;
            _updatedFolders = null;
            ClearAdvancedSearchIndexLocked();
            _lastSynced = DateTimeOffset.UtcNow;
            _offline = false;
            _hasLocalCacheChanges = false;
            _revision++;
            return true;
        }
    }


    private async Task<T> WithAccessAsync<T>(Func<string, Task<T>> operation, CancellationToken cancellation,
        Action<T>? apply = null, bool allowOffline = false, bool allowV2 = false, long? accessEpoch = null)
    {
        await _syncGate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            string token;
            string? refresh;
            lock (_state)
            {
                if (_disposed || _key is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
                if (_offline && !allowOffline) throw new BitwardenException(BitwardenProblem.Offline);
                if (_v2Keys is not null && !allowV2) throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
                if (accessEpoch is { } expected && expected != _itemAccessEpoch) throw new VaultInputException();
                token = _accessToken;
                refresh = _refreshToken;
            }
            T result;
            try { result = await operation(token).ConfigureAwait(false); }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired && refresh is not null)
            {
                var tokens = await _client.TokenAsync(_account, new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token",
                    ["client_id"] = "desktop",
                    ["refresh_token"] = refresh,
                }, null, cancellation).ConfigureAwait(false);
                token = tokens.Text("access_token") ?? throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                lock (_state)
                {
                    if (_disposed) throw new BitwardenException(BitwardenProblem.SessionExpired);
                    _accessToken = token;
                    _refreshToken = tokens.Text("refresh_token") ?? refresh;
                    if (_key is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
                    if (accessEpoch is { } expected && expected != _itemAccessEpoch) throw new VaultInputException();
                }
                result = await operation(token).ConfigureAwait(false);
            }
            apply?.Invoke(result);
            return result;
        }
        finally { _syncGate.Release(); }
    }

    public IReadOnlyList<VaultFolder> ReadFolders()
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return [];
            try { return ReadFolders(vaultKey); }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private IReadOnlyList<VaultFolder> ReadFolders(byte[] vaultKey, Guid? only = null)
    {
        var folders = new List<VaultFolder>();
        var seen = new HashSet<Guid>();
        foreach (var folder in CurrentFolderRecords)
        {
            try
            {
                if (Guid.TryParse(folder.Text("id"), out var id) && (only is null || only == id)
                    && seen.Add(id)
                    && BitwardenCrypto.DecryptText(folder.Text("name"), vaultKey) is { Length: > 0 } name)
                    folders.Add(new VaultFolder(id, name));
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException) { }
        }
        return folders.OrderBy(folder => folder.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    public string? ReadPassword(Guid id)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (!CanReadSecrets(cipher) || cipher.Number("type") != 1 || _key?.Open() is not { } vaultKey) return null;
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, 1);
                return content.Read(content.TypeData(1).Text("password"));
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    public TotpCode? ReadTotp(Guid id, DateTimeOffset now)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (!CanReadSecrets(cipher) || cipher.Number("type") != 1 || _key?.Open() is not { } vaultKey) return null;
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, 1);
                var secret = content.Read(content.TypeData(1).Text("totp"));
                return secret is null ? null : Totp.Generate(secret, now);
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    public string? ReadTotpUri(Guid id)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (!CanReadSecrets(cipher) || cipher.Number("type") != 1 || _key?.Open() is not { } vaultKey) return null;
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, 1);
                var secret = content.Read(content.TypeData(1).Text("totp"));
                if (string.IsNullOrWhiteSpace(secret)) return null;
                var name = content.Read(cipher.Text("name"));
                var username = content.Read(content.TypeData(1).Text("username"));
                return Totp.BuildOtpAuthUri(secret, name, username);
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }


    private static DateTimeOffset? ItemDate(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date) ? date : null;

    private JsonElement FindCipher(Guid id) => _cipherIndex.GetValueOrDefault(id);

    private JsonElement[]? SnapshotCipherChanges() =>
        _cipherChangesSinceSync == 0 ? null : [.. _cipherIndex.Values, .. _unindexedCiphers];

    private static (Dictionary<Guid, JsonElement> Indexed, JsonElement[] Unindexed) IndexCiphers(JsonElement body)
    {
        var result = new Dictionary<Guid, JsonElement>();
        var duplicates = new HashSet<Guid>();
        var count = 0;
        foreach (var cipher in body.Array("ciphers"))
        {
            count++;
            if (!Guid.TryParse(cipher.Text("id"), out var id) || id == Guid.Empty || duplicates.Contains(id)) continue;
            if (!result.TryAdd(id, cipher)) { result.Remove(id); duplicates.Add(id); }
        }
        JsonElement[] unindexed = count == result.Count ? [] : body.Array("ciphers")
            .Where(cipher => !Guid.TryParse(cipher.Text("id"), out var id) || !result.ContainsKey(id)).ToArray();
        return (result, unindexed);
    }

    private bool HasReadPermission(JsonElement cipher) => cipher.ValueKind == JsonValueKind.Object
        && HasOrganizationAccess(cipher) && ItemReprompt(cipher) is 0 or 1
        && (UnassignedOwner(cipher) is not { } organization || CanViewUnassigned(organization))
        && (cipher.Text("organizationId") is not null || CanViewPasswords(cipher))
        && cipher.Field("partialData").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

    private bool CanReadItem(JsonElement cipher) => HasReadPermission(cipher)
        && (ItemReprompt(cipher) == 0 || Guid.TryParse(cipher.Text("id"), out var id) && _itemGrantCounts.GetValueOrDefault(id) > 0);

    private bool CanReadSecrets(JsonElement cipher) => CanReadItem(cipher) && CanViewPasswords(cipher);

    private static int ItemReprompt(JsonElement cipher) => cipher.Field("reprompt") is var value
        && value.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null)
            ? value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var mode) ? mode : -1 : 0;

}
