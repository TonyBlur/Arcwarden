using System.Security.Cryptography;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Bytewarden.Core;

public sealed record VaultItem(Guid Id, string Name, int Type, string? UserName, string? Website, bool CanCopyPassword, bool HasTotp,
    bool Favorite, Guid? FolderId, bool IsArchived, bool IsDeleted, bool Editable, bool CanModify,
    DateTimeOffset? Modified = null, DateTimeOffset? Created = null, bool CanRead = false, bool HasPasswordHistory = false,
    bool RequiresMasterPassword = false, Guid? OrganizationId = null, string? OrganizationName = null,
    IReadOnlyList<Guid>? CollectionIds = null, VaultItemPermissions? Permissions = null, IReadOnlyList<string>? CopyFields = null,
    bool CanLoadWebsiteIcon = true, bool CanShare = false)
{
    public bool CanFavorite => Permissions?.Favorite ?? CanModify;
    public bool CanArchive => Permissions?.Archive ?? CanModify;
    public bool CanDelete => Permissions?.Delete ?? CanModify;
    public bool CanRestore => Permissions?.Restore ?? CanModify;
    public bool CanEditAttachments => Permissions?.Attachments ?? CanModify;
    public bool CanDeleteAttachments => CanEditAttachments && CanDelete;
    public bool CanReadSensitive => Permissions?.Secrets ?? CanRead;
    public bool CanClone => Editable;
}
public sealed record VaultFolder(Guid Id, string Name);
public sealed record VaultItems(IReadOnlyList<VaultItem> Items, IReadOnlyList<VaultFolder> Folders, int Unavailable)
{
    public IReadOnlyList<VaultOrganization> Organizations { get; init; } = [];
    public IReadOnlyList<VaultCollection> Collections { get; init; } = [];
    internal IReadOnlyDictionary<Guid, VaultSearchFields> SearchFields { get; init; } = new Dictionary<Guid, VaultSearchFields>();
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
    private string _accessToken;
    private string? _refreshToken;
    private string _wrappedKey;
    private readonly KdfParameters? _unlockKdf;
    private ProcessProtectedKey? _key;
    private int _revision;
    private DateTimeOffset _lastSynced = DateTimeOffset.UtcNow;
    private bool _disposed;
    private bool _offline;
    private V2AccountKeys? _v2Keys;
    private ulong _accountSecurityVersion;

    internal VaultSession(BitwardenClient client, AccountProfile account, string token, string? refreshToken,
        VaultSnapshot snapshot, byte[] key, string wrappedKey, KdfParameters? unlockKdf = null, V2AccountKeys? v2Keys = null)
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
        _cipherIndex = IndexCiphers(snapshot.Body);
        _key = ProcessProtectedKey.Seal(key) ?? throw new CryptographicException("Could not protect the session key.");
        CryptographicOperations.ZeroMemory(key);
        _wrappedKey = wrappedKey;
        _unlockKdf = unlockKdf;
    }

    public Guid AccountId => _account.Id;
    public Guid UserId => _snapshot.UserId;
    public bool IsUnlocked { get { lock (_state) return _key is not null; } }
    public bool IsOffline { get { lock (_state) return _offline; } }
    public bool CanWriteLegacyActions { get { lock (_state) return !_offline && _v2Keys is null; } }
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
        lock (_state)
        {
            if (_key is null || _unlockKdf is null) return false;
            wrapped = _wrappedKey;
        }
        var secret = Encoding.UTF8.GetBytes(password);
        byte[]? master = null;
        byte[]? unwrapped = null;
        byte[]? current = null;
        try
        {
            master = await BitwardenCrypto.DeriveMasterKeyAsync(secret, _unlockKdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            unwrapped = BitwardenCrypto.UnwrapUserKey(wrapped, master, allowV2: _v2Keys is not null);
            current = ExportUnlockKey();
            return current is not null && CryptographicOperations.FixedTimeEquals(current, unwrapped);
        }
        catch (Exception error) when (error is CryptographicException
            or BitwardenException { Problem: BitwardenProblem.UnsupportedEncryption })
        { return false; }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
            if (unwrapped is not null) CryptographicOperations.ZeroMemory(unwrapped);
            if (current is not null) CryptographicOperations.ZeroMemory(current);
        }
    }

    public bool Unlock(ReadOnlySpan<byte> key)
    {
        lock (_state)
        {
            if (_disposed || (_v2Keys is null) != (key.Length is 32 or 64)) return false;
            if (_key is null && _v2Keys is not null)
            {
                try { _v2Keys.Verify(key, _accountSecurityVersion); }
                catch (Exception error) when (error is CryptographicException or FormatException) { return false; }
            }
            _key ??= ProcessProtectedKey.Seal(key);
            return _key is not null;
        }
    }

    public void Lock()
    {
        lock (_state)
        {
            _key?.Dispose();
            _key = null;
            ClearOrganizationKeys();
            _itemGrants.Clear();
            _itemGrantCounts.Clear();
            _itemAccessEpoch++;
            _revision++;
        }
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
            _wrappedKey = "";
        }
    }

    public async Task SyncAsync(CancellationToken cancellation)
    {
        try
        {
            await WithAccessAsync(async token =>
            {
                var snapshot = await _client.FetchVaultAsync(_account, token, cancellation).ConfigureAwait(false);
                var keys = _v2Keys is null ? null
                    : await _client.FetchV2AccountKeysAsync(_account, token, cancellation).ConfigureAwait(false);
                return (snapshot, keys);
            }, cancellation, result => ApplySnapshot(result.snapshot, result.keys),
                allowOffline: true, allowV2: true).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            lock (_state) { if (!_disposed && _key is not null) { _offline = true; _revision++; } }
            throw;
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            lock (_state) { if (!_disposed && _key is not null) { _offline = true; _revision++; } }
            throw;
        }
    }

    private void ApplySnapshot(VaultSnapshot snapshot, V2AccountKeys? keys)
    {
        lock (_state)
        {
            if (_disposed || _key is null) return;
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
            ClearOrganizationKeys();
            _cipherIndex = IndexCiphers(snapshot.Body);
            _lastSynced = DateTimeOffset.UtcNow;
            _offline = false;
            _revision++;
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
                token = tokens.Text("access_token") ?? throw new BitwardenException(BitwardenProblem.SessionExpired);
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

    public VaultItems ReadItems() => ReadItems(includeSearchFields: false);

    internal VaultItems ReadItems(bool includeSearchFields)
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return new([], [], 0);
            try { return ReadItems(vaultKey, includeSearchFields); }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private VaultItems ReadItems(byte[] vaultKey, bool includeSearchFields)
    {
        EnsureOrganizationKeys(vaultKey);
        var items = new List<VaultItem>();
        var searchFields = new Dictionary<Guid, VaultSearchFields>();
        var canShareItems = (vaultKey.Length == 64 || _v2Keys is not null) && ItemShareRules().Allowed;
        var unavailable = 0;

        foreach (var cipher in _snapshot.Body.Array("ciphers"))
        {
            try
            {
                if (cipher.Field("partialData").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                { unavailable++; continue; }
                if (!Guid.TryParse(cipher.Text("id"), out var id) || !_cipherIndex.ContainsKey(id))
                { unavailable++; continue; }

                var type = cipher.Number("type");
                using var content = OpenCipherContent(cipher, vaultKey, type);
                if (content.Properties.Text("name") is not { } name)
                { unavailable++; continue; }
                var login = type == 1 ? content.TypeData(type) : default;
                var requireUriChecksum = _accountSecurityVersion >= 2 && !content.IsBlob;
                var website = requireUriChecksum
                    ? login.Array("uris").Select(entry => content.ReadUri(entry, requireChecksum: true)).FirstOrDefault(uri => uri is not null)
                    : content.Read(login.Array("uris").FirstOrDefault().Text("uri") ?? login.Text("uri"));
                var canLoadIcon = !requireUriChecksum || website is not null;
                var canWrite = !_offline && SupportsItemManagement(cipher);
                var canWriteContent = _v2Keys is null || content.IsBlob || content.HasAuthenticatedFieldKey;
                var canRead = HasReadPermission(cipher);
                var canViewSecrets = canRead && CanViewPasswords(cipher);
                var organization = Guid.TryParse(cipher.Text("organizationId"), out var orgId) ? orgId : (Guid?)null;
                var canDelete = canRead && AllowsMutation(cipher, VaultMutation.Trash);
                var canRestore = canRead && AllowsMutation(cipher, VaultMutation.Restore);
                items.Add(new VaultItem(id, content.Read(name) ?? "", type, content.Read(login.Text("username")),
                    website, canViewSecrets && login.Text("password") is { Length: > 0 },
                    canViewSecrets && login.Text("totp") is { Length: > 0 },
                    cipher.Field("favorite").ValueKind == JsonValueKind.True,
                    Guid.TryParse(cipher.Text("folderId"), out var folderId) ? folderId : null,
                    cipher.Field("archivedDate").ValueKind == JsonValueKind.String,
                    cipher.Field("deletedDate").ValueKind == JsonValueKind.String,
                    !_offline && canViewSecrets && canWriteContent && CanEditVaultItem(cipher, type), canWrite && canRead,
                    ItemDate(cipher.Text("revisionDate")), ItemDate(cipher.Text("creationDate")), canRead,
                    canViewSecrets && content.Properties.Array("passwordHistory").Any(), ItemReprompt(cipher) == 1,
                    organization, organization is { } owner ? _organizations.GetValueOrDefault(owner).Text("name") : null,
                    CollectionIds(cipher), new(canWrite && canRead, canWrite && canRead && AllowsMutation(cipher, VaultMutation.Archive),
                        canWrite && canDelete, canWrite && canRestore, canWrite && canViewSecrets && canWriteContent && SupportsAttachmentWrites(cipher), canViewSecrets),
                    IsSupportedItemType(type) ? QuickCopyFields[type - 1].Where(field => canRead && (canViewSecrets || !IsSensitiveField(field))
                        && content.Text(field == "notes" ? content.Properties : content.TypeData(type), field) is { Length: > 0 }).ToArray() : [],
                    CanLoadWebsiteIcon: canLoadIcon, CanShare: canShareItems && CanShareCipher(cipher)));
                // Search results must not reveal content protected by a per-item re-prompt.
                if (includeSearchFields && canRead && ItemReprompt(cipher) == 0 && IsSupportedItemType(type))
                    searchFields.Add(id, ReadSearchFields(content, type, canViewSecrets, requireUriChecksum, website));
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
            {
                unavailable++;
            }
        }
        return new(items.OrderBy(item => item.Name, StringComparer.CurrentCultureIgnoreCase).ToArray(),
            ReadFolders(vaultKey), unavailable)
        {
            Organizations = _organizations.Select(pair => new VaultOrganization(pair.Key, pair.Value.Text("name") ?? ""))
                .OrderBy(organization => organization.Name, StringComparer.CurrentCultureIgnoreCase).ToArray(),
            Collections = ReadCollections(),
            SearchFields = searchFields,
        };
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
        foreach (var folder in _snapshot.Body.Array("folders"))
        {
            try
            {
                if (Guid.TryParse(folder.Text("id"), out var id) && (only is null || only == id)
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


    private static DateTimeOffset? ItemDate(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date) ? date : null;

    private JsonElement FindCipher(Guid id) => _cipherIndex.GetValueOrDefault(id);

    private static Dictionary<Guid, JsonElement> IndexCiphers(JsonElement body)
    {
        var result = new Dictionary<Guid, JsonElement>();
        var duplicates = new HashSet<Guid>();
        foreach (var cipher in body.Array("ciphers"))
        {
            if (!Guid.TryParse(cipher.Text("id"), out var id) || duplicates.Contains(id)) continue;
            if (!result.TryAdd(id, cipher)) { result.Remove(id); duplicates.Add(id); }
        }
        return result;
    }

    private bool HasReadPermission(JsonElement cipher) => cipher.ValueKind == JsonValueKind.Object
        && HasOrganizationAccess(cipher) && ItemReprompt(cipher) is 0 or 1
        && (cipher.Text("organizationId") is not null || CanViewPasswords(cipher))
        && cipher.Field("partialData").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

    private bool CanReadItem(JsonElement cipher) => HasReadPermission(cipher)
        && (ItemReprompt(cipher) == 0 || Guid.TryParse(cipher.Text("id"), out var id) && _itemGrantCounts.GetValueOrDefault(id) > 0);

    private bool CanReadSecrets(JsonElement cipher) => CanReadItem(cipher) && CanViewPasswords(cipher);

    private static int ItemReprompt(JsonElement cipher) => cipher.Field("reprompt") is var value
        && value.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null)
            ? value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var mode) ? mode : -1 : 0;

}
