using System.Security.Cryptography;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Bytewarden.Core;

public sealed record VaultItem(Guid Id, string Name, int Type, string? UserName, string? Website, bool CanCopyPassword, bool HasTotp,
    bool Favorite, Guid? FolderId, bool IsArchived, bool IsDeleted, bool Editable, bool CanModify,
    DateTimeOffset? Modified = null, DateTimeOffset? Created = null, bool CanRead = false, bool HasPasswordHistory = false,
    bool RequiresMasterPassword = false, Guid? OrganizationId = null, string? OrganizationName = null,
    IReadOnlyList<Guid>? CollectionIds = null, VaultItemPermissions? Permissions = null, IReadOnlyList<string>? CopyFields = null)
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

    internal VaultSession(BitwardenClient client, AccountProfile account, string token, string? refreshToken,
        VaultSnapshot snapshot, byte[] key, string wrappedKey, KdfParameters? unlockKdf = null)
    {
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

    private byte[] RequireVaultKey()
    {
        var key = ExportUnlockKey() ?? throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (key.Length is 32 or 64) return key;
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
            unwrapped = BitwardenCrypto.UnwrapUserKey(wrapped, master);
            current = ExportUnlockKey();
            return current is not null && CryptographicOperations.FixedTimeEquals(current, unwrapped);
        }
        catch (CryptographicException) { return false; }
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
            if (_disposed || key.Length is not (32 or 64)) return false;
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
            await WithAccessAsync(token => _client.FetchVaultAsync(_account, token, cancellation), cancellation,
                ApplySnapshot, allowOffline: true).ConfigureAwait(false);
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

    private void ApplySnapshot(VaultSnapshot snapshot)
    {
        lock (_state)
        {
            if (_disposed || _key is null) return;
            var latestKey = snapshot.Body.Object("userDecryption").Object("masterPasswordUnlock").Text("masterKeyEncryptedUserKey")
                ?? snapshot.Body.Object("profile").Text("key");
            if (snapshot.UserId != _snapshot.UserId || (latestKey is not null && latestKey != _wrappedKey))
            {
                Dispose();
                throw new BitwardenException(BitwardenProblem.SessionExpired);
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
        Action<T>? apply = null, bool allowOffline = false)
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
                }
                result = await operation(token).ConfigureAwait(false);
            }
            apply?.Invoke(result);
            return result;
        }
        finally { _syncGate.Release(); }
    }

    public VaultItems ReadItems()
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return new([], [], 0);
            try { return ReadItems(vaultKey); }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private VaultItems ReadItems(byte[] vaultKey)
    {
        EnsureOrganizationKeys(vaultKey);
        var items = new List<VaultItem>();
        var unavailable = 0;
        foreach (var cipher in _snapshot.Body.Array("ciphers"))
        {
            try
            {
                if (cipher.Field("partialData").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                { unavailable++; continue; }
                if (!Guid.TryParse(cipher.Text("id"), out var id) || !_cipherIndex.ContainsKey(id) || cipher.Text("name") is null)
                { unavailable++; continue; }
                var login = cipher.Object("login");
                var uri = login.Array("uris").FirstOrDefault().Text("uri") ?? login.Text("uri");
                var itemKey = ItemKey(cipher, vaultKey);
                try
                {
                    var key = itemKey ?? vaultKey;
                    var type = cipher.Number("type");
                    var canRead = HasReadPermission(cipher);
                    var canViewSecrets = canRead && CanViewPasswords(cipher);
                    var organization = Guid.TryParse(cipher.Text("organizationId"), out var orgId) ? orgId : (Guid?)null;
                    var canDelete = canRead && AllowsMutation(cipher, VaultMutation.Trash);
                    var canRestore = canRead && AllowsMutation(cipher, VaultMutation.Restore);
                    items.Add(new VaultItem(id, BitwardenCrypto.DecryptText(cipher.Text("name"), key) ?? "",
                        type, BitwardenCrypto.DecryptText(login.Text("username"), key),
                        BitwardenCrypto.DecryptText(uri, key), canViewSecrets && login.Text("password") is { Length: > 0 },
                        canViewSecrets && login.Text("totp") is { Length: > 0 },
                        cipher.Field("favorite").ValueKind == JsonValueKind.True,
                        Guid.TryParse(cipher.Text("folderId"), out var folderId) ? folderId : null,
                        cipher.Field("archivedDate").ValueKind == JsonValueKind.String,
                        cipher.Field("deletedDate").ValueKind == JsonValueKind.String,
                        !_offline && canViewSecrets && CanEdit(cipher, type), !_offline && canRead,
                        ItemDate(cipher.Text("revisionDate")), ItemDate(cipher.Text("creationDate")), canRead,
                        canViewSecrets && cipher.Array("passwordHistory").Any(), ItemReprompt(cipher) == 1,
                        organization, organization is { } owner ? _organizations.GetValueOrDefault(owner).Text("name") : null,
                        CollectionIds(cipher), new(!_offline && canRead, !_offline && canRead && AllowsMutation(cipher, VaultMutation.Archive),
                            !_offline && canDelete, !_offline && canRestore, !_offline && canViewSecrets && HasEditPermission(cipher), canViewSecrets),
                        IsSupportedItemType(type) ? QuickCopyFields[type - 1].Where(field => canRead && (canViewSecrets || !IsSensitiveField(field))
                            && (field == "notes" ? cipher : cipher.Object(TypeNames[type - 1])).Text(field) is { Length: > 0 }).ToArray() : []));
                }
                finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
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

    private IReadOnlyList<VaultFolder> ReadFolders(byte[] vaultKey)
    {
        var folders = new List<VaultFolder>();
        foreach (var folder in _snapshot.Body.Array("folders"))
        {
            try
            {
                if (Guid.TryParse(folder.Text("id"), out var id) &&
                    BitwardenCrypto.DecryptText(folder.Text("name"), vaultKey) is { Length: > 0 } name)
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
            if (_key?.Open() is not { } vaultKey) return null;
            byte[]? itemKey = null;
            try
            {
                var cipher = FindCipher(id);
                if (!CanCopyPassword(cipher)) return null;
                itemKey = ItemKey(cipher, vaultKey);
                return BitwardenCrypto.DecryptText(cipher.Object("login").Text("password"), itemKey ?? vaultKey);
            }
            finally
            {
                if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
                CryptographicOperations.ZeroMemory(vaultKey);
            }
        }
    }

    public TotpCode? ReadTotp(Guid id, DateTimeOffset now)
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return null;
            byte[]? itemKey = null;
            try
            {
                var cipher = FindCipher(id);
                if (!CanReadSecrets(cipher) || cipher.Object("login").Text("totp") is not { Length: > 0 } wrapped)
                    return null;
                itemKey = ItemKey(cipher, vaultKey);
                var secret = BitwardenCrypto.DecryptText(wrapped, itemKey ?? vaultKey);
                return secret is null ? null : Totp.Generate(secret, now);
            }
            finally
            {
                if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
                CryptographicOperations.ZeroMemory(vaultKey);
            }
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

    private bool CanCopyPassword(JsonElement cipher) => CanReadSecrets(cipher)
        && cipher.Object("login").Text("password") is { Length: > 0 };
}
