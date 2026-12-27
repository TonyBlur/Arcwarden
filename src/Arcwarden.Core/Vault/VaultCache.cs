using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

// Password-unlock metadata is protected for the current Windows user. The
// entire snapshot and both tokens separately require the vault key.
public sealed class VaultCacheStore
{
    internal const long MaximumBytes = 128L * 1024 * 1024;
    internal const long FreeSpaceReserve = 1024L * 1024 * 1024;
    private readonly string _directory;
    private readonly SemaphoreSlim _gate = new(1);
    private readonly Func<string, long> _freeSpace;

    public VaultCacheStore(string directory) : this(directory, drive => new DriveInfo(drive).AvailableFreeSpace) { }

    internal VaultCacheStore(string directory, Func<string, long> freeSpace)
    {
        if (!Path.IsPathFullyQualified(directory)) throw new ArgumentException("An absolute cache directory is required.", nameof(directory));
        _directory = Path.GetFullPath(directory);
        _freeSpace = freeSpace;
    }

    public bool Exists(AccountProfile account)
    {
        var path = CachePath(account);
        return File.Exists(path) && !IsRevoked(path);
    }

    internal static string Binding(AccountProfile account)
    {
        if (!account.IsValid()) throw new VaultInputException();
        var identity = new JsonArray(account.Id.ToString("D"), account.Email.Trim().ToLowerInvariant(),
            account.ServerUrl, account.Endpoints?.WebVault, account.Endpoints?.Api, account.Endpoints?.Identity, account.Endpoints?.Icons);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity.ToJsonString())));
    }

    private string CachePath(AccountProfile account) => Path.Combine(_directory, Binding(account) + ".vault");

    private static string RevocationPath(string path) => path + ".revoked";

    private static bool IsRevoked(string path)
    {
        try
        {
            _ = File.GetAttributes(RevocationPath(path));
            return true;
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return false; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return true; }
    }

    public async Task SaveAsync(VaultSession session, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        string? temporary = null;
        try
        {
            var destination = CachePath(session.CacheAccount);
            var revoked = IsRevoked(destination);
            if (revoked && session.IsOffline) throw new VaultInputException();
            var captured = await Task.Run(session.EncodeCache, cancellation).ConfigureAwait(false);
            var size = captured.Size;
            if (size > MaximumBytes) throw new IOException("The encrypted vault cache exceeds the size limit.");
            var drive = Path.GetPathRoot(_directory)!;
            if (!drive.StartsWith(@"\\", StringComparison.Ordinal) && _freeSpace(drive) < size + FreeSpaceReserve)
                throw new IOException("Not enough space to save the encrypted vault cache.");
            cancellation.ThrowIfCancellationRequested();
            Directory.CreateDirectory(_directory);
            temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                65536, FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await captured.WriteAsync(output, cancellation).ConfigureAwait(false);
                await output.FlushAsync(cancellation).ConfigureAwait(false);
            }
            cancellation.ThrowIfCancellationRequested();
            if (!session.MatchesCacheEpoch(captured.Epoch)) throw new OperationCanceledException("The vault locked while saving its cache.");
            File.Move(temporary, destination, overwrite: true);
            // The old snapshot stays blocked until a newly authenticated one is on disk.
            if (revoked) File.Delete(RevocationPath(destination));
        }
        finally
        {
            if (temporary is not null)
            {
                try { File.Delete(temporary); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
            _gate.Release();
        }
    }

    public async Task<VaultSession?> UnlockAsync(BitwardenClient client, AccountProfile account, string password, CancellationToken cancellation)
    {
        if (account.RequireOnlineSignIn) return null;
        var path = CachePath(account);
        var data = await ReadCacheFileAsync(path, cancellation).ConfigureAwait(false);
        if (data is null) return null;
        try
        {
            var session = await Task.Run(() => VaultSession.DecodeCacheAsync(client, account, password, data, cancellation),
                cancellation).ConfigureAwait(false);
            if (session is null || !IsRevoked(path) && File.Exists(path)) return session;
            session.Dispose();
            return null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException or FormatException or InvalidOperationException
            or BitwardenException { Problem: BitwardenProblem.UnsupportedEncryption })
        { return null; }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    public async Task<VaultSession?> UnlockWithKeyAsync(BitwardenClient client, AccountProfile account, byte[] userKey,
        CancellationToken cancellation)
    {
        if (account.RequireOnlineSignIn || !BrowserUnlockProtocol.IsSupportedUserKey(userKey)) return null;
        var path = CachePath(account);
        var keyCopy = userKey.ToArray();
        byte[]? data = null;
        try
        {
            data = await ReadCacheFileAsync(path, cancellation).ConfigureAwait(false);
            if (data is null) return null;
            var session = await Task.Run(() => VaultSession.DecodeCacheWithKey(client, account, keyCopy, data, cancellation),
                cancellation).ConfigureAwait(false);
            if (session is null || !IsRevoked(path) && File.Exists(path)) return session;
            session.Dispose();
            return null;
        }
        catch (Exception error) when (error is CryptographicException or JsonException or FormatException or InvalidOperationException
            or BitwardenException { Problem: BitwardenProblem.UnsupportedEncryption })
        { return null; }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
            if (data is not null) CryptographicOperations.ZeroMemory(data);
        }
    }

    private async Task<byte[]?> ReadCacheFileAsync(string path, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            if (IsRevoked(path) || !File.Exists(path)) return null;
            await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (input.Length is <= 0 or > MaximumBytes) throw new IOException("The encrypted vault cache is invalid.");
            var data = new byte[checked((int)input.Length)];
            await input.ReadExactlyAsync(data, cancellation).ConfigureAwait(false);
            return data;
        }
        finally { _gate.Release(); }
    }

    internal async Task RevokeAsync(AccountProfile account, CancellationToken cancellation)
    {
        var path = CachePath(account);
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            cancellation.ThrowIfCancellationRequested();
            _ = File.GetAttributes(path);
            try
            {
                // Record revocation before deletion, which can fail if the vault file is open.
                using var marker = new FileStream(RevocationPath(path), FileMode.OpenOrCreate, FileAccess.Write,
                    FileShare.Read, 1, FileOptions.WriteThrough);
                marker.Flush(flushToDisk: true);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                // Removing the old cache also prevents offline unlock if the marker cannot be saved.
                File.Delete(path);
                return;
            }
            File.Delete(path);
        }
        catch (Exception error) when (error is DirectoryNotFoundException or FileNotFoundException) { }
        finally { _gate.Release(); }
    }

    public async Task DeleteAsync(AccountProfile account, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            cancellation.ThrowIfCancellationRequested();
            var path = CachePath(account);
            File.Delete(path);
            File.Delete(RevocationPath(path));
        }
        catch (DirectoryNotFoundException) { }
        finally { _gate.Release(); }
    }
}

internal sealed record EncryptedVaultCache(string ProtectedHeader, byte[] Iv, byte[] Ciphertext, byte[] Mac, long Epoch)
{
    // Preserve v1's JSON and type-2 envelope while writing its Base64 directly as ASCII.
    private const string Prefix = "{\"version\":1,\"protectedHeader\":\"";
    private const string Separator = "\",\"data\":\"2.";
    private const string Suffix = "\"}";
    private const int ChunkSize = 48 * 1024; // Multiple of three so only the final chunk is padded.

    internal long Size => (long)Prefix.Length + ProtectedHeader.Length + Separator.Length
        + Base64.GetMaxEncodedToUtf8Length(Iv.Length) + Base64.GetMaxEncodedToUtf8Length(Ciphertext.Length)
        + Base64.GetMaxEncodedToUtf8Length(Mac.Length) + 2 + Suffix.Length;

    internal async Task WriteAsync(Stream destination, CancellationToken cancellation)
    {
        var prefix = Encoding.ASCII.GetBytes($"{Prefix}{ProtectedHeader}{Separator}{Convert.ToBase64String(Iv)}|");
        await destination.WriteAsync(prefix, cancellation).ConfigureAwait(false);
        var buffer = new byte[Base64.GetMaxEncodedToUtf8Length(Math.Min(Ciphertext.Length, ChunkSize))];
        for (var offset = 0; offset < Ciphertext.Length; offset += ChunkSize)
        {
            var length = Math.Min(ChunkSize, Ciphertext.Length - offset);
            var status = Base64.EncodeToUtf8(Ciphertext.AsSpan(offset, length), buffer, out _, out var written);
            if (status != System.Buffers.OperationStatus.Done)
                throw new InvalidOperationException("Could not encode the encrypted vault cache.");
            await destination.WriteAsync(buffer.AsMemory(0, written), cancellation).ConfigureAwait(false);
        }
        var suffix = Encoding.ASCII.GetBytes($"|{Convert.ToBase64String(Mac)}{Suffix}");
        await destination.WriteAsync(suffix, cancellation).ConfigureAwait(false);
    }
}

public sealed partial class VaultSession
{
    internal AccountProfile CacheAccount => _account;
    internal bool MatchesCacheEpoch(long epoch) { lock (_state) return !_disposed && _key is not null && epoch == _itemAccessEpoch; }

    private static JsonObject CacheHeader(AccountProfile account, KdfParameters kdf, string wrapped) => new()
    {
        ["version"] = 1, ["account"] = VaultCacheStore.Binding(account), ["wrappedKey"] = wrapped,
        ["kdf"] = new JsonObject { ["type"] = kdf.Type, ["iterations"] = kdf.Iterations,
            ["memory"] = kdf.Memory, ["parallelism"] = kdf.Parallelism, ["salt"] = kdf.Salt },
    };

    private static byte[] CacheKey(byte[] key, string binding) => HKDF.DeriveKey(HashAlgorithmName.SHA256,
        key, 64, Convert.FromHexString(binding), "Arcwarden encrypted offline cache v1"u8.ToArray());

    internal EncryptedVaultCache EncodeCache()
    {
        byte[] userKey;
        KdfParameters kdf;
        string wrapped, access;
        string? refresh;
        VaultSnapshot snapshot;
        JsonElement[]? ciphers, folders;
        PendingVaultChange[]? pendingChanges;
        V2AccountKeys? v2Keys;
        DateTimeOffset lastSynced;
        bool preservePin;
        long epoch;
        lock (_state)
        {
            userKey = RequireVaultKey();
            if (_unlockKdf is null) { CryptographicOperations.ZeroMemory(userKey); throw new VaultInputException(); }
            kdf = _unlockKdf; wrapped = _wrappedKey; access = _accessToken; refresh = _refreshToken;
            snapshot = _snapshot; v2Keys = _v2Keys; lastSynced = _lastSynced; epoch = _itemAccessEpoch;
            ciphers = SnapshotCipherChanges();
            folders = _updatedFolders;
            pendingChanges = SnapshotPendingChanges();
            preservePin = _sessionSecurityPolicy.PreservesExistingPin;
        }
        byte[]? cacheKey = null;
        using var body = new MemoryStream();
        try
        {
            var header = CacheHeader(_account, kdf, wrapped);
            cacheKey = CacheKey(userKey, header["account"]!.GetValue<string>());
            using (var writer = new Utf8JsonWriter(body))
            {
                writer.WriteStartObject(); writer.WriteString("header", header.ToJsonString());
                writer.WriteString("userId", snapshot.UserId); writer.WriteString("lastSynced", lastSynced);
                writer.WriteString("accessToken", access); writer.WriteString("refreshToken", refresh);
                writer.WritePropertyName("snapshot");
                WriteCacheSnapshot(writer, snapshot.Body, ciphers, folders);
                if (pendingChanges is not null)
                {
                    writer.WritePropertyName("pendingChanges");
                    WritePendingChanges(writer, pendingChanges);
                }
                if (preservePin) writer.WriteBoolean("preserveConfiguredPin", true);
                if (v2Keys is not null)
                {
                    writer.WritePropertyName("v2Keys");
                    v2Keys.ToJson().WriteTo(writer);
                }
                writer.WriteEndObject();
            }
            var (iv, ciphertext, mac) = BitwardenCrypto.EncryptMessageParts(
                body.GetBuffer().AsSpan(0, checked((int)body.Length)), cacheKey);
            var headerBytes = Encoding.UTF8.GetBytes(header.ToJsonString());
            byte[] protectedHeader;
            try { protectedHeader = WindowsCacheProtection.Protect(headerBytes, Convert.FromHexString(header["account"]!.GetValue<string>())); }
            finally { CryptographicOperations.ZeroMemory(headerBytes); }
            return new(Convert.ToBase64String(protectedHeader), iv, ciphertext,
                mac ?? throw new CryptographicException("The vault cache requires authenticated encryption."), epoch);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(userKey);
            if (cacheKey is not null) CryptographicOperations.ZeroMemory(cacheKey);
            CryptographicOperations.ZeroMemory(body.GetBuffer());
        }
    }

    private static void WriteCacheSnapshot(Utf8JsonWriter writer, JsonElement body, JsonElement[]? ciphers, JsonElement[]? folders)
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            body.WriteTo(writer);
            return;
        }

        writer.WriteStartObject();
        foreach (var property in body.EnumerateObject())
        {
            if (folders is not null && property.Name.Equals("folders", StringComparison.OrdinalIgnoreCase)) continue;
            if (!property.Name.Equals("ciphers", StringComparison.OrdinalIgnoreCase))
            {
                property.WriteTo(writer);
                continue;
            }
            if (ciphers is not null) continue;
            if (property.Value.ValueKind == JsonValueKind.Array)
                WriteCacheArray(writer, property.Name, property.Value.EnumerateArray());
            else
                property.WriteTo(writer);
        }
        if (ciphers is not null) WriteCacheArray(writer, "ciphers", ciphers);
        if (folders is not null) WriteCacheArray(writer, "folders", folders);
        writer.WriteEndObject();
    }

    private static void WriteCacheArray(Utf8JsonWriter writer, string property, IEnumerable<JsonElement> records)
    {
        writer.WriteStartArray(property);
        foreach (var record in records)
        {
            record.WriteTo(writer);
            // Flush to the existing in-memory buffer. Encryption still runs on
            // that complete buffer before anything is written to the cache file.
            if (writer.BytesPending >= 64 * 1024) writer.Flush();
        }
        writer.WriteEndArray();
    }

    internal static async Task<VaultSession?> DecodeCacheAsync(BitwardenClient client, AccountProfile account, string password,
        byte[] bytes, CancellationToken cancellation)
    {
        if (!TryReadCacheEnvelope(account, bytes, out var kdf, out var wrapped, out var headerAccount, out var ciphertext))
            return null;
        var secret = Encoding.UTF8.GetBytes(password);
        byte[]? master = null, userKey = null;
        try
        {
            master = await BitwardenCrypto.DeriveMasterKeyAsync(secret, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            userKey = BitwardenCrypto.UnwrapUserKey(wrapped, master, allowV2: true);
            var session = DecodeCacheBody(client, account, kdf, wrapped, headerAccount, ciphertext, userKey, cancellation);
            if (session is not null) userKey = null;
            return session;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
        }
    }

    internal static VaultSession? DecodeCacheWithKey(BitwardenClient client, AccountProfile account, byte[] keyBytes,
        byte[] bytes, CancellationToken cancellation)
    {
        if (!TryReadCacheEnvelope(account, bytes, out var kdf, out var wrapped, out var headerAccount, out var ciphertext))
            return null;
        byte[]? userKey = keyBytes.ToArray();
        try
        {
            var session = DecodeCacheBody(client, account, kdf, wrapped, headerAccount, ciphertext, userKey, cancellation);
            if (session is not null) userKey = null;
            return session;
        }
        finally
        {
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
        }
    }

    private static bool TryReadCacheEnvelope(AccountProfile account, byte[] bytes, out KdfParameters kdf,
        out string wrapped, out string headerAccount, out string ciphertext)
    {
        kdf = default!;
        wrapped = "";
        headerAccount = "";
        ciphertext = "";
        using var container = JsonDocument.Parse(bytes);
        if (container.RootElement.Number("version") != 1
            || container.RootElement.Text("protectedHeader") is not { Length: > 0 and <= 65536 } protectedHeader) return false;
        var binding = VaultCacheStore.Binding(account);
        var headerBytes = WindowsCacheProtection.Unprotect(Convert.FromBase64String(protectedHeader), Convert.FromHexString(binding));
        using var headerInput = new MemoryStream(headerBytes, writable: false);
        using var headerDocument = JsonDocument.Parse(headerInput);
        CryptographicOperations.ZeroMemory(headerBytes);
        var header = headerDocument.RootElement;
        var settings = header.Object("kdf");
        var headerWrapped = header.Text("wrappedKey");
        if (header.Number("version") != 1 || header.Text("account") != binding
            || headerWrapped is not { Length: > 0 and <= 4096 } || settings.Text("salt") is not { Length: > 0 and <= 4096 } salt
            || container.RootElement.Text("data") is not { } data || !data.StartsWith("2.", StringComparison.Ordinal)) return false;
        kdf = new KdfParameters(settings.Number("type"), settings.Number("iterations"), settings.Number("memory"), settings.Number("parallelism"), salt);
        wrapped = headerWrapped;
        headerAccount = binding;
        ciphertext = data;
        return true;
    }

    private static VaultSession? DecodeCacheBody(BitwardenClient client, AccountProfile account, KdfParameters kdf,
        string wrapped, string headerAccount, string ciphertext, byte[] userKey, CancellationToken cancellation)
    {
        byte[]? cacheKey = null, clear = null;
        try
        {
            cacheKey = CacheKey(userKey, headerAccount);
            clear = BitwardenCrypto.Decrypt(ciphertext, cacheKey);
            using var document = JsonDocument.Parse(clear);
            var body = document.RootElement;
            var snapshot = body.Object("snapshot");
            var profile = snapshot.Object("profile");
            if (body.Text("header") != CacheHeader(account, kdf, wrapped).ToJsonString()
                || !Guid.TryParse(body.Text("userId"), out var user) || user == Guid.Empty
                || !Guid.TryParse(profile.Text("id"), out var profileId) || profileId != user
                || !string.Equals(profile.Text("email"), account.Email, StringComparison.OrdinalIgnoreCase)
                || snapshot.Field("ciphers").ValueKind != JsonValueKind.Array
                || !DateTimeOffset.TryParse(body.Text("lastSynced"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var synced)
                || body.Text("accessToken") is not { Length: > 0 and <= 65536 } token) return null;
            V2AccountKeys? v2Keys = null;
            if (userKey.Length > 64)
            {
                var decryption = snapshot.Object("userDecryption");
                BitwardenClient.VerifyV2KeyId(decryption, "userKeyId", userKey);
                v2Keys = V2AccountKeys.Parse(body.Object("v2Keys"));
            }
            cancellation.ThrowIfCancellationRequested();
            var session = new VaultSession(client, account, token, body.Text("refreshToken"),
                new VaultSnapshot(user, snapshot.Clone()), userKey, wrapped, kdf, v2Keys,
                preserveConfiguredPin: body.Field("preserveConfiguredPin").ValueKind == JsonValueKind.True)
                { _offline = true, _lastSynced = synced };
            var pendingChanges = ReadPendingChanges(body);
            if (pendingChanges.Length > 0)
            {
                session._pendingChanges.AddRange(pendingChanges);
                session._hasLocalCacheChanges = true;
            }
            return session;
        }
        finally
        {
            if (cacheKey is not null) CryptographicOperations.ZeroMemory(cacheKey);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
    }
}
