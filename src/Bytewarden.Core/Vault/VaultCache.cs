using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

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

    public bool Exists(AccountProfile account) => File.Exists(CachePath(account));

    internal static string Binding(AccountProfile account)
    {
        if (!account.IsValid()) throw new VaultInputException();
        var identity = new JsonArray(account.Id.ToString("D"), account.Email.Trim().ToLowerInvariant(),
            account.ServerUrl, account.Endpoints?.WebVault, account.Endpoints?.Api, account.Endpoints?.Identity, account.Endpoints?.Icons);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity.ToJsonString())));
    }

    private string CachePath(AccountProfile account) => Path.Combine(_directory, Binding(account) + ".vault");

    public async Task SaveAsync(VaultSession session, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        string? temporary = null;
        byte[]? image = null;
        try
        {
            var captured = await Task.Run(session.EncodeCache, cancellation).ConfigureAwait(false);
            image = captured.Bytes;
            if (image.LongLength > MaximumBytes) throw new IOException("The encrypted vault cache exceeds the size limit.");
            var drive = Path.GetPathRoot(_directory)!;
            if (!drive.StartsWith(@"\\", StringComparison.Ordinal) && _freeSpace(drive) < image.LongLength + FreeSpaceReserve)
                throw new IOException("Not enough space to save the encrypted vault cache.");
            cancellation.ThrowIfCancellationRequested();
            Directory.CreateDirectory(_directory);
            var destination = CachePath(session.CacheAccount);
            temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                65536, FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await output.WriteAsync(image, cancellation).ConfigureAwait(false);
                await output.FlushAsync(cancellation).ConfigureAwait(false);
            }
            cancellation.ThrowIfCancellationRequested();
            if (!session.MatchesCacheEpoch(captured.Epoch)) throw new OperationCanceledException("The vault locked while saving its cache.");
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            if (image is not null) CryptographicOperations.ZeroMemory(image);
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
        byte[] data;
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            await using var input = new FileStream(CachePath(account), FileMode.Open, FileAccess.Read, FileShare.Read,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (input.Length is <= 0 or > MaximumBytes) throw new IOException("The encrypted vault cache is invalid.");
            data = new byte[checked((int)input.Length)];
            await input.ReadExactlyAsync(data, cancellation).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
        try { return await Task.Run(() => VaultSession.DecodeCacheAsync(client, account, password, data, cancellation), cancellation).ConfigureAwait(false); }
        catch (Exception error) when (error is CryptographicException or JsonException or FormatException or InvalidOperationException
            or BitwardenException { Problem: BitwardenProblem.UnsupportedEncryption })
        { return null; }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    public async Task DeleteAsync(AccountProfile account, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try { cancellation.ThrowIfCancellationRequested(); File.Delete(CachePath(account)); }
        finally { _gate.Release(); }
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
        key, 64, Convert.FromHexString(binding), "Bytewarden encrypted offline cache v1"u8.ToArray());

    internal (byte[] Bytes, long Epoch) EncodeCache()
    {
        byte[] userKey;
        KdfParameters kdf;
        string wrapped, access;
        string? refresh;
        VaultSnapshot snapshot;
        V2AccountKeys? v2Keys;
        DateTimeOffset lastSynced;
        long epoch;
        lock (_state)
        {
            userKey = RequireVaultKey();
            if (_unlockKdf is null) { CryptographicOperations.ZeroMemory(userKey); throw new VaultInputException(); }
            kdf = _unlockKdf; wrapped = _wrappedKey; access = _accessToken; refresh = _refreshToken;
            snapshot = _snapshot; v2Keys = _v2Keys; lastSynced = _lastSynced; epoch = _itemAccessEpoch;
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
                writer.WritePropertyName("snapshot"); snapshot.Body.WriteTo(writer);
                if (v2Keys is not null)
                {
                    writer.WritePropertyName("v2Keys");
                    v2Keys.ToJson().WriteTo(writer);
                }
                writer.WriteEndObject();
            }
            var ciphertext = BitwardenCrypto.EncryptMessage(body.GetBuffer().AsSpan(0, checked((int)body.Length)), cacheKey);
            var headerBytes = Encoding.UTF8.GetBytes(header.ToJsonString());
            byte[] protectedHeader;
            try { protectedHeader = WindowsCacheProtection.Protect(headerBytes, Convert.FromHexString(header["account"]!.GetValue<string>())); }
            finally { CryptographicOperations.ZeroMemory(headerBytes); }
            var container = new JsonObject { ["version"] = 1, ["protectedHeader"] = Convert.ToBase64String(protectedHeader), ["data"] = ciphertext };
            return (Encoding.UTF8.GetBytes(container.ToJsonString()), epoch);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(userKey);
            if (cacheKey is not null) CryptographicOperations.ZeroMemory(cacheKey);
            CryptographicOperations.ZeroMemory(body.GetBuffer());
        }
    }

    internal static async Task<VaultSession?> DecodeCacheAsync(BitwardenClient client, AccountProfile account, string password,
        byte[] bytes, CancellationToken cancellation)
    {
        using var container = JsonDocument.Parse(bytes);
        if (container.RootElement.Number("version") != 1
            || container.RootElement.Text("protectedHeader") is not { Length: > 0 and <= 65536 } protectedHeader) return null;
        var headerBytes = WindowsCacheProtection.Unprotect(Convert.FromBase64String(protectedHeader), Convert.FromHexString(VaultCacheStore.Binding(account)));
        // Parsing a byte memory can retain that memory. Parse the stream into an
        // owned document before clearing the temporary DPAPI output.
        using var headerInput = new MemoryStream(headerBytes, writable: false);
        using var headerDocument = JsonDocument.Parse(headerInput);
        CryptographicOperations.ZeroMemory(headerBytes);
        var header = headerDocument.RootElement;
        var settings = header.Object("kdf");
        var wrapped = header.Text("wrappedKey");
        if (header.Number("version") != 1 || header.Text("account") != VaultCacheStore.Binding(account)
            || wrapped is not { Length: > 0 and <= 4096 } || settings.Text("salt") is not { Length: > 0 and <= 4096 } salt
            || container.RootElement.Text("data") is not { } ciphertext || !ciphertext.StartsWith("2.", StringComparison.Ordinal)) return null;
        var kdf = new KdfParameters(settings.Number("type"), settings.Number("iterations"), settings.Number("memory"), settings.Number("parallelism"), salt);
        var secret = Encoding.UTF8.GetBytes(password);
        byte[]? master = null, userKey = null, cacheKey = null, clear = null;
        try
        {
            master = await BitwardenCrypto.DeriveMasterKeyAsync(secret, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            userKey = BitwardenCrypto.UnwrapUserKey(wrapped, master, allowV2: true);
            cacheKey = CacheKey(userKey, header.Text("account")!);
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
                new VaultSnapshot(user, snapshot.Clone()), userKey, wrapped, kdf, v2Keys) { _offline = true, _lastSynced = synced };
            userKey = null;
            return session;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
            if (cacheKey is not null) CryptographicOperations.ZeroMemory(cacheKey);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
    }
}
