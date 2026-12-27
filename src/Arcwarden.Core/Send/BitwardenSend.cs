using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed record SendEntry(Guid Id, string Name, int Type, int Views, DateTimeOffset? DeletesAt, bool Inactive,
    string? PrivateNote = null, DateTimeOffset? ExpiresAt = null, bool Disabled = false,
    Guid? SharedItemId = null, string? Recipients = null);

public sealed record SendDraft(string Name, string Text, string? FilePath, TimeSpan Lifetime, string Password,
    int? MaxViews, bool HideText, bool HideEmail, string? Recipients = null, string? PrivateNote = null,
    DateTimeOffset? DeletesAt = null, DateTimeOffset? ExpiresAt = null, bool Disabled = false);

public enum SendAudience { Email, Password, Anyone }

public sealed record SendAccessUpdate(SendAudience Audience, string? Recipients = null, string? NewPassword = null);

public sealed record SendEditDraft(Guid Id, int Type, string? Revision, string Name, string Text, string? FileName,
    DateTimeOffset DeletesAt, DateTimeOffset? ExpiresAt, int? MaxViews, bool HideText, bool HideEmail,
    bool Disabled, SendAudience Audience, string? Recipients, string? PrivateNote);

public sealed class SendInputException : Exception;

public sealed partial class VaultSession
{
    public async Task<SendEntry[]> ListSendsAsync(CancellationToken cancellation) =>
        (await LoadSendListAsync(cancellation).ConfigureAwait(false)).Entries;

    public async Task<SendEntry[]> ListItemSendsAsync(Guid itemId, CancellationToken cancellation) =>
        (await LoadSendListAsync(itemId, cancellation).ConfigureAwait(false)).Entries;

    internal Task<SendList> LoadSendListAsync(CancellationToken cancellation) => LoadSendListAsync(null, cancellation);

    private async Task<SendList> LoadSendListAsync(Guid? itemId, CancellationToken cancellation)
    {
        var allowCached = itemId is null;
        var epoch = BeginSend(allowCached);
        var (response, _) = await ReadSendResponseAsync(null, epoch, allowCached, cancellation).ConfigureAwait(false);
        return await Task.Run(() =>
        {
            var key = RequireSendKey(epoch, allowCached);
            try
            {
                var records = new List<SendRecord>();
                if (response.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in response.EnumerateArray())
                    {
                        cancellation.ThrowIfCancellationRequested();
                        if (itemId is not null && (item.Number("type") != 2
                            || !Guid.TryParse(item.Object("data").Object("metadata").Text("itemId"), out var id) || id != itemId))
                            continue;
                        try
                        {
                            if (ReadSend(item, key) is { } entry) records.Add(SendRecord.From(entry, item));
                        }
                        catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                    }
                }
                var sorted = records.OrderBy(record => record.Entry.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
                cancellation.ThrowIfCancellationRequested();
                EnsureSendAccess(epoch, allowCached);
                return new SendList(this, epoch, sorted);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }, cancellation).ConfigureAwait(false);
    }

    public async Task<string> SendLinkAsync(Guid id, CancellationToken cancellation)
    {
        var epoch = BeginSend(allowOffline: true);
        var (response, cached) = await ReadSendResponseAsync(id, epoch, allowCached: true, cancellation).ConfigureAwait(false);
        var key = RequireSendKey(epoch, allowOffline: true);
        try
        {
            if (!Guid.TryParse(response.Text("id"), out var responseId) || responseId != id
                || response.Text("key") is not { Length: > 0 } wrapped) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var type = response.Number("type");
            if (type == 2) _ = RequireItemSendData(response);
            if (cached)
            {
                lock (_state)
                {
                    EnsureSendAccess(epoch, allowOffline: true);
                    if (!ReadSendRestrictions(allowOffline: true).AllowsType(type))
                        throw new SendPolicyException();
                }
                if (IsInactiveSend(response, ReadSendDate(response, "deletionDate"), ReadSendDate(response, "expirationDate"),
                    response.Number("accessCount"))) throw new SendInputException();
            }
            var secret = DecryptSendSecret(wrapped, key);
            try
            {
                var link = SendLink(response, secret);
                cancellation.ThrowIfCancellationRequested();
                EnsureSendAccess(epoch, allowOffline: true);
                return link;
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task DeleteSendAsync(Guid id, CancellationToken cancellation) =>
        _ = await RequestSendAsync(HttpMethod.Delete, $"sends/{id}", BeginSend(), cancellation).ConfigureAwait(false);

    public async Task<SendEditDraft> ReadSendDraftAsync(Guid id, CancellationToken cancellation)
    {
        var epoch = BeginSend(allowOffline: true);
        var (response, _) = await ReadSendResponseAsync(id, epoch, allowCached: true, cancellation).ConfigureAwait(false);
        var key = RequireSendKey(epoch, allowOffline: true);
        byte[]? secret = null;
        byte[]? contentKey = null;
        try
        {
            if (!Guid.TryParse(response.Text("id"), out var responseId) || responseId != id || response.Number("type") is not (0 or 1 or 2)
                || response.Text("key") is not { Length: > 0 } wrapped
                || ReadSendDate(response, "deletionDate") is not { } deletes)
                throw new SendInputException();
            if (response.Number("type") == 2) _ = RequireItemSendData(response);
            secret = DecryptSendSecret(wrapped, key);
            contentKey = SendContentKey(secret);
            var text = response.Object("text");
            var draft = new SendEditDraft(id, response.Number("type"), response.Text("revisionDate"),
                BitwardenCrypto.DecryptText(response.Text("name"), contentKey) ?? "",
                BitwardenCrypto.DecryptText(text.Text("text"), contentKey) ?? "",
                BitwardenCrypto.DecryptText(response.Object("file").Text("fileName"), contentKey),
                deletes, ReadSendDate(response, "expirationDate"), ReadSendMax(response),
                text.Field("hidden").ValueKind == JsonValueKind.True,
                response.Field("hideEmail").ValueKind == JsonValueKind.True,
                response.Field("disabled").ValueKind == JsonValueKind.True, ReadSendAudience(response),
                response.Text("emails"), BitwardenCrypto.DecryptText(response.Text("notes"), contentKey));
            cancellation.ThrowIfCancellationRequested();
            EnsureSendAccess(epoch, allowOffline: true);
            return draft;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (contentKey is not null) CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    public Task<SendEntry> UpdateSendAsync(SendEditDraft draft, CancellationToken cancellation) =>
        UpdateSendAsync(draft, new SendAccessUpdate(draft.Audience, draft.Recipients), cancellation);

    public async Task<SendEntry> UpdateSendAsync(SendEditDraft draft, SendAccessUpdate access, CancellationToken cancellation) =>
        (await UpdateSendRecordAsync(draft, access, cancellation).ConfigureAwait(false)).Entry;

    internal async Task<SendRecord> UpdateSendRecordAsync(SendEditDraft draft, SendAccessUpdate access, CancellationToken cancellation)
    {
        ValidateSendDates(draft.DeletesAt, draft.ExpiresAt);
        if (draft.Id == Guid.Empty || draft.Type is not (0 or 1 or 2) || string.IsNullOrWhiteSpace(draft.Name)
            || draft.Name.Length > 200 || draft.MaxViews is <= 0 || (draft.Type == 0 && string.IsNullOrEmpty(draft.Text)))
            throw new SendInputException();
        if (access.Audience is not (SendAudience.Anyone or SendAudience.Password or SendAudience.Email)
            || draft.Type == 2 && (draft.Audience != SendAudience.Email || access.Audience != SendAudience.Email)
            || access.Audience != SendAudience.Password && !string.IsNullOrEmpty(access.NewPassword)
            || access.Audience != SendAudience.Email && !string.IsNullOrEmpty(access.Recipients)
            || access.Audience == SendAudience.Password && draft.Audience != SendAudience.Password
                && string.IsNullOrEmpty(access.NewPassword)) throw new SendInputException();
        var recipients = access.Audience == SendAudience.Email ? ParseRecipients(access.Recipients ?? "") : null;
        var path = $"sends/{draft.Id}";
        var epoch = BeginSend();
        var current = await RequestSendAsync(HttpMethod.Get, path, epoch, cancellation).ConfigureAwait(false);
        if (current.Text("id") != draft.Id.ToString() || current.Number("type") != draft.Type
            || current.Text("revisionDate") != draft.Revision || ReadSendAudience(current) != draft.Audience
            || current.Text("key") is not { Length: > 0 } wrapped) throw new SendInputException();
        var write = new SendWrite(draft.Type, access.Audience, recipients, draft.HideEmail, draft.DeletesAt,
            ReadSendDate(current, "creationDate"), Existing: true);
        CheckSendWrite(epoch, write);
        var key = RequireSendKey(epoch);
        byte[]? secret = null;
        byte[]? contentKey = null;
        try
        {
            secret = DecryptSendSecret(wrapped, key);
            contentKey = SendContentKey(secret);
            var payload = new JsonObject
            {
                ["type"] = draft.Type, ["key"] = wrapped,
                ["name"] = EncryptSendText(draft.Name.Trim(), contentKey),
                ["notes"] = string.IsNullOrEmpty(draft.PrivateNote) ? null : EncryptSendText(draft.PrivateNote, contentKey),
                ["deletionDate"] = draft.DeletesAt.ToUniversalTime(), ["expirationDate"] = draft.ExpiresAt?.ToUniversalTime(),
                ["maxAccessCount"] = draft.MaxViews, ["disabled"] = draft.Disabled, ["hideEmail"] = draft.HideEmail,
                ["authType"] = (int)access.Audience,
            };
            if (recipients is not null) payload["emails"] = recipients;
            var replacesPassword = access.NewPassword is { Length: > 0 };
            if (access.NewPassword is { Length: > 0 } password)
            {
                // Bitwarden treats an explicit Password-to-Password update as a request
                // to retain the stored hash. Its compatibility path accepts a new hash.
                if (draft.Audience == SendAudience.Password) payload.Remove("authType");
                payload["password"] = await HashSendPasswordAsync(password, secret, cancellation).ConfigureAwait(false);
            }
            if (draft.Type == 0)
                payload["text"] = new JsonObject { ["text"] = EncryptSendText(draft.Text, contentKey), ["hidden"] = draft.HideText };
            if (draft.Type == 2)
                payload["data"] = JsonNode.Parse(RequireItemSendData(current).GetRawText());
            var updated = await RequestSendAsync(HttpMethod.Put, path, epoch, cancellation, payload, write).ConfigureAwait(false);
            VerifySendIdentity(current, updated);
            if (draft.Type == 2 && !JsonElement.DeepEquals(current.Object("data"), RequireItemSendData(updated)))
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            if (access.Audience == SendAudience.Anyone && draft.Audience == SendAudience.Password
                && ReadSendAudience(updated) == SendAudience.Password)
            {
                // Older servers retain the password on an ordinary update.
                updated = await RequestSendAsync(HttpMethod.Put, path + "/remove-password", epoch, cancellation, write: write)
                    .ConfigureAwait(false);
                VerifySendIdentity(current, updated);
            }
            if (ReadSendAudience(updated) != access.Audience
                || recipients is not null && !SameSendRecipients(updated.Text("emails"), recipients))
                throw new BitwardenException(access.Audience == SendAudience.Email
                    ? BitwardenProblem.UnsupportedSignIn : BitwardenProblem.InvalidServerResponse);
            if (replacesPassword && (updated.Text("password") is not { Length: > 0 } updatedHash || updatedHash == current.Text("password")))
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var entry = ReadSend(updated, key) ?? throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            EnsureSendAccess(epoch);
            return SendRecord.From(entry, updated, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (contentKey is not null) CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    public async Task RemoveSendPasswordAsync(Guid id, CancellationToken cancellation)
    {
        var epoch = BeginSend();
        var path = $"sends/{id}";
        var current = await RequestSendAsync(HttpMethod.Get, path, epoch, cancellation).ConfigureAwait(false);
        if (!Guid.TryParse(current.Text("id"), out var currentId) || currentId != id || current.Number("type") is not (0 or 1)
            || ReadSendAudience(current) != SendAudience.Password)
            throw new SendInputException();
        var write = new SendWrite(current.Number("type"), SendAudience.Anyone, null,
            current.Field("hideEmail").ValueKind == JsonValueKind.True, ReadSendDate(current, "deletionDate"),
            ReadSendDate(current, "creationDate"), Existing: true);
        var updated = await RequestSendAsync(HttpMethod.Put, path + "/remove-password", epoch, cancellation, write: write)
            .ConfigureAwait(false);
        VerifySendIdentity(current, updated);
        if (ReadSendAudience(updated) != SendAudience.Anyone)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        EnsureSendAccess(epoch);
    }

    public Task<SendEntry> CreateSendAsync(SendDraft draft, CancellationToken cancellation) =>
        CreateSendAsync(draft, cancellation, progress: null);

    public async Task<SendEntry> CreateSendAsync(SendDraft draft, CancellationToken cancellation, IProgress<FileTransferProgress>? progress) =>
        (await CreateSendRecordAsync(draft, cancellation, progress).ConfigureAwait(false)).Entry;

    internal async Task<SendRecord> CreateSendRecordAsync(SendDraft draft, CancellationToken cancellation, IProgress<FileTransferProgress>? progress)
    {
        var deletion = draft.DeletesAt ?? DateTimeOffset.UtcNow + draft.Lifetime;
        ValidateSendDates(deletion, draft.ExpiresAt);
        if (string.IsNullOrWhiteSpace(draft.Name) || draft.Name.Length > 200 || draft.MaxViews is <= 0 ||
            (draft.FilePath is null && string.IsNullOrEmpty(draft.Text)))
            throw new SendInputException();

        var name = draft.Name.Trim();
        var recipients = ParseRecipients(draft.Recipients);
        if (recipients is not null && draft.Password.Length > 0) throw new SendInputException();
        var audience = recipients is not null ? SendAudience.Email : draft.Password.Length > 0 ? SendAudience.Password : SendAudience.Anyone;
        var write = new SendWrite(draft.FilePath is null ? 0 : 1, audience, recipients, draft.HideEmail, deletion);
        var epoch = BeginSend();
        CheckSendWrite(epoch, write);
        var userKey = RequireSendKey(epoch);
        var secret = RandomNumberGenerator.GetBytes(16);
        var contentKey = SendContentKey(secret);
        try
        {
            var payload = new JsonObject
            {
                ["type"] = write.Type,
                ["authType"] = (int)write.Audience,
                ["name"] = EncryptSendText(name, contentKey),
                ["key"] = userKey.Length == 64 ? BitwardenCrypto.EncryptMessage(secret, userKey)
                    : BitwardenCoseCrypto.EncryptOctetStream(secret, userKey),
                ["deletionDate"] = deletion,
                ["expirationDate"] = draft.ExpiresAt,
                ["disabled"] = draft.Disabled,
                ["hideEmail"] = draft.HideEmail,
                ["maxAccessCount"] = draft.MaxViews,
            };
            if (recipients is not null) payload["emails"] = recipients;
            if (!string.IsNullOrWhiteSpace(draft.PrivateNote))
                payload["notes"] = EncryptSendText(draft.PrivateNote, contentKey);
            if (draft.Password.Length > 0)
                payload["password"] = await HashSendPasswordAsync(draft.Password, secret, cancellation).ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(userKey);

            JsonElement response;
            if (draft.FilePath is null)
            {
                payload["text"] = new JsonObject { ["text"] = EncryptSendText(draft.Text, contentKey), ["hidden"] = draft.HideText };
                response = await RequestSendAsync(HttpMethod.Post, "sends", epoch, cancellation, payload, write).ConfigureAwait(false);
                if (recipients is not null && response.Number("authType") != 0)
                {
                    if (Guid.TryParse(response.Text("id"), out var rejected))
                        await RequestSendAsync(HttpMethod.Delete, $"sends/{rejected}", epoch, CancellationToken.None).ConfigureAwait(false);
                    throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
                }
            }
            else
            {
                await using var file = await SendFile.EncryptAsync(draft.FilePath, contentKey, cancellation, progress).ConfigureAwait(false);
                payload["file"] = new JsonObject { ["fileName"] = EncryptSendText(Path.GetFileName(draft.FilePath), contentKey) };
                payload["fileLength"] = file.Length;
                var (allocation, reservationToken) = await WithAccessAsync(async token =>
                {
                    CheckSendWrite(epoch, write);
                    cancellation.ThrowIfCancellationRequested();
                    // Finish reading an in-flight reservation response so cancellation can remove its Send.
                    using var allocationTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                    return (await _client.SendAsync(_account, token, HttpMethod.Post, "sends/file/v2", payload, allocationTimeout.Token)
                        .ConfigureAwait(false), token);
                }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
                response = allocation.Object("sendResponse");
                if (!Guid.TryParse(response.Text("id"), out var id)) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                try
                {
                    if (recipients is not null && response.Number("authType") != 0)
                        throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
                    await WithAccessAsync(token =>
                    {
                        CheckSendWrite(epoch, write);
                        return _client.UploadSendAsync(_account, token, id, allocation, file, cancellation, progress);
                    }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
                    EnsureSendAccess(epoch);
                }
                catch
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        await _client.SendAsync(_account, reservationToken, HttpMethod.Delete, $"sends/{id}", null, cleanup.Token)
                            .ConfigureAwait(false);
                    }
                    catch (Exception error) when (error is HttpRequestException or BitwardenException or OperationCanceledException) { }
                    throw;
                }
            }

            EnsureSendAccess(epoch);
            if (!Guid.TryParse(response.Text("id"), out var sendId)) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var entry = new SendEntry(sendId, name, write.Type, 0, deletion, draft.Disabled,
                draft.PrivateNote, draft.ExpiresAt, draft.Disabled);
            return SendRecord.From(entry, response, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(userKey);
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    private Task<JsonElement> RequestSendAsync(HttpMethod method, string path, long epoch, CancellationToken cancellation,
        JsonObject? payload = null, SendWrite? write = null) => WithAccessAsync(token =>
        {
            if (write is { } change) CheckSendWrite(epoch, change);
            return _client.SendAsync(_account, token, method, path, payload, cancellation);
        }, cancellation, allowV2: true, accessEpoch: epoch);

    private async Task<(JsonElement Response, bool Cached)> ReadSendResponseAsync(Guid? id, long epoch, bool allowCached,
        CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (allowCached && IsOffline) return (ReadCachedSend(epoch, id), true);
        try
        {
            var path = id is null ? "sends" : $"sends/{id}";
            var response = await RequestSendAsync(HttpMethod.Get, path, epoch, cancellation).ConfigureAwait(false);
            return (id is null ? response.Field("data") : response, false);
        }
        catch (Exception error) when (allowCached && (error is HttpRequestException { StatusCode: null }
            or BitwardenException { Problem: BitwardenProblem.Offline }
            || error is OperationCanceledException && !cancellation.IsCancellationRequested))
        {
            cancellation.ThrowIfCancellationRequested();
            if (error is not BitwardenException) MarkSyncOffline(epoch);
            return (ReadCachedSend(epoch, id), true);
        }
    }

    private JsonElement ReadCachedSend(long epoch, Guid? id)
    {
        lock (_state)
        {
            EnsureSendAccess(epoch, allowOffline: true);
            if (id is null) return _snapshot.Body.Field("sends");
            return _snapshot.Body.Array("sends").FirstOrDefault(item =>
                Guid.TryParse(item.Text("id"), out var cachedId) && id == cachedId);
        }
    }

    private long BeginSend(bool allowOffline = false)
    {
        lock (_state)
        {
            EnsureSendAccess(_itemAccessEpoch, allowOffline);
            return _itemAccessEpoch;
        }
    }

    private void EnsureSendAccess(long epoch, bool allowOffline = false)
    {
        lock (_state)
        {
            if (_key is null || _itemAccessEpoch != epoch) throw new BitwardenException(BitwardenProblem.SessionExpired);
            if (_offline && !allowOffline) throw new BitwardenException(BitwardenProblem.Offline);
        }
    }

    private byte[] RequireSendKey(long epoch, bool allowOffline = false)
    {
        lock (_state)
        {
            EnsureSendAccess(epoch, allowOffline);
            var key = RequireVaultKey();
            if (key.Length == 64 || _v2Keys is not null) return key;
            CryptographicOperations.ZeroMemory(key);
            throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
        }
    }

    private static byte[] DecryptSendSecret(string wrapped, byte[] key)
    {
        var secret = key.Length == 64 ? BitwardenCrypto.Decrypt(wrapped, key) : BitwardenCoseCrypto.DecryptOctetStream(wrapped, key);
        if (secret.Length == 16) return secret;
        CryptographicOperations.ZeroMemory(secret);
        throw new CryptographicException("Invalid Send key length.");
    }

    private static SendEntry? ReadSend(JsonElement item, byte[] key)
    {
        if (!Guid.TryParse(item.Text("id"), out var id) || item.Text("key") is not { Length: > 0 } wrapped) return null;
        var type = item.Number("type");
        if (type is not (0 or 1 or 2)) return null;
        Guid? sharedItem = type == 2 ? Guid.Parse(RequireItemSendData(item).Object("metadata").Text("itemId")!) : null;
        var secret = DecryptSendSecret(wrapped, key);
        byte[]? contentKey = null;
        try
        {
            contentKey = SendContentKey(secret);
            var name = BitwardenCrypto.DecryptText(item.Text("name"), contentKey);
            if (string.IsNullOrEmpty(name)) return null;
            var deletes = ReadSendDate(item, "deletionDate");
            var expires = ReadSendDate(item, "expirationDate");
            var count = item.Number("accessCount");
            return new(id, name, type, count, deletes, IsInactiveSend(item, deletes, expires, count),
                BitwardenCrypto.DecryptText(item.Text("notes"), contentKey), expires,
                item.Field("disabled").ValueKind == JsonValueKind.True, sharedItem, sharedItem is null ? null : item.Text("emails"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (contentKey is not null) CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    private static bool IsInactiveSend(JsonElement item, DateTimeOffset? deletes, DateTimeOffset? expires, int count)
    {
        var now = DateTimeOffset.UtcNow;
        return item.Field("disabled").ValueKind == JsonValueKind.True || deletes <= now || expires <= now
            || item.Number("maxAccessCount") is > 0 and var maximum && count >= maximum;
    }

    private string SendLink(JsonElement send, byte[] secret)
    {
        if (secret.Length != 16 || send.Text("accessId") is not { Length: 22 } access ||
            !access.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return $"{_account.Endpoints?.WebVault ?? _account.ServerUrl}/#/send/{access}/{Base64Url.EncodeToString(secret)}";
    }

    private static DateTimeOffset? ReadSendDate(JsonElement send, string property) =>
        DateTimeOffset.TryParse(send.Text(property), CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    private static int? ReadSendMax(JsonElement send) => send.Field("maxAccessCount").ValueKind == JsonValueKind.Number
        && send.Field("maxAccessCount").TryGetInt32(out var max) ? max : null;

    private static SendAudience ReadSendAudience(JsonElement send)
    {
        if (send.Field("authType").ValueKind == JsonValueKind.Number && send.Field("authType").TryGetInt32(out var auth))
            return auth is >= 0 and <= 2 ? (SendAudience)auth : throw new SendInputException();
        return !string.IsNullOrEmpty(send.Text("password")) ? SendAudience.Password
            : !string.IsNullOrEmpty(send.Text("emails")) ? SendAudience.Email : SendAudience.Anyone;
    }

    private static void ValidateSendDates(DateTimeOffset deletion, DateTimeOffset? expiration)
    {
        var now = DateTimeOffset.UtcNow;
        if (deletion <= now.AddMinutes(1) || deletion > now.AddDays(31)
            || (expiration is { } expires && (expires <= now.AddMinutes(1) || expires > deletion)))
            throw new SendInputException();
    }

    private static byte[] SendContentKey(byte[] secret) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 64, "bitwarden-send"u8.ToArray(), "send"u8.ToArray());

    private static string EncryptSendText(string text, byte[] key)
    {
        var clear = Encoding.UTF8.GetBytes(text);
        try
        {
            var encrypted = BitwardenCrypto.EncryptMessage(clear, key);
            if (encrypted.Length > 1000) throw new SendInputException();
            return encrypted;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private static void VerifySendIdentity(JsonElement previous, JsonElement updated)
    {
        if (updated.Text("id") != previous.Text("id") || updated.Text("accessId") != previous.Text("accessId")
            || updated.Number("type") != previous.Number("type") || updated.Text("key") != previous.Text("key"))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
    }

    private static JsonElement RequireItemSendData(JsonElement send)
    {
        var data = send.Object("data");
        if (data.Number("encryptionVersion") != 1 || data.Text("data") is not { Length: > 0 and <= 500000 }
            || !Guid.TryParse(data.Object("metadata").Text("itemId"), out var id) || id == Guid.Empty
            || send.Field("authType").ValueKind != JsonValueKind.Number || send.Number("authType") != (int)SendAudience.Email
            || string.IsNullOrWhiteSpace(send.Text("emails"))
            || !string.IsNullOrEmpty(send.Text("password")))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return data;
    }

    private static bool SameSendRecipients(string? returned, string requested) =>
        returned is not null && returned.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(requested.Split(','));

    private static async Task<string> HashSendPasswordAsync(string value, byte[] secret, CancellationToken cancellation)
    {
        var password = Encoding.UTF8.GetBytes(value);
        byte[]? hash = null;
        try
        {
            hash = await Task.Run(() => Rfc2898DeriveBytes.Pbkdf2(password, secret, 100000,
                HashAlgorithmName.SHA256, 32), cancellation).ConfigureAwait(false);
            return Convert.ToBase64String(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (hash is not null) CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static string? ParseRecipients(string? input)
    {
        if (input is null) return null;
        var entries = input.Split([',', ';', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var joined = string.Join(',', entries);
        if (entries.Length == 0 || joined.Length > 2500 || entries.Any(entry => !AccountProfile.IsEmailValid(entry)))
            throw new SendInputException();
        return joined;
    }
}

public sealed partial class BitwardenClient
{
    private static readonly HttpClient SendUploads = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1),
    })
    {
        Timeout = TimeSpan.FromMinutes(15),
    };

    internal async Task<JsonElement> SendAsync(AccountProfile account, string token, HttpMethod method, string path,
        JsonObject? payload, CancellationToken cancellation, bool expectJson = true, bool allowMissingDelete = true)
    {
        using var request = new HttpRequestMessage(method, Api(account, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (payload is not null) request.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (method != HttpMethod.Delete && expectJson) return await ReadAsync(response, cancellation).ConfigureAwait(false);
        if (!allowMissingDelete || method != HttpMethod.Delete || response.StatusCode != HttpStatusCode.NotFound)
            response.EnsureSuccessStatusCode();
        return default;
    }

    internal async Task<bool> UploadSendAsync(AccountProfile account, string token, Guid id, JsonElement allocation,
        Stream file, CancellationToken cancellation, IProgress<FileTransferProgress>? progress = null)
    {
        var kind = allocation.Number("fileUploadType");
        var fileId = allocation.Object("sendResponse").Object("file").Text("id");
        using var request = new HttpRequestMessage();
        var stream = new EncryptedUploadContent(file, progress, cancellation);
        stream.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        if (kind == 0 && fileId is { Length: > 0 and <= 128 } &&
            fileId.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-'))
        {
            request.Method = HttpMethod.Post;
            request.RequestUri = new Uri(Api(account, $"sends/{id}/file/{fileId}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var form = new MultipartFormDataContent();
            form.Add(stream, "data", "send.bin");
            request.Content = form;
        }
        else if (kind == 1 && Uri.TryCreate(allocation.Text("url"), UriKind.Absolute, out var azure) && azure.Scheme == "https" &&
            azure.UserInfo.Length == 0)
        {
            request.Method = HttpMethod.Put;
            request.RequestUri = azure;
            request.Headers.TryAddWithoutValidation("x-ms-blob-type", "BlockBlob");
            request.Content = stream;
        }
        else
        {
            stream.Dispose();
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        }

        using var response = await (ReferenceEquals(_http, DefaultHttp) ? SendUploads : _http)
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
        if (kind == 0 && response.StatusCode == HttpStatusCode.Unauthorized)
            throw new BitwardenException(BitwardenProblem.SessionExpired);
        response.EnsureSuccessStatusCode();
        return true;
    }
}
