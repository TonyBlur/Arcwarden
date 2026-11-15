using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public sealed record ItemSendResult(SendEntry Entry, string Link);

public sealed partial class VaultSession
{
    public int? ItemSharePolicyHours
    {
        get { lock (_state) return ItemShareRules().Hours; }
    }

    public async Task<ItemSendResult> ShareItemAsync(Guid itemId, DateTimeOffset? expectedRevision, string recipients,
        TimeSpan lifetime, bool oneTime, CancellationToken cancellation)
    {
        var addresses = ParseRecipients(recipients) ?? throw new SendInputException();
        var epoch = BeginSend();
        var userKey = RequireSendKey(epoch);
        var secret = RandomNumberGenerator.GetBytes(16);
        var sendKey = SendContentKey(secret);
        try
        {
            var (response, token, payload, expires) = await WithAccessAsync(async token =>
            {
                JsonObject payload;
                DateTimeOffset expires;
                lock (_state)
                {
                    EnsureSendAccess(epoch);
                    var rules = ItemShareRules();
                    var cipher = FindCipher(itemId);
                    if (!rules.Allowed || !CanShareCipher(cipher) || !CanReadSecrets(cipher)
                        || ItemDate(cipher.Text("revisionDate")) != expectedRevision)
                        throw new VaultInputException();

                    var duration = rules.Hours is { } hours ? TimeSpan.FromHours(hours) : lifetime;
                    if (duration <= TimeSpan.FromMinutes(1) || duration > TimeSpan.FromDays(31)) throw new SendInputException();
                    expires = DateTimeOffset.UtcNow + duration;
                    payload = CreateItemSendPayload(itemId, cipher, userKey, sendKey);
                    payload["key"] = userKey.Length == 64 ? BitwardenCrypto.EncryptMessage(secret, userKey)
                        : BitwardenCoseCrypto.EncryptOctetStream(secret, userKey);
                    payload["type"] = 2;
                    payload["authType"] = (int)SendAudience.Email;
                    payload["emails"] = addresses;
                    payload["expirationDate"] = expires;
                    payload["deletionDate"] = expires;
                    payload["maxAccessCount"] = oneTime ? 1 : (int?)null;
                    payload["disabled"] = false;
                    payload["hideEmail"] = false;
                }

                var response = await _client.SendAsync(_account, token, HttpMethod.Post, "sends", payload, cancellation)
                    .ConfigureAwait(false);
                return (response, token, payload, expires);
            }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);

            var sameKey = response.Text("key") == payload["key"]!.GetValue<string>();
            try
            {
                if (!sameKey || response.Number("type") != 2 || !SameSendRecipients(response.Text("emails"), addresses)
                    || !SameCreatedItemData(payload["data"]!.AsObject(), RequireItemSendData(response))
                    || ReadSendMax(response) != (oneTime ? 1 : (int?)null))
                    throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                var entry = ReadSend(response, userKey) ?? throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                if (entry.ExpiresAt is not { } expiration || entry.DeletesAt is not { } deletion
                    || (expiration - expires).Duration() > TimeSpan.FromSeconds(1)
                    || (deletion - expires).Duration() > TimeSpan.FromSeconds(1) || entry.Inactive)
                    throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                var link = SendLink(response, secret);
                cancellation.ThrowIfCancellationRequested();
                EnsureSendAccess(epoch);
                return new(entry, link);
            }
            catch
            {
                if (sameKey && Guid.TryParse(response.Text("id"), out var sendId) && sendId != Guid.Empty)
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        await _client.SendAsync(_account, token, HttpMethod.Delete, $"sends/{sendId}", null, cleanup.Token)
                            .ConfigureAwait(false);
                    }
                    catch (Exception error) when (error is HttpRequestException or BitwardenException or OperationCanceledException) { }
                }
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(userKey);
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(sendKey);
        }
    }

    private static bool SameCreatedItemData(JsonObject request, JsonElement response)
    {
        var original = request["metadata"]!.AsObject();
        var saved = response.Object("metadata");
        return request["data"]!.GetValue<string>() == response.Text("data")
            && Guid.TryParse(saved.Text("itemId"), out var id) && id == original["itemId"]!.GetValue<Guid>()
            && (string?)original["folderName"] == saved.Text("folderName")
            && (string?)original["organizationName"] == saved.Text("organizationName")
            && ((JsonArray?)original["collectionNames"] ?? []).Select(name => (string?)name)
                .SequenceEqual(saved.Array("collectionNames").Select(name => name.ValueKind == JsonValueKind.String ? name.GetString() : null))
            && (DateTimeOffset?)original["creationDate"] == ReadSendDate(saved, "creationDate")
            && (DateTimeOffset?)original["revisionDate"] == ReadSendDate(saved, "revisionDate");
    }

    private (bool Allowed, int? Hours) ItemShareRules()
    {
        var profile = _snapshot.Body.Object("profile");
        if (_key is null || _offline || (profile.Field("premium").ValueKind != JsonValueKind.True
            && profile.Field("premiumFromOrganization").ValueKind != JsonValueKind.True))
            return (false, null);

        int? hours = null;
        foreach (var policy in _snapshot.Body.Array("policies").Where(policy => policy.Number("type") is 6 or 21 && PolicyApplies(policy)))
        {
            var data = policy.Object("data");
            var allowedTypes = data.Field("allowedSendTypes");
            if (policy.Number("type") == 6 || data.Field("disableSend").ValueKind == JsonValueKind.True
                || data.Number("whoCanAccess") == 1 || (allowedTypes.ValueKind == JsonValueKind.Array
                    && !allowedTypes.EnumerateArray().Any(type => type.ValueKind == JsonValueKind.Number
                        && type.TryGetInt32(out var number) && number == 2)))
                return (false, null);
            if (data.Number("deletionHours") is > 0 and <= 744 and var limit)
                hours = Math.Min(hours ?? limit, limit);
        }
        return (true, hours);
    }

    private bool CanShareCipher(JsonElement cipher)
    {
        if (!IsSupportedItemType(cipher.Number("type")) || cipher.Number("type") == 5
            || cipher.Field("archivedDate").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
            || cipher.Field("deletedDate").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
            || !HasReadPermission(cipher) || !CanViewPasswords(cipher))
            return false;

        if (cipher.Text("organizationId") is null) return true;
        if (!HasEditPermission(cipher) || !Guid.TryParse(cipher.Text("organizationId"), out var organization)) return false;
        var selected = CollectionIds(cipher);
        return selected.Length == 0 || _snapshot.Body.Array("collections").Any(collection =>
            Guid.TryParse(collection.Text("id"), out var id) && selected.Contains(id)
            && Guid.TryParse(collection.Text("organizationId"), out var owner) && owner == organization
            && collection.Field("readOnly").ValueKind == JsonValueKind.False
            && collection.Field("hidePasswords").ValueKind == JsonValueKind.False
            && collection.Field("hasEnabledAccessRule").ValueKind is JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined);
    }

    private JsonObject CreateItemSendPayload(Guid id, JsonElement cipher, byte[] userKey, byte[] sendKey)
    {
        var type = cipher.Number("type");
        var itemKey = ItemKey(cipher, userKey);
        try
        {
            var key = itemKey ?? userKey;
            using var blob = BitwardenCipherBlob.IsPresent(cipher)
                ? BitwardenCipherBlob.Open(cipher.Text("data")!, key, TypeNames[type - 1]) : null;
            if (blob is null && key.Length == 32) throw new VaultInputException();
            var snapshot = blob?.CloneContent() ?? MigrateLegacyContent(cipher, key, type,
                includeHistoryAndPasskeys: false, requireUriChecksum: _v2Keys is not null);
            snapshot.Remove("passwordHistory");
            snapshot["typeData"]!.AsObject().Remove("fido2Credentials");

            var sealedSnapshot = BitwardenCipherBlob.Seal(snapshot, sendKey);
            if (sealedSnapshot.Length > 500000 || snapshot["name"] is not JsonValue label
                || !label.TryGetValue<string>(out var name) || string.IsNullOrWhiteSpace(name))
                throw new SendInputException();
            var selected = CollectionIds(cipher);
            var metadata = new JsonObject
            {
                ["itemId"] = id,
                ["creationDate"] = ItemDate(cipher.Text("creationDate")),
                ["revisionDate"] = ItemDate(cipher.Text("revisionDate")),
                ["folderName"] = Guid.TryParse(cipher.Text("folderId"), out var folder)
                    && ReadFolders(userKey, folder).FirstOrDefault() is { } resolved
                        ? EncryptSendText(resolved.Name, sendKey) : null,
                ["collectionNames"] = selected.Length == 0 ? null : new JsonArray(ReadCollections(selected.ToHashSet())
                    .Select(collection => (JsonNode)JsonValue.Create(EncryptSendText(collection.Name, sendKey))!).ToArray()),
                ["organizationName"] = Guid.TryParse(cipher.Text("organizationId"), out var owner)
                    ? _organizations.GetValueOrDefault(owner).Text("name") : null,
            };
            return new JsonObject
            {
                ["name"] = EncryptSendText(name, sendKey),
                ["data"] = new JsonObject { ["encryptionVersion"] = 1, ["data"] = sealedSnapshot, ["metadata"] = metadata },
            };
        }
        finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
    }
}
