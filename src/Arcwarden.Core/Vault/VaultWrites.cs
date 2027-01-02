using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public enum VaultMutation { Favorite, Archive, Unarchive, Trash, Restore, PermanentDelete }

public sealed record VaultWebsite(string Address, int? Match = null, int SourceIndex = -1);
public enum VaultFieldType { Text, Hidden, Boolean, Linked }
public sealed record VaultCustomField(string Name, VaultFieldType Type = VaultFieldType.Text, string Value = "",
    int? LinkedId = null, int SourceIndex = -1);
public sealed record VaultPasskey(int SourceIndex, string RelyingParty, string UserName);
public sealed record VaultPasswordHistoryEntry(string Password, DateTimeOffset? LastUsed);
public sealed record VaultItemDetails(IReadOnlyDictionary<string, string> Fields, IReadOnlyList<VaultWebsite> Websites,
    IReadOnlyList<VaultCustomField> CustomFields, IReadOnlyList<VaultPasskey> Passkeys,
    DateTimeOffset? PasswordUpdated = null, int PasswordHistoryCount = 0);

public sealed record VaultEditDraft(Guid Id, int Type, string? Revision, IReadOnlyDictionary<string, string> Fields,
    Guid? CloneSource = null, Guid? FolderId = null, bool? Favorite = null,
    IReadOnlyList<VaultWebsite>? Websites = null, IReadOnlyList<VaultCustomField>? CustomFields = null,
    IReadOnlyList<VaultPasskey>? Passkeys = null, IReadOnlySet<int>? RemovedPasskeys = null,
    string? ContentFingerprint = null, bool? RequireMasterPassword = null,
    Guid? OrganizationId = null, IReadOnlyList<Guid>? CollectionIds = null, bool SecretsHidden = false,
    DateTimeOffset? PasswordUpdated = null, int PasswordHistoryCount = 0);

internal sealed record VaultClonePreview(Guid Id, int Type, string? Revision, string Fingerprint, long AccessEpoch, bool HasPasskeys);

public sealed class VaultInputException : Exception;
public sealed class VaultFolderMoveIncompleteException(Exception inner)
    : Exception("The folder was created, but the move could not be confirmed.", inner);

public sealed class VaultCreationUnconfirmedException(Exception? inner = null)
    : Exception("The server may have created the item. Sync and check the vault before creating it again.", inner);

public sealed partial class VaultSession
{
    public const int MaxFolderNameLength = 1000;

    private static readonly string[] EditableRequestFields =
        ["type", "key", "organizationId", "collectionIds", "folderId", "name", "notes", "favorite", "reprompt", "login", "secureNote",
         "card", "identity", "sshKey", "bankAccount", "driversLicense", "passport", "fields", "passwordHistory", "archivedDate"];

    private static readonly string[][] TypeFields =
    [
        ["username", "password", "totp"], [], ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
        ["title", "firstName", "middleName", "lastName", "username", "company", "email", "phone", "ssn",
         "passportNumber", "licenseNumber", "address1", "address2", "address3", "city", "state", "postalCode", "country"],
        ["privateKey", "publicKey", "keyFingerprint"],
        ["bankName", "nameOnAccount", "accountType", "accountNumber", "routingNumber", "branchNumber", "pin", "swiftCode", "iban", "bankContactPhone"],
        ["firstName", "middleName", "lastName", "licenseNumber", "dateOfBirth", "issuingCountry", "issuingState", "issuingAuthority", "issueDate", "expirationDate", "licenseClass"],
        ["givenName", "surname", "dateOfBirth", "sex", "birthPlace", "nationality", "passportNumber", "passportType", "nationalIdentificationNumber", "issuingCountry", "issuingAuthority", "issueDate", "expirationDate"],
    ];

    private static readonly string[] TypeNames = ["login", "secureNote", "card", "identity", "sshKey", "bankAccount", "driversLicense", "passport"];

    private static bool IsSupportedItemType(int type) => type >= 1 && type <= TypeNames.Length;

    public static IReadOnlyList<string> ItemTypeFields(int type) =>
        IsSupportedItemType(type) ? TypeFields[type - 1] : [];

    private static readonly string[][] QuickCopyFields =
    [
        [], ["notes"], ["number", "code"], ["username", "email", "phone", "ssn", "passportNumber", "licenseNumber"],
        ["privateKey", "publicKey", "keyFingerprint"], ["accountNumber", "routingNumber", "branchNumber", "pin", "swiftCode", "iban"],
        ["licenseNumber"], ["passportNumber", "nationalIdentificationNumber"],
    ];

    public string? ReadItemCopyValue(Guid id, DateTimeOffset? revision, string field)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            var type = cipher.Number("type");
            if (_key is null || !IsSupportedItemType(type) || !CanReadItem(cipher)
                || ItemDate(cipher.Text("revisionDate")) != revision || !QuickCopyFields[type - 1].Contains(field)) return null;
            return IsSensitiveField(field) ? ReadItemSecret(id, revision, field) : ReadItemDetails(id)?.Fields.GetValueOrDefault(field);
        }
    }

    public static bool IsValidItemDate(string? value) => string.IsNullOrEmpty(value)
        || DateOnly.TryParseExact(value, ["yyyy-MM-dd", "yyyy-M-d", "yyyy-MM-d", "yyyy-M-dd"],
            System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _);

    public static bool AreItemFieldsValid(int type, IReadOnlyDictionary<string, string> fields)
    {
        if (!IsSupportedItemType(type)) return false;
        if (type < 6) return true;
        foreach (var field in TypeFields[type - 1])
        {
            if (!fields.TryGetValue(field, out var value)) continue;
            if (value.Length > 1000 || (field is "dateOfBirth" or "issueDate" or "expirationDate" && !IsValidItemDate(value))
                || (field == "pin" && value.Any(character => !char.IsAsciiDigit(character)))) return false;
        }
        return true;
    }

    public static VaultEditDraft NewDraft(int type, Guid? folder = null, Guid? organization = null, IReadOnlyList<Guid>? collections = null)
    {
        if (!IsSupportedItemType(type)) throw new VaultInputException();
        var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["name"] = "", ["notes"] = "" };
        foreach (var field in TypeFields[type - 1]) fields[field] = "";
        return new(Guid.Empty, type, null, fields, FolderId: folder, Favorite: false,
            Websites: type == 1 ? [new("")] : null, CustomFields: [], OrganizationId: organization, CollectionIds: collections);
    }

    public Task SaveFolderAsync(Guid id, string name, CancellationToken cancellation)
    {
        JsonObject payload;
        long epoch;
        lock (_state)
        {
            if (id != Guid.Empty) RequireExistingFolder(id);
            epoch = _itemAccessEpoch;
            payload = EncryptFolderName(name);
        }
        return id == Guid.Empty
            ? WriteVaultRequestAsync(HttpMethod.Post, "folders", payload, cancellation, allowV2: WritesPersonalBlobs, accessEpoch: epoch)
            : WriteVaultRequestAsync(HttpMethod.Put, $"folders/{id}", payload, cancellation, allowV2: WritesPersonalBlobs, accessEpoch: epoch);
    }

    private JsonObject EncryptFolderName(string name)
    {
        var trimmed = name.Trim();
        if (trimmed.Length == 0 || Encoding.UTF8.GetByteCount(trimmed) > MaxFolderNameLength)
            throw new VaultInputException();
        var key = RequireVaultKey();
        try { return new JsonObject { ["name"] = EncryptVaultText(trimmed, key) }; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public Task DeleteFolderAsync(Guid id, CancellationToken cancellation)
    {
        long epoch;
        lock (_state)
        {
            RequireExistingFolder(id);
            epoch = _itemAccessEpoch;
        }
        return WriteVaultRequestAsync(HttpMethod.Delete, $"folders/{id}", null, cancellation,
            allowV2: WritesPersonalBlobs, accessEpoch: epoch);
    }

    private void RequireExistingFolder(Guid id)
    {
        lock (_state)
        {
            if (_key is null || id == Guid.Empty || !CurrentFolderRecords
                    .Any(folder => Guid.TryParse(folder.Text("id"), out var folderId) && folderId == id))
                throw new VaultInputException();
        }
    }

    public Task CreateItemAsync(VaultEditDraft draft, CancellationToken cancellation) =>
        CreateItemCoreAsync(draft, cancellation, requireId: false);

    public Task<Guid> CreateItemWithIdAsync(VaultEditDraft draft, CancellationToken cancellation) =>
        CreateItemCoreAsync(draft, cancellation, requireId: true);

    private Task<Guid> CreateItemCoreAsync(VaultEditDraft draft, CancellationToken cancellation, bool requireId, SitePasskeyWrite? sitePasskey = null)
    {
        if (draft.Id != Guid.Empty || draft.SecretsHidden || !AreItemFieldsValid(draft.Type, draft.Fields) || !draft.Fields.TryGetValue("name", out var name)
            || string.IsNullOrWhiteSpace(name) || name.Length > 200) throw new VaultInputException();
        if (WritesPersonalBlobs && draft.OrganizationId is null) return CreatePersonalBlobAsync(draft, name, cancellation, requireId, sitePasskey);
        byte[] vaultKey;
        long accessEpoch;
        lock (_state)
        {
            accessEpoch = _itemAccessEpoch;
            vaultKey = RequireVaultKey();
        }
        var itemKey = RandomNumberGenerator.GetBytes(64);
        byte[]? organizationKey = null;
        string? organizationEnvelope = null;
        JsonObject payload;
        try
        {
            var section = TypeNames[draft.Type - 1];
            lock (_state)
            {
                if (_key is null || accessEpoch != _itemAccessEpoch || sitePasskey is { } registration && registration.Epoch != accessEpoch)
                    throw new VaultInputException();
                if (draft.OrganizationId is { } owner)
                {
                    organizationKey = OrganizationDestinationKey(owner, draft.CollectionIds, vaultKey);
                    organizationEnvelope = _organizations[owner].Text("key");
                }
                else if (!AllowsPersonalOwnership || draft.CollectionIds is { Count: > 0 }) throw new VaultInputException();
                payload = new JsonObject();
                if (draft.CloneSource is { } source)
                {
                    var original = FindCipher(source);
                    if (!CloneSourceMatches(original, draft.Type, draft.Revision, draft.ContentFingerprint))
                        throw new VaultInputException();
                    // Rebuild supported content from the authorized draft. Copying an
                    // opaque source section could retain a passkey or a value wrapped
                    // with the source key after the clone receives its independent key.
                    if (draft.Type == 1)
                        payload["login"] = CopyProperties(original.Object("login"), ["autofillOnPageLoad", "httpAuthenticationEnabled"]);
                }
                payload["type"] = draft.Type;
                payload["encryptedFor"] = _snapshot.UserId;
                payload["organizationId"] = draft.OrganizationId?.ToString();
                payload.Remove("collectionIds");
                payload["folderId"] = draft.FolderId;
                if (draft.RequireMasterPassword is { } reprompt) payload["reprompt"] = reprompt ? 1 : 0;
                if (draft.Favorite is { } favorite) payload["favorite"] = favorite;
                payload["name"] = name.Trim();
                payload["notes"] = draft.Fields.GetValueOrDefault("notes");
                if (payload[section] is not JsonObject data)
                {
                    data = new JsonObject();
                    payload[section] = data;
                }
                foreach (var field in TypeFields[draft.Type - 1]) SetProperty(data, field, draft.Fields.GetValueOrDefault(field));
                if (draft.Type == 2) data["type"] = 0;
                if (draft.Type == 1 && draft.Websites is null)
                {
                    if (Property(data, "uris") is not JsonArray uris)
                    {
                        uris = new JsonArray();
                        SetProperty(data, "uris", uris);
                    }
                    var uri = draft.Fields.GetValueOrDefault("uri");
                    if (string.IsNullOrWhiteSpace(uri))
                    {
                        if (uris.Count > 0) uris.RemoveAt(0);
                    }
                    else
                    {
                        if (uris.Count == 0) uris.Add((JsonNode)new JsonObject());
                        if (uris[0] is not JsonObject) uris[0] = new JsonObject();
                        SetProperty(uris[0]!.AsObject(), "uri", uri.Trim());
                    }
                    SetProperty(data, "uri", null);
                }
                TransformItem(payload, itemKey, encrypt: true);
                if (sitePasskey is not null) ApplySitePasskey(data, sitePasskey, itemKey);
                if (draft.Type == 1 && draft.Websites is { } websites) ApplyWebsites(data, websites, itemKey);
                if (draft.CustomFields is { } customFields) ApplyCustomFields(payload, customFields, itemKey);
                payload["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, organizationKey ?? vaultKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(itemKey);
            if (organizationKey is not null) CryptographicOperations.ZeroMemory(organizationKey);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
        return SendCreatedItemAsync(draft, payload, cancellation, requireId, allowV2: draft.OrganizationId is not null,
            accessEpoch: accessEpoch, expectedOrganizationKey: organizationEnvelope, allowOffline: sitePasskey is null);
    }

    private async Task<Guid> SendCreatedItemAsync(VaultEditDraft draft, JsonObject payload, CancellationToken cancellation,
        bool requireId, bool allowV2 = false, long? accessEpoch = null, string? expectedOrganizationKey = null,
        bool allowOffline = true)
    {
        var request = draft.OrganizationId is null ? payload : new JsonObject
            {
                ["cipher"] = payload,
                ["collectionIds"] = new JsonArray(draft.CollectionIds!.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
            };
        var path = draft.OrganizationId is null ? "ciphers" : "ciphers/create";
        if (allowOffline && IsOffline)
            return CommitOfflineCreate(draft, payload, request, path, allowV2, accessEpoch);
        try
        {
            return await WithAccessAsync(async token =>
            {
                cancellation.ThrowIfCancellationRequested();
                lock (_state)
                {
                    if (draft.CloneSource is { } source && (accessEpoch != _itemAccessEpoch
                        || !CloneSourceMatches(FindCipher(source), draft.Type, draft.Revision, draft.ContentFingerprint)))
                        throw new VaultInputException();
                    if (draft.OrganizationId is { } organization)
                    {
                        var userKey = RequireVaultKey();
                        try
                        {
                            var currentKey = OrganizationDestinationKey(organization, draft.CollectionIds, userKey);
                            CryptographicOperations.ZeroMemory(currentKey);
                            if (expectedOrganizationKey is null || _organizations[organization].Text("key") != expectedOrganizationKey)
                                throw new VaultInputException();
                        }
                        finally { CryptographicOperations.ZeroMemory(userKey); }
                    }
                }
                JsonElement response;
                try { response = await _client.SendAsync(_account, token, HttpMethod.Post, path, request, cancellation, expectJson: requireId).ConfigureAwait(false); }
                catch (HttpRequestException error) when (allowOffline && IsPreConnectFailure(error)) { throw; }
                catch (Exception error) when (requireId && (error is OperationCanceledException
                    or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
                    || error is HttpRequestException network && (network.StatusCode is null || (int)network.StatusCode >= 500)))
                { throw new VaultCreationUnconfirmedException(error); }
                if (!requireId) return Guid.Empty;
                if (!Guid.TryParse(response.Text("id"), out var id) || id == Guid.Empty
                    || response.Text("key") is { } responseKey && responseKey != payload["key"]?.GetValue<string>()
                    || response.Field("type").ValueKind != JsonValueKind.Undefined && response.Number("type") != draft.Type)
                    throw new VaultCreationUnconfirmedException();
                lock (_state)
                    if (FindCipher(id).ValueKind == JsonValueKind.Object) throw new VaultCreationUnconfirmedException();
                return id;
            }, cancellation, allowV2: allowV2, accessEpoch: accessEpoch).ConfigureAwait(false);
        }
        catch (Exception error) when (allowOffline && (error is BitwardenException { Problem: BitwardenProblem.Offline } || IsPreConnectFailure(error)))
        {
            return CommitOfflineCreate(draft, payload, request, path, allowV2, accessEpoch);
        }
    }

    public async Task ModifyItemsAsync(IReadOnlyCollection<Guid> ids, VaultMutation mutation, CancellationToken cancellation)
    {
        var targets = ids.Distinct().ToArray();
        if (targets.Length is < 1 or > 500) throw new VaultInputException();
        if (mutation == VaultMutation.PermanentDelete)
        {
            await DeletePermanentlyAsync(targets, cancellation).ConfigureAwait(false);
            return;
        }
        var action = mutation switch
        {
            VaultMutation.Trash => "delete",
            VaultMutation.Restore => "restore",
            VaultMutation.Archive => "archive",
            VaultMutation.Unarchive => "unarchive",
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };
        long epoch;
        bool offline;
        lock (_state)
        {
            if (_key is null || targets.Any(id => !CanMutate(FindCipher(id), mutation)))
                throw new VaultInputException();
            epoch = _itemAccessEpoch;
            offline = _offline;
        }
        if (offline)
        {
            foreach (var id in targets) CommitOfflineMutation(id, mutation, epoch);
            return;
        }
        try
        {
            await WriteVaultRequestAsync(HttpMethod.Put, $"ciphers/{action}",
                new JsonObject { ["ids"] = new JsonArray(targets.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()) }, cancellation,
                allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
        }
        catch (HttpRequestException error) when (mutation == VaultMutation.Unarchive && _account.Server == AccountServer.SelfHosted
            && error.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented)
        {
            // Older servers may expose only the individual unarchive route.
            foreach (var id in targets) await ModifyItemAsync(id, mutation, cancellation, epoch).ConfigureAwait(false);
        }
        catch (Exception error) when (IsNetworkFailure(error, cancellation))
        {
            foreach (var id in targets) CommitOfflineMutation(id, mutation, epoch);
        }
    }

    internal int CountConfirmedArchiveAndRestore(IReadOnlyCollection<Guid> ids, VaultMutation change)
    {
        if (change is not (VaultMutation.Restore or VaultMutation.Archive or VaultMutation.Unarchive))
            throw new ArgumentOutOfRangeException(nameof(change));
        lock (_state)
        {
            if (_key is null) throw new VaultInputException();
            return ids.Count(id =>
            {
                var cipher = FindCipher(id);
                var archived = cipher.Field("archivedDate").ValueKind;
                return HasReadPermission(cipher)
                    && (cipher.Field("deletedDate").ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
                    && change switch
                    {
                        VaultMutation.Archive => archived == JsonValueKind.String,
                        VaultMutation.Unarchive => archived is JsonValueKind.Undefined or JsonValueKind.Null,
                        _ => true,
                    };
            });
        }
    }

    public Task MoveItemsToFolderAsync(IReadOnlyCollection<Guid> ids, Guid? folderId, CancellationToken cancellation) =>
        MoveItemsToFolderAsync(ids, folderId, null, cancellation);

    public async Task MoveItemsToFolderAsync(IReadOnlyCollection<Guid> ids, Guid? folderId, string? newFolderName,
        CancellationToken cancellation)
    {
        if (ids.Count is < 1 or > 500 || folderId == Guid.Empty || folderId.HasValue && newFolderName is not null)
            throw new VaultInputException();
        var selection = ids.Distinct().ToArray();
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;

        // A token refresh can retry the move. Reuse the folder already created by the first attempt.
        Guid? createdFolder = null;
        try
        {
            await WithAccessAsync(async token =>
            {
                JsonObject? folderPayload = null;
                lock (_state)
                {
                    ValidateItems();
                    if (folderId is { } folder) RequireExistingFolder(folder);
                    if (newFolderName is not null && createdFolder is null) folderPayload = EncryptFolderName(newFolderName);
                }

                if (folderPayload is not null)
                {
                    cancellation.ThrowIfCancellationRequested();
                    JsonElement response;
                    try
                    {
                        response = await _client.SendAsync(_account, token, HttpMethod.Post, "folders",
                            folderPayload, cancellation).ConfigureAwait(false);
                    }
                    catch (Exception error) when (error is OperationCanceledException
                        or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
                        || error is HttpRequestException network && (network.StatusCode is null || (int)network.StatusCode >= 500))
                    {
                        throw new VaultCreationUnconfirmedException(error);
                    }
                    if (!Guid.TryParse(response.Text("id"), out var id) || id == Guid.Empty)
                        throw new VaultCreationUnconfirmedException();
                    createdFolder = id;
                }

                var payload = new JsonObject
                {
                    ["ids"] = new JsonArray(selection.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
                    ["folderId"] = createdFolder ?? folderId,
                };
                lock (_state) ValidateItems();
                cancellation.ThrowIfCancellationRequested();
                return await _client.SendAsync(_account, token, HttpMethod.Put, "ciphers/move", payload,
                    cancellation, expectJson: false).ConfigureAwait(false);
            }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
        }
        catch (Exception error) when (createdFolder.HasValue && error is (VaultInputException or BitwardenException
            or HttpRequestException or OperationCanceledException))
        {
            throw new VaultFolderMoveIncompleteException(error);
        }

        void ValidateItems()
        {
            if (_key is null || epoch != _itemAccessEpoch) throw new VaultInputException();
            foreach (var id in selection)
            {
                var cipher = FindCipher(id);
                if (!CanReadItem(cipher) || !SupportsItemManagement(cipher) || cipher.Text("deletedDate") is not null)
                    throw new VaultInputException();
            }
        }
    }


    public VaultEditDraft? ReadEditDraft(Guid id) => ReadDraft(id, editing: true);

    internal VaultClonePreview? ReadClonePreview(Guid id)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            var type = cipher.Number("type");
            if (!CanCloneSource(cipher, type) || _key?.Open() is not { } vaultKey) return null;
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, type);
                if (_v2Keys is not null && !content.IsBlob && !content.HasAuthenticatedFieldKey) return null;
                var hasPasskeys = type == 1 && content.TypeData(type).Array("fido2Credentials").Any();
                return new(id, type, cipher.Text("revisionDate"), EditFingerprint(cipher), _itemAccessEpoch, hasPasskeys);
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    internal VaultEditDraft? ReadCloneDraft(VaultClonePreview preview)
    {
        lock (_state)
        {
            var source = FindCipher(preview.Id);
            if (_key is null || preview.AccessEpoch != _itemAccessEpoch
                || !CloneSourceMatches(source, preview.Type, preview.Revision, preview.Fingerprint))
                return null;
            return ReadDraft(preview.Id, editing: true) is { } original
                ? original with { Id = Guid.Empty, CloneSource = preview.Id, Passkeys = null, RemovedPasskeys = null }
                : null;
        }
    }

    private bool CanCloneSource(JsonElement cipher, int type) => cipher.Number("type") == type
        && cipher.Field("deletedDate").ValueKind is JsonValueKind.Undefined or JsonValueKind.Null
        && CanReadSecrets(cipher) && CanEditVaultItem(cipher, type);

    private bool CloneSourceMatches(JsonElement cipher, int type, string? revision, string? fingerprint) =>
        CanCloneSource(cipher, type) && cipher.Text("revisionDate") == revision
        && (fingerprint is null || EditFingerprint(cipher) == fingerprint);

    public VaultItemDetails? ReadItemDetails(Guid id) =>
        ReadDraft(id, editing: false) is { } view
            ? new(view.Fields, view.Websites ?? [], view.CustomFields ?? [], view.Passkeys ?? [],
                view.PasswordUpdated, view.PasswordHistoryCount)
            : null;

    public static bool IsSensitiveField(string field) =>
        field is "password" or "totp" or "number" or "code" or "ssn" or "passportNumber" or "licenseNumber" or "privateKey"
            or "accountNumber" or "pin" or "swiftCode" or "iban" or "nationalIdentificationNumber";

    private VaultEditDraft? ReadDraft(Guid id, bool editing)
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return null;
            try
            {
                var cipher = FindCipher(id);
                var type = cipher.Number("type");
                if (!CanReadItem(cipher) || !IsSupportedItemType(type)
                    || (editing && !CanEditDraft(cipher, type))) return null;
                var secretsHidden = !CanViewPasswords(cipher);
                using var content = OpenCipherContent(cipher, vaultKey, type);
                if (editing && _v2Keys is not null && !content.IsBlob && !content.HasAuthenticatedFieldKey) return null;
                string Read(string? value, bool sensitive = false)
                {
                    if (!sensitive) return content.Read(value) ?? "";
                    if (editing) return secretsHidden ? "" : content.Read(value) ?? "";
                    return string.IsNullOrEmpty(value) ? "" : "••••••••";
                }
                var fields = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["name"] = content.Read(content.Properties.Text("name")) ?? "",
                    ["notes"] = content.Read(content.Properties.Text("notes")) ?? "",
                };
                var data = content.TypeData(type);
                foreach (var property in TypeFields[type - 1])
                    fields[property] = Read(content.Text(data, property), IsSensitiveField(property));
                var requireUriChecksum = _accountSecurityVersion >= 2 && !content.IsBlob;
                var websites = data.Array("uris").Select((entry, index) => new VaultWebsite(
                    content.ReadUri(entry, requireUriChecksum) ?? "", OptionalNumber(entry, "match"), index))
                    .Where(website => !requireUriChecksum || website.Address.Length != 0).ToArray();
                if (type == 1 && websites.Length == 0 && !requireUriChecksum)
                    websites = [new(content.Read(data.Text("uri")) ?? "")];
                var customFields = content.Properties.Array("fields").Select((field, index) =>
                {
                    var fieldType = (VaultFieldType)field.Number("type");
                    return new VaultCustomField(Read(field.Text("name")), fieldType,
                        Read(field.Text("value"), IsProtectedCustomField(fieldType)),
                        OptionalNumber(field, "linkedId"), index);
                }).ToArray();
                var passkeys = editing && secretsHidden ? [] : data.Array("fido2Credentials").Select((entry, index) => new VaultPasskey(index,
                    content.Read(entry.Text("rpName") ?? entry.Text("rpId")) ?? "",
                    content.Read(entry.Text("userName")) ?? "")).ToArray();
                var passwordUpdated = !secretsHidden && type == 1 ? ItemDate(data.Text("passwordRevisionDate")) : null;
                var passwordHistoryCount = !secretsHidden
                    ? content.Properties.Array("passwordHistory").Take(5).Count(entry => entry.Text("password") is { Length: > 0 })
                    : 0;
                return new(id, type, cipher.Text("revisionDate"), fields,
                    FolderId: Guid.TryParse(cipher.Text("folderId"), out var folder) ? folder : null,
                    Favorite: cipher.Field("favorite").ValueKind == JsonValueKind.True,
                    Websites: type == 1 ? websites : null, CustomFields: customFields, Passkeys: passkeys,
                    ContentFingerprint: editing ? EditFingerprint(cipher) : null,
                    RequireMasterPassword: ItemReprompt(cipher) == 1,
                    OrganizationId: Guid.TryParse(cipher.Text("organizationId"), out var organization) ? organization : null,
                    CollectionIds: CollectionIds(cipher), SecretsHidden: secretsHidden,
                    PasswordUpdated: passwordUpdated, PasswordHistoryCount: passwordHistoryCount);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(vaultKey);
            }
        }
    }

    public string? ReadItemSecret(Guid id, DateTimeOffset? revision, string field, int customIndex = -1)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            var type = cipher.Number("type");
            if (!IsSupportedItemType(type) || !CanReadSecrets(cipher)
                || ItemDate(cipher.Text("revisionDate")) != revision || _key?.Open() is not { } vaultKey) return null;
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, type);
                string? value;
                if (customIndex >= 0)
                {
                    var custom = content.Properties.Array("fields").ElementAtOrDefault(customIndex);
                    value = custom.Number("type") == (int)VaultFieldType.Hidden ? custom.Text("value") : null;
                }
                else
                    value = IsSensitiveField(field) && TypeFields[type - 1].Contains(field)
                        ? content.Text(content.TypeData(type), field) : null;
                return content.Read(value);
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    public IReadOnlyList<VaultPasswordHistoryEntry> ReadPasswordHistory(Guid id)
    {
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (!CanReadSecrets(cipher) || _key?.Open() is not { } vaultKey) return [];
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, cipher.Number("type"));
                return content.Properties.Array("passwordHistory").Take(5).Select(entry => new VaultPasswordHistoryEntry(
                    content.Read(entry.Text("password")) ?? "", ItemDate(entry.Text("lastUsedDate"))))
                    .Where(entry => entry.Password.Length > 0).ToArray();
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }


    public Task ModifyItemAsync(Guid id, VaultMutation change, CancellationToken cancellation) =>
        change == VaultMutation.PermanentDelete ? DeletePermanentlyAsync([id], cancellation)
            : ModifyItemAsync(id, change, cancellation, null);

    private async Task ModifyItemAsync(Guid id, VaultMutation change, CancellationToken cancellation, long? batchEpoch)
    {
        JsonObject? payload = null;
        string action;
        long epoch;
        bool offline;
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (_key is null || (batchEpoch is { } expected && expected != _itemAccessEpoch) || !CanMutate(cipher, change))
                throw new VaultInputException();
            epoch = _itemAccessEpoch;
            offline = _offline;
            action = change switch
            {
                VaultMutation.Favorite => "partial",
                VaultMutation.Archive => "archive",
                VaultMutation.Unarchive => "unarchive",
                VaultMutation.Trash => "delete",
                VaultMutation.Restore => "restore",
                _ => throw new ArgumentOutOfRangeException(nameof(change)),
            };
            if (change == VaultMutation.Favorite)
                payload = new JsonObject
                {
                    ["folderId"] = cipher.Text("folderId"),
                    ["favorite"] = cipher.Field("favorite").ValueKind != JsonValueKind.True,
                };
        }
        if (offline)
        {
            CommitOfflineMutation(id, change, epoch);
            return;
        }
        try
        {
            await WriteVaultRequestAsync(HttpMethod.Put, $"ciphers/{id}/{action}", payload, cancellation,
                allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
        }
        catch (Exception error) when (IsNetworkFailure(error, cancellation))
        {
            CommitOfflineMutation(id, change, epoch);
        }
    }

    private bool SupportsItemManagement(JsonElement cipher) =>
        _v2Keys is null || (Guid.TryParse(cipher.Text("organizationId"), out var organization)
            ? SupportsOrganizationWrites(organization)
            : WritesPersonalBlobs && cipher.Field("organizationId").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined);

    private bool CanMutate(JsonElement cipher, VaultMutation change) =>
        CanReadItem(cipher) && (change is VaultMutation.Archive or VaultMutation.Unarchive || SupportsItemManagement(cipher))
        && AllowsMutation(cipher, change)
        && (cipher.Text("deletedDate") is not null) == (change is VaultMutation.Restore or VaultMutation.PermanentDelete);

    private async Task DeletePermanentlyAsync(IReadOnlyCollection<Guid> ids, CancellationToken cancellation)
    {
        var targets = ids.Distinct().ToArray();
        if (targets.Length is < 1 or > 500) throw new VaultInputException();
        long epoch;
        bool offline;
        lock (_state)
        {
            epoch = _itemAccessEpoch;
            offline = _offline;
            if (offline && (_key is null || targets.Any(id => !CanMutate(FindCipher(id), VaultMutation.PermanentDelete))))
                throw new VaultInputException();
        }
        if (offline)
        {
            foreach (var id in targets) CommitOfflineMutation(id, VaultMutation.PermanentDelete, epoch);
            return;
        }
        // Refresh before sending an irreversible request in case another client restored an item.
        await SyncAsync(cancellation).ConfigureAwait(false);
        lock (_state)
        {
            if (_key is null || epoch != _itemAccessEpoch || targets.Any(id => !CanMutate(FindCipher(id), VaultMutation.PermanentDelete)))
                throw new VaultInputException();
        }
        var path = targets.Length == 1 ? $"ciphers/{targets[0]}" : "ciphers";
        var body = targets.Length == 1 ? null
            : new JsonObject { ["ids"] = new JsonArray(targets.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()) };
        await WriteVaultRequestAsync(HttpMethod.Delete, path, body, cancellation,
            allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
    }

    public Task UpdateItemAsync(VaultEditDraft draft, CancellationToken cancellation) =>
        UpdateItemCoreAsync(draft, cancellation);

    private Task UpdateItemCoreAsync(VaultEditDraft draft, CancellationToken cancellation, SitePasskeyWrite? sitePasskey = null)
    {
        if (!AreItemFieldsValid(draft.Type, draft.Fields) || !draft.Fields.TryGetValue("name", out var name) || string.IsNullOrWhiteSpace(name) || name.Length > 200)
            throw new VaultInputException();
        if (WritesPersonalBlobs && draft.OrganizationId is null)
            return draft.SecretsHidden ? throw new VaultInputException() : UpdatePersonalBlobAsync(draft, name, cancellation, sitePasskey);
        var vaultKey = RequireVaultKey();
        byte[]? itemKey = null;
        JsonObject payload;
        string? revision;
        JsonElement preparedCipher;
        string? organizationEnvelope = null;
        long accessEpoch;

        bool CanUpdate(JsonElement cipher)
        {
            var existingType = cipher.Number("type");
            if (!CanReadItem(cipher) || !CanEditDraft(cipher, existingType)
                || !IsSupportedItemType(draft.Type) || draft.SecretsHidden != !CanViewPasswords(cipher))
                return false;
            if (existingType == draft.Type) return true;
            if (draft.SecretsHidden || sitePasskey is not null) return false;
            if (existingType == 1 && cipher.Object("login").Array("fido2Credentials").Any()) return false;
            return true;
        }
        try
        {
            lock (_state)
            {
                var cipher = preparedCipher = FindCipher(draft.Id);
                revision = cipher.Text("revisionDate");
                if (_key is null || !CanUpdate(cipher) || sitePasskey is { } registration && registration.Epoch != _itemAccessEpoch
                    || sitePasskey is SitePasskeyCounterWrite counter && !counter.Matches(cipher)
                    || (revision != draft.Revision && draft.ContentFingerprint != EditFingerprint(cipher))
                    || (Guid.TryParse(cipher.Text("organizationId"), out var organization) ? organization : (Guid?)null) != draft.OrganizationId
                    || (draft.CollectionIds is { } collections && !CollectionIds(cipher).Order().SequenceEqual(collections.Order())))
                    throw new VaultInputException();
                var existingType = cipher.Number("type");
                var typeChanged = existingType != draft.Type;
                accessEpoch = _itemAccessEpoch;
                if (draft.SecretsHidden && (draft.RemovedPasskeys is { Count: > 0 } ||
                    draft.RequireMasterPassword is { } repromptSetting && repromptSetting != (ItemReprompt(cipher) == 1) ||
                    draft.Fields.Any(field => IsSensitiveField(field.Key) && !string.IsNullOrEmpty(field.Value))))
                    throw new VaultInputException();
                itemKey = ItemKey(cipher, vaultKey);
                var key = itemKey ?? vaultKey;
                if (_v2Keys is not null && key.Length == 32) throw new VaultInputException();
                if (draft.OrganizationId is { } owner) organizationEnvelope = _organizations[owner].Text("key");
                payload = CopyProperties(cipher, EditableRequestFields);
                payload["encryptedFor"] = _snapshot.UserId;
                payload["lastKnownRevisionDate"] = revision;
                if (sitePasskey is SitePasskeyCounterWrite)
                {
                    if (payload["login"] is not JsonObject login) throw new VaultInputException();
                    ApplySitePasskey(login, sitePasskey, key);
                }
                else
                {
                    payload["name"] = EncryptVaultText(name.Trim(), key);
                    if (draft.Fields.TryGetValue("notes", out var notes)) payload["notes"] = EncryptVaultText(notes, key);
                    if (draft.Favorite is { } favorite) payload["favorite"] = favorite;
                    payload["folderId"] = draft.FolderId;
                    if (draft.RequireMasterPassword is { } reprompt) payload["reprompt"] = reprompt ? 1 : 0;
                    if (draft.CustomFields is { } customFields)
                        ApplyCustomFields(payload, customFields, key,
                            draft.SecretsHidden ? ValidateRestrictedCustomFields(cipher, customFields, key) : null);
                    var dataName = TypeNames[draft.Type - 1];
                    JsonObject? data;
                    if (typeChanged)
                    {
                        payload["type"] = draft.Type;
                        foreach (var section in TypeNames) payload.Remove(section);
                        data = new JsonObject();
                        payload[dataName] = data;
                        if (draft.Type == 2) data["type"] = 0;
                    }
                    else
                    {
                        data = payload[dataName]?.AsObject();
                    }
                    if (data is not null)
                    {
                        var original = typeChanged ? default : cipher.Object(dataName);
                        var fieldsToWrite = !typeChanged && draft.Type == 5 ? Array.Empty<string>() : TypeFields[draft.Type - 1];
                        foreach (var property in fieldsToWrite)
                        {
                            if ((!draft.SecretsHidden || !IsSensitiveField(property)) && draft.Fields.TryGetValue(property, out var value)
                                && (typeChanged || value != (BitwardenCrypto.DecryptText(original.Text(property), key) ?? "")))
                                SetProperty(data, property, EncryptVaultText(value, key));
                        }
                        if (draft.Type == 1 && draft.Websites is { } websites)
                            ApplyWebsites(data, websites, key);
                        else if (draft.Type == 1 && draft.Fields.TryGetValue("uri", out var uri))
                        {
                            var current = typeChanged ? "" : BitwardenCrypto.DecryptText(original.Array("uris").FirstOrDefault().Text("uri") ?? original.Text("uri"), key) ?? "";
                            if (typeChanged || uri != current) ReplacePrimaryUri(data, uri, key);
                        }
                        if (!typeChanged && draft.Type == 1 && draft.RemovedPasskeys is { Count: > 0 } removed
                            && Property(data, "fido2Credentials") is JsonArray passkeys)
                        {
                            if (removed.Any(index => index < 0 || index >= passkeys.Count)) throw new VaultInputException();
                            foreach (var index in removed.OrderDescending()) passkeys.RemoveAt(index);
                        }
                    }
                    if (sitePasskey is not null)
                    {
                        if (draft.SecretsHidden || payload["login"] is not JsonObject login) throw new VaultInputException();
                        ApplySitePasskey(login, sitePasskey, key);
                    }
                    if (!draft.SecretsHidden)
                        RecordPasswordChanges(cipher, existingType == 1 ? cipher.Object("login") : default, payload, payload["login"] as JsonObject, draft, key);
                }
            }
        }
        finally
        {
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
        return SendUpdatedItemAsync(draft, payload, revision, preparedCipher, organizationEnvelope, accessEpoch,
            cancellation, allowOffline: sitePasskey is null, CanUpdate);
    }

    private async Task SendUpdatedItemAsync(VaultEditDraft draft, JsonObject payload, string? revision,
        JsonElement preparedCipher, string? organizationEnvelope, long accessEpoch, CancellationToken cancellation,
        bool allowOffline, Func<JsonElement, bool> canUpdate)
    {
        if (allowOffline && IsOffline)
        {
            CommitOfflineUpdate(draft.Id, payload, allowV2: draft.OrganizationId is not null, accessEpoch, isPersonalBlob: false);
            return;
        }
        try
        {
            await WithAccessAsync(token =>
            {
                lock (_state)
                {
                    var current = FindCipher(draft.Id);
                    if (_key is null || _itemAccessEpoch != accessEpoch || !canUpdate(current) || current.Text("revisionDate") != revision
                        || (!current.Equals(preparedCipher) && EditFingerprint(current) != EditFingerprint(preparedCipher))
                        || draft.OrganizationId is { } owner && _organizations.GetValueOrDefault(owner).Text("key") != organizationEnvelope)
                        throw new VaultInputException();
                }
                cancellation.ThrowIfCancellationRequested();
                return _client.SendAsync(_account, token, HttpMethod.Put, $"ciphers/{draft.Id}", payload, cancellation, expectJson: false);
            }, cancellation, allowV2: draft.OrganizationId is not null, accessEpoch: accessEpoch).ConfigureAwait(false);
        }
        catch (Exception error) when (allowOffline && IsNetworkFailure(error, cancellation))
        {
            CommitOfflineUpdate(draft.Id, payload, allowV2: draft.OrganizationId is not null, accessEpoch, isPersonalBlob: false);
        }
    }

    private bool CanEditDraft(JsonElement cipher, int type) => CanEditVaultItem(cipher, type)
        && (CanViewPasswords(cipher) || Guid.TryParse(cipher.Text("organizationId"), out _)
            && cipher.Field("viewPassword").ValueKind == JsonValueKind.False);

    private static string EditFingerprint(JsonElement cipher)
    {
        // Attachment writes can advance the revision without changing the project's encrypted fields.
        var content = CopyProperties(cipher, EditableRequestFields);
        content["deletedDate"] = cipher.Text("deletedDate");
        if (BitwardenCipherBlob.IsPresent(cipher)) content["data"] = cipher.Text("data");
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content.ToJsonString())));
    }

    private async Task WriteVaultRequestAsync(HttpMethod method, string path, JsonObject? payload, CancellationToken cancellation, bool allowV2 = false, long? accessEpoch = null) =>
        _ = await WithAccessAsync(token => _client.SendAsync(_account, token, method, path, payload, cancellation, expectJson: false),
            cancellation, allowV2: allowV2, accessEpoch: accessEpoch).ConfigureAwait(false);

    private static bool HasEditPermission(JsonElement cipher) => cipher.Text("organizationId") is null
        ? cipher.Field("edit").ValueKind != JsonValueKind.False : cipher.Field("edit").ValueKind == JsonValueKind.True;

    private static bool CanEdit(JsonElement cipher, int type) =>
        IsSupportedItemType(type) && HasEditPermission(cipher) && cipher.Text("name") is not null
        && !BitwardenCipherBlob.IsPresent(cipher)
        && (type == 2 || cipher.Object(TypeNames[type - 1]).ValueKind == JsonValueKind.Object)
        && (cipher.Text("data") is not { } data || data.TrimStart().StartsWith('{'));

    private static JsonObject CopyProperties(JsonElement source, IEnumerable<string> properties)
    {
        var result = new JsonObject();
        foreach (var property in properties)
        {
            var value = source.Field(property);
            if (value.ValueKind is not JsonValueKind.Undefined)
                result[property] = JsonNode.Parse(value.GetRawText());
        }
        return result;
    }

    private static void SetProperty(JsonObject target, string property, JsonNode? value)
    {
        var existing = target.Select(pair => pair.Key).FirstOrDefault(key => key.Equals(property, StringComparison.OrdinalIgnoreCase));
        target[existing ?? property] = value;
    }

    private static JsonNode? Property(JsonObject target, string property) =>
        target.FirstOrDefault(pair => pair.Key.Equals(property, StringComparison.OrdinalIgnoreCase)).Value;

    private static int? OptionalNumber(JsonElement node, string property)
    {
        var number = node.Number(property);
        return number >= 0 ? number : null;
    }

    private static JsonObject EditEntry(JsonArray? original, int sourceIndex) =>
        original is not null && sourceIndex >= 0 && sourceIndex < original.Count && original[sourceIndex] is JsonObject item
            ? (JsonObject)item.DeepClone() : new();

    private static void ApplyWebsites(JsonObject login, IReadOnlyList<VaultWebsite> websites, byte[]? key)
    {
        var original = Property(login, "uris") as JsonArray;
        var result = new JsonArray();
        foreach (var website in websites)
        {
            var address = website.Address.Trim();
            if (address.Length == 0) continue;
            var entry = EditEntry(original, website.SourceIndex);
            SetProperty(entry, "uri", key is null ? address : EncryptVaultText(address, key));
            SetProperty(entry, "match", website.Match);
            var checksum = key is null ? null : Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(address)));
            if (key is not null) SetProperty(entry, "uriChecksum", EncryptVaultText(checksum, key));
            result.Add((JsonNode)entry);
        }
        SetProperty(login, "uris", result);
        SetProperty(login, "uri", null);
    }

    public static bool IsProtectedCustomField(VaultFieldType fieldType) =>
        fieldType is not (VaultFieldType.Text or VaultFieldType.Boolean);

    private static HashSet<int> ValidateRestrictedCustomFields(JsonElement cipher, IReadOnlyList<VaultCustomField> fields, byte[] key)
    {
        var original = cipher.Array("fields").ToArray();
        var retained = new HashSet<int>();
        var protectedFields = new HashSet<int>();
        foreach (var field in fields)
        {
            if (field.SourceIndex < -1 || field.SourceIndex >= original.Length ||
                (field.SourceIndex >= 0 && !retained.Add(field.SourceIndex)))
                throw new VaultInputException();
            if (field.SourceIndex >= 0 && IsProtectedCustomField((VaultFieldType)original[field.SourceIndex].Number("type")))
            {
                var existing = original[field.SourceIndex];
                if (existing.ValueKind != JsonValueKind.Object || field.Type != (VaultFieldType)existing.Number("type")
                    || !string.IsNullOrEmpty(field.Value) || field.LinkedId != OptionalNumber(existing, "linkedId")
                    || field.Name != (BitwardenCrypto.DecryptText(existing.Text("name"), key) ?? ""))
                    throw new VaultInputException();
                protectedFields.Add(field.SourceIndex);
            }
            else if (IsProtectedCustomField(field.Type)) throw new VaultInputException();
        }
        if (original.Select((field, index) => (field, index)).Any(entry =>
                IsProtectedCustomField((VaultFieldType)entry.field.Number("type")) && !protectedFields.Contains(entry.index)))
            throw new VaultInputException();
        return protectedFields;
    }

    private static void ApplyCustomFields(JsonObject cipher, IReadOnlyList<VaultCustomField> fields, byte[]? key,
        IReadOnlySet<int>? preservedFields = null)
    {
        var original = Property(cipher, "fields") as JsonArray;
        var result = new JsonArray();
        foreach (var field in fields)
        {
            var entry = EditEntry(original, field.SourceIndex);
            if (preservedFields?.Contains(field.SourceIndex) == true)
            {
                result.Add((JsonNode)entry);
                continue;
            }
            SetProperty(entry, "name", key is null ? field.Name : EncryptVaultText(field.Name, key));
            SetProperty(entry, "type", (int)field.Type);
            SetProperty(entry, "value", field.Type == VaultFieldType.Linked ? null : key is null ? field.Value : EncryptVaultText(field.Value, key));
            SetProperty(entry, "linkedId", field.Type == VaultFieldType.Linked ? field.LinkedId : null);
            result.Add((JsonNode)entry);
        }
        SetProperty(cipher, "fields", result);
    }

    private static void RecordPasswordChanges(JsonElement cipher, JsonElement originalLogin, JsonObject payload,
        JsonObject? login, VaultEditDraft draft, byte[]? key)
    {
        var history = new JsonArray();
        var now = DateTimeOffset.UtcNow;
        void Remember(string? encrypted, string? replacement)
        {
            if (encrypted is not null && ((key is null ? encrypted : BitwardenCrypto.DecryptText(encrypted, key)) ?? "") != (replacement ?? ""))
                history.Add((JsonNode)new JsonObject { ["password"] = encrypted, ["lastUsedDate"] = now });
        }

        if (draft.Type == 1 && draft.Fields.TryGetValue("password", out var password)
            && login is not null)
        {
            var current = originalLogin.Text("password");
            Remember(current, password);
            if (history.Count != 0 || (current is null && password.Length != 0))
                SetProperty(login, "passwordRevisionDate", now);
        }
        if (draft.CustomFields is { } fields)
        {
            foreach (var (field, index) in cipher.Array("fields").Select((field, index) => (field, index)))
            {
                if (field.Number("type") != (int)VaultFieldType.Hidden) continue;
                var replacement = fields.FirstOrDefault(entry => entry.SourceIndex == index);
                Remember(field.Text("value"), replacement?.Type == VaultFieldType.Hidden ? replacement.Value : null);
            }
        }
        if (history.Count == 0) return;
        foreach (var item in cipher.Array("passwordHistory").Take(Math.Max(0, 5 - history.Count)))
            history.Add(JsonNode.Parse(item.GetRawText()));
        while (history.Count > 5) history.RemoveAt(5);
        payload["passwordHistory"] = history;
    }

    private static void ReplacePrimaryUri(JsonObject login, string uri, byte[]? key)
    {
        var uris = Property(login, "uris") as JsonArray;
        if (uris is null)
        {
            uris = new JsonArray();
            SetProperty(login, "uris", uris);
        }
        if (uri.Length == 0)
        {
            if (uris.Count > 0) uris.RemoveAt(0);
        }
        else
        {
            var first = uris.Count > 0 ? uris[0]?.AsObject() : null;
            if (first is null) { first = new JsonObject(); uris.Insert(0, first); }
            SetProperty(first, "uri", key is null ? uri : EncryptVaultText(uri, key));
            var checksum = key is null ? null : Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(uri)));
            if (key is not null) SetProperty(first, "uriChecksum", EncryptVaultText(checksum, key));
        }
        SetProperty(login, "uri", null);
    }

    private static string? EncryptVaultText(string? text, byte[] key)
    {
        if (string.IsNullOrEmpty(text)) return null;
        var clear = Encoding.UTF8.GetBytes(text);
        try { return BitwardenCrypto.EncryptText(clear, key); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
}
