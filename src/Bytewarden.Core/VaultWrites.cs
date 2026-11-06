using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public enum VaultMutation { Favorite, Archive, Unarchive, Trash, Restore }

public sealed record VaultEditDraft(Guid Id, int Type, string? Revision, IReadOnlyDictionary<string, string> Fields,
    Guid? CloneSource = null, Guid? FolderId = null);

public sealed class VaultInputException : Exception;

public sealed partial class VaultSession
{
    private static readonly string[] EditableRequestFields =
        ["type", "key", "organizationId", "folderId", "name", "notes", "favorite", "reprompt", "login", "secureNote",
         "card", "identity", "sshKey", "fields", "passwordHistory", "archivedDate"];

    private static readonly string[][] TypeFields =
    [
        ["username", "password", "totp"], [], ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
        ["title", "firstName", "middleName", "lastName", "username", "company", "email", "phone", "ssn",
         "passportNumber", "licenseNumber", "address1", "address2", "address3", "city", "state", "postalCode", "country"],
        ["privateKey", "publicKey", "keyFingerprint"],
    ];

    private static readonly string[] TypeNames = ["login", "secureNote", "card", "identity", "sshKey"];

    public static VaultEditDraft NewDraft(int type, Guid? folder = null)
    {
        if (type is < 1 or > 5) throw new VaultInputException();
        var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["name"] = "", ["notes"] = "" };
        foreach (var field in TypeFields[type - 1]) fields[field] = "";
        if (type == 1) fields["uri"] = "";
        return new(Guid.Empty, type, null, fields, FolderId: folder);
    }

    public Task CreateItemAsync(VaultEditDraft draft, CancellationToken cancellation)
    {
        if (draft.Id != Guid.Empty || draft.Type is < 1 or > 5 || !draft.Fields.TryGetValue("name", out var name)
            || string.IsNullOrWhiteSpace(name) || name.Length > 200) throw new VaultInputException();
        var vaultKey = RequireSendKey();
        var itemKey = RandomNumberGenerator.GetBytes(64);
        JsonObject payload;
        try
        {
            var section = TypeNames[draft.Type - 1];
            lock (_state)
            {
                if (_key is null) throw new VaultInputException();
                payload = new JsonObject();
                if (draft.CloneSource is { } source)
                {
                    var original = FindCipher(source);
                    if (!CanReadSecrets(original) || !CanEdit(original, draft.Type)
                        || original.Number("type") != draft.Type || original.Text("revisionDate") != draft.Revision)
                        throw new VaultInputException();
                    var sourceKey = ItemKey(original, vaultKey);
                    try
                    {
                        payload = CopyProperties(original, EditableRequestFields);
                        payload.Remove("key");
                        payload.Remove("archivedDate");
                        payload.Remove("passwordHistory");
                        if (payload["login"] is JsonObject login)
                        {
                            SetProperty(login, "fido2Credentials", null);
                            SetProperty(login, "passwordRevisionDate", null);
                        }
                        TransformItem(payload, sourceKey ?? vaultKey, encrypt: false);
                    }
                    finally { if (sourceKey is not null) CryptographicOperations.ZeroMemory(sourceKey); }
                }
                payload["type"] = draft.Type;
                payload["folderId"] = draft.FolderId ?? (Guid.TryParse(payload["folderId"]?.ToString(), out var folder) ? folder : null);
                payload["name"] = name.Trim();
                payload["notes"] = draft.Fields.GetValueOrDefault("notes");
                if (payload[section] is not JsonObject data)
                {
                    data = new JsonObject();
                    payload[section] = data;
                }
                foreach (var field in TypeFields[draft.Type - 1]) SetProperty(data, field, draft.Fields.GetValueOrDefault(field));
                if (draft.Type == 2) data["type"] = 0;
                if (draft.Type == 1)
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
                payload["key"] = BitwardenCrypto.EncryptMessage(itemKey, vaultKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(itemKey);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
        return WriteCipherAsync(HttpMethod.Post, "ciphers", payload, cancellation);
    }

    public async Task ModifyItemsAsync(IReadOnlyCollection<Guid> ids, VaultMutation mutation, CancellationToken cancellation)
    {
        if (ids.Count is < 1 or > 500) throw new VaultInputException();
        var action = mutation switch
        {
            VaultMutation.Trash => "delete",
            VaultMutation.Restore => "restore",
            VaultMutation.Archive => "archive",
            VaultMutation.Unarchive => "unarchive",
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };
        lock (_state)
        {
            if (_key is null || ids.Any(id =>
            {
                var cipher = FindCipher(id);
                return cipher.ValueKind != JsonValueKind.Object || cipher.Text("organizationId") is not null
                    || (cipher.Text("deletedDate") is not null) != (mutation == VaultMutation.Restore)
                    || cipher.Field("edit").ValueKind == JsonValueKind.False;
            })) throw new VaultInputException();
        }
        if (mutation == VaultMutation.Unarchive)
        {
            foreach (var id in ids) await ModifyItemAsync(id, mutation, cancellation).ConfigureAwait(false);
            return;
        }
        await WriteCipherAsync(HttpMethod.Put, $"ciphers/{action}",
            new JsonObject { ["ids"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()) }, cancellation)
            .ConfigureAwait(false);
    }

    public VaultEditDraft? ReadEditDraft(Guid id)
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return null;
            byte[]? itemKey = null;
            try
            {
                var cipher = FindCipher(id);
                var type = cipher.Number("type");
                if (!CanReadSecrets(cipher) || !CanEdit(cipher, type)) return null;
                itemKey = ItemKey(cipher, vaultKey);
                var key = itemKey ?? vaultKey;
                var fields = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["name"] = BitwardenCrypto.DecryptText(cipher.Text("name"), key) ?? "",
                    ["notes"] = BitwardenCrypto.DecryptText(cipher.Text("notes"), key) ?? "",
                };
                var data = cipher.Object(TypeNames[type - 1]);
                foreach (var property in TypeFields[type - 1])
                    fields[property] = BitwardenCrypto.DecryptText(data.Text(property), key) ?? "";
                if (type == 1)
                    fields["uri"] = BitwardenCrypto.DecryptText(data.Array("uris").FirstOrDefault().Text("uri") ?? data.Text("uri"), key) ?? "";
                return new(id, type, cipher.Text("revisionDate"), fields);
            }
            finally
            {
                if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
                CryptographicOperations.ZeroMemory(vaultKey);
            }
        }
    }

    public Task ModifyItemAsync(Guid id, VaultMutation change, CancellationToken cancellation)
    {
        JsonObject? payload = null;
        string action;
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (_key is null || cipher.ValueKind != JsonValueKind.Object || cipher.Text("organizationId") is not null
                || cipher.Field("edit").ValueKind == JsonValueKind.False)
                throw new VaultInputException();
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
        return WriteCipherAsync(HttpMethod.Put, $"ciphers/{id}/{action}", payload, cancellation);
    }

    public Task UpdateItemAsync(VaultEditDraft draft, CancellationToken cancellation)
    {
        if (!draft.Fields.TryGetValue("name", out var name) || string.IsNullOrWhiteSpace(name) || name.Length > 200)
            throw new VaultInputException();
        var vaultKey = RequireSendKey();
        byte[]? itemKey = null;
        JsonObject payload;
        try
        {
            lock (_state)
            {
                var cipher = FindCipher(draft.Id);
                if (!CanReadSecrets(cipher) || !CanEdit(cipher, draft.Type) || cipher.Number("type") != draft.Type
                    || cipher.Text("revisionDate") != draft.Revision) throw new VaultInputException();
                itemKey = ItemKey(cipher, vaultKey);
                var key = itemKey ?? vaultKey;
                payload = CopyProperties(cipher, EditableRequestFields);
                payload["lastKnownRevisionDate"] = draft.Revision;
                payload["name"] = EncryptVaultText(name.Trim(), key);
                if (draft.Fields.TryGetValue("notes", out var notes)) payload["notes"] = EncryptVaultText(notes, key);
                var dataName = TypeNames[draft.Type - 1];
                var data = payload[dataName]?.AsObject();
                if (data is not null)
                {
                    var original = cipher.Object(dataName);
                    foreach (var property in TypeFields[draft.Type - 1])
                    {
                        if (draft.Fields.TryGetValue(property, out var value) &&
                            value != (BitwardenCrypto.DecryptText(original.Text(property), key) ?? ""))
                            SetProperty(data, property, EncryptVaultText(value, key));
                    }
                    if (draft.Type == 1 && draft.Fields.TryGetValue("uri", out var uri))
                    {
                        var current = BitwardenCrypto.DecryptText(original.Array("uris").FirstOrDefault().Text("uri") ?? original.Text("uri"), key) ?? "";
                        if (uri != current) ReplacePrimaryUri(data, uri, key);
                    }
                }
            }
        }
        finally
        {
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
            CryptographicOperations.ZeroMemory(vaultKey);
        }
        return WriteCipherAsync(HttpMethod.Put, $"ciphers/{draft.Id}", payload, cancellation);
    }

    private async Task WriteCipherAsync(HttpMethod method, string path, JsonObject? payload, CancellationToken cancellation) =>
        _ = await WithAccessAsync(token => _client.SendAsync(_account, token, method, path, payload, cancellation, expectJson: false),
            cancellation).ConfigureAwait(false);

    private static bool CanEdit(JsonElement cipher, int type) =>
        type is >= 1 and <= 5 && cipher.Field("edit").ValueKind != JsonValueKind.False && cipher.Text("name") is not null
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

    private static void ReplacePrimaryUri(JsonObject login, string uri, byte[] key)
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
            SetProperty(first, "uri", EncryptVaultText(uri, key));
            var checksum = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(uri)));
            SetProperty(first, "uriChecksum", EncryptVaultText(checksum, key));
        }
        SetProperty(login, "uri", null);
    }

    private static string? EncryptVaultText(string? text, byte[] key)
    {
        if (string.IsNullOrEmpty(text)) return null;
        var clear = Encoding.UTF8.GetBytes(text);
        try { return BitwardenCrypto.EncryptMessage(clear, key); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
}
