using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    public const int MaxTransferBytes = 64 * 1024 * 1024;
    private const int BackupIterations = 600_000;
    private static readonly string[] ExportProperties =
        ["id", "type", "folderId", "name", "notes", "favorite", "reprompt", "login", "secureNote",
         "card", "identity", "sshKey", "fields", "passwordHistory", "revisionDate", "creationDate", "archivedDate"];
    private static readonly string[] SecretParts = ["login", "card", "identity", "sshKey", "fields", "passwordHistory"];

    public async Task<string> ExportBackupAsync(string password, CancellationToken cancellation)
    {
        if (password.Length < 12) throw new VaultInputException();
        var salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var key = await BackupKeyAsync(password, new(0, BackupIterations, 0, 0, salt)).ConfigureAwait(false);
        try
        {
            cancellation.ThrowIfCancellationRequested();
            var source = ExportItems();
            using var clear = new MemoryStream();
            try
            {
                using (var writer = new Utf8JsonWriter(clear)) source.WriteTo(writer);
                if (clear.Length > MaxTransferBytes / 2) throw new VaultInputException();
                return new JsonObject
                {
                    ["encrypted"] = true,
                    ["passwordProtected"] = true,
                    ["salt"] = salt,
                    ["kdfType"] = 0,
                    ["kdfIterations"] = BackupIterations,
                    ["kdfMemory"] = null,
                    ["kdfParallelism"] = null,
                    ["encKeyValidation_DO_NOT_EDIT"] = EncryptVaultText(Guid.NewGuid().ToString(), key),
                    ["data"] = BitwardenCrypto.EncryptMessage(clear.GetBuffer().AsSpan(0, (int)clear.Length), key),
                }.ToJsonString();
            }
            finally { CryptographicOperations.ZeroMemory(clear.GetBuffer()); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task<int> ImportBackupAsync(byte[] data, bool csv, string? password, CancellationToken cancellation)
    {
        if (data.Length is <= 0 or > MaxTransferBytes) throw new VaultInputException();
        var vaultKey = RequireSendKey();
        byte[]? decrypted = null;
        byte[]? backupKey = null;
        JsonObject payload;
        try
        {
            var json = csv ? ParseCsv(data) : ParseJson(data);
            if (json["encrypted"]?.GetValue<bool>() == true)
            {
                var original = json;
                if (json["passwordProtected"]?.GetValue<bool>() == true)
                {
                    if (string.IsNullOrEmpty(password) || json["salt"]?.GetValue<string>() is not { } salt)
                        throw new VaultInputException();
                    backupKey = await BackupKeyAsync(password, new(json["kdfType"]?.GetValue<int>() ?? -1,
                        json["kdfIterations"]?.GetValue<int>() ?? 0, json["kdfMemory"]?.GetValue<int>() ?? 0,
                        json["kdfParallelism"]?.GetValue<int>() ?? 0, salt)).ConfigureAwait(false);
                    CheckBackupKey(original, backupKey);
                    var encrypted = original["data"]?.GetValue<string>() ?? throw new VaultInputException();
                    decrypted = BitwardenCrypto.Decrypt(encrypted, backupKey);
                    json = ParseJson(decrypted);
                }
                else
                {
                    CheckBackupKey(original, vaultKey);
                    json = DecodeAccountBackup(original, vaultKey);
                }
            }
            cancellation.ThrowIfCancellationRequested();
            payload = EncodeImport(json, vaultKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            if (decrypted is not null) CryptographicOperations.ZeroMemory(decrypted);
            if (backupKey is not null) CryptographicOperations.ZeroMemory(backupKey);
        }
        var count = payload["ciphers"]!.AsArray().Count;
        await WriteCipherAsync(HttpMethod.Post, "ciphers/import", payload, cancellation).ConfigureAwait(false);
        return count;
    }

    private JsonObject ExportItems()
    {
        var vaultKey = RequireSendKey();
        try
        {
            lock (_state)
            {
                if (_key is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
                var folders = new JsonArray();
                foreach (var folder in _snapshot.Body.Array("folders"))
                {
                    if (!Guid.TryParse(folder.Text("id"), out var id) ||
                        BitwardenCrypto.DecryptText(folder.Text("name"), vaultKey) is not { Length: > 0 } name)
                        throw new VaultInputException();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = name });
                }
                var items = new JsonArray();
                foreach (var cipher in _snapshot.Body.Array("ciphers"))
                {
                    if (cipher.Text("organizationId") is not null || cipher.Text("deletedDate") is not null) continue;
                    if (cipher.Number("type") is < 1 or > 5 || cipher.Text("name") is null ||
                        cipher.Field("viewPassword").ValueKind == JsonValueKind.False) throw new VaultInputException();
                    var itemKey = ItemKey(cipher, vaultKey);
                    try
                    {
                        var item = CopyProperties(cipher, ExportProperties);
                        TransformItem(item, itemKey ?? vaultKey, encrypt: false);
                        items.Add((JsonNode)item);
                    }
                    finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
                }
                return new JsonObject { ["encrypted"] = false, ["folders"] = folders, ["items"] = items };
            }
        }
        finally { CryptographicOperations.ZeroMemory(vaultKey); }
    }

    private static JsonObject EncodeImport(JsonObject document, byte[] userKey)
    {
        if (document["items"] is not JsonArray items || items.Count == 0 || items.Count > 10000)
            throw new VaultInputException();
        var folders = new JsonArray();
        var relationships = new JsonArray();
        var positions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in document["folders"] as JsonArray ?? new JsonArray())
        {
            if (folder is not JsonObject value || Property(value, "id")?.ToString() is not { Length: > 0 } id ||
                Property(value, "name")?.GetValue<string>() is not { Length: > 0 } name || positions.ContainsKey(id))
                throw new VaultInputException();
            positions[id] = folders.Count;
            folders.Add((JsonNode)new JsonObject { ["name"] = EncryptVaultText(name, userKey) });
        }
        var ciphers = new JsonArray();
        foreach (var node in items)
        {
            if (node is not JsonObject item || Property(item, "organizationId") is not null ||
                Property(item, "type")?.GetValue<int>() is not (>= 1 and <= 5) ||
                string.IsNullOrWhiteSpace(Property(item, "name")?.GetValue<string>()))
                throw new VaultInputException();
            if (Property(item, "deletedDate") is not null) continue;
            var cipher = new JsonObject();
            foreach (var property in EditableRequestFields)
                if (property is not ("key" or "folderId" or "organizationId") && Property(item, property) is { } value)
                    cipher[property] = value.DeepClone();
            var type = cipher["type"]!.GetValue<int>();
            if (type == 2 && cipher["secureNote"] is null) cipher["secureNote"] = new JsonObject { ["type"] = 0 };
            if (cipher[TypeNames[type - 1]] is not JsonObject) throw new VaultInputException();
            var itemKey = RandomNumberGenerator.GetBytes(64);
            try
            {
                TransformItem(cipher, itemKey, encrypt: true);
                cipher["key"] = BitwardenCrypto.EncryptMessage(itemKey, userKey);
            }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
            if (Property(item, "folderId")?.ToString() is { } folder && positions.TryGetValue(folder, out var position))
                relationships.Add((JsonNode)new JsonObject { ["key"] = ciphers.Count, ["value"] = position });
            ciphers.Add((JsonNode)cipher);
        }
        if (ciphers.Count == 0) throw new VaultInputException();
        return new JsonObject { ["ciphers"] = ciphers, ["folders"] = folders, ["folderRelationships"] = relationships };
    }

    private static void TransformItem(JsonObject item, byte[] key, bool encrypt)
    {
        foreach (var property in new[] { "name", "notes" })
            if (Property(item, property) is JsonValue value && value.TryGetValue<string>(out var text))
                SetProperty(item, property, ConvertText(text, key, encrypt));
        foreach (var property in SecretParts)
            if (Property(item, property) is { } data) TransformFields(data, key, encrypt);
    }

    private static void TransformFields(JsonNode node, byte[] key, bool encrypt)
    {
        if (node is JsonArray array)
        {
            foreach (var child in array)
                if (child is not null) TransformFields(child, key, encrypt);
            return;
        }
        if (node is not JsonObject entry) return;
        var uri = encrypt && entry.All(pair => pair.Key.ToLowerInvariant() is "uri" or "match" or "urichecksum") &&
            Property(entry, "uri") is JsonValue address &&
            address.TryGetValue<string>(out var clearAddress) ? clearAddress : null;
        foreach (var (property, value) in entry.ToArray())
        {
            if (property.EndsWith("Date", StringComparison.OrdinalIgnoreCase)) continue;
            if (property.Equals("uriChecksum", StringComparison.OrdinalIgnoreCase)) { entry.Remove(property); continue; }
            if (property.Equals("counter", StringComparison.OrdinalIgnoreCase) && value is JsonValue count)
            {
                if (encrypt && count.TryGetValue<uint>(out var number))
                    entry[property] = EncryptVaultText(number.ToString(System.Globalization.CultureInfo.InvariantCulture), key);
                else if (count.TryGetValue<string>(out var text))
                {
                    var result = ConvertText(text, key, encrypt);
                    entry[property] = !encrypt && uint.TryParse(result, out var parsed) ? JsonValue.Create(parsed) : JsonValue.Create(result);
                }
            }
            else if (value is JsonValue stringValue && stringValue.TryGetValue<string>(out var text))
                entry[property] = ConvertText(text, key, encrypt);
            else if (value is JsonArray or JsonObject)
                TransformFields(value, key, encrypt);
        }
        if (uri is not null)
            entry["uriChecksum"] = EncryptVaultText(Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(uri))), key);
    }

    private static string? ConvertText(string value, byte[] key, bool encrypt) =>
        encrypt ? EncryptVaultText(value, key) : BitwardenCrypto.DecryptText(value, key);

    private static JsonObject ParseJson(byte[] bytes)
    {
        var data = bytes.AsSpan();
        if (data.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) data = data[3..];
        return JsonNode.Parse(data) as JsonObject ?? throw new VaultInputException();
    }

    private static JsonObject DecodeAccountBackup(JsonObject document, byte[] userKey)
    {
        foreach (var folder in document["folders"]?.AsArray() ?? new JsonArray())
            if (folder is JsonObject value && value["name"]?.GetValue<string>() is { } name)
                value["name"] = BitwardenCrypto.DecryptText(name, userKey);
        foreach (var entry in document["items"]?.AsArray() ?? throw new VaultInputException())
        {
            if (entry is not JsonObject item) throw new VaultInputException();
            var itemKey = item["key"]?.GetValue<string>() is { } wrapped ? BitwardenCrypto.Decrypt(wrapped, userKey) : null;
            try { TransformItem(item, itemKey ?? userKey, encrypt: false); }
            finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
        }
        document["encrypted"] = false;
        return document;
    }

    private static void CheckBackupKey(JsonObject envelope, byte[] key)
    {
        if (envelope["encKeyValidation_DO_NOT_EDIT"]?.GetValue<string>() is not { Length: > 0 } validation ||
            string.IsNullOrEmpty(BitwardenCrypto.DecryptText(validation, key)))
            throw new VaultInputException();
    }

    private static async Task<byte[]> BackupKeyAsync(string password, KdfParameters kdf)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        byte[]? master = null;
        try
        {
            master = await BitwardenCrypto.DeriveMasterKeyAsync(bytes, kdf).ConfigureAwait(false);
            var result = new byte[64];
            HKDF.Expand(HashAlgorithmName.SHA256, master, result.AsSpan(0, 32), "enc"u8);
            HKDF.Expand(HashAlgorithmName.SHA256, master, result.AsSpan(32, 32), "mac"u8);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
        }
    }

    private static JsonObject ParseCsv(byte[] data)
    {
        using var stream = new MemoryStream(data);
        using var csv = new TextFieldParser(stream, Encoding.UTF8) { HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        var header = csv.ReadFields() ?? throw new VaultInputException();
        var nameIndex = Array.FindIndex(header, value => value.Equals("name", StringComparison.OrdinalIgnoreCase));
        var typeIndex = Array.FindIndex(header, value => value.Equals("type", StringComparison.OrdinalIgnoreCase));
        if (nameIndex < 0 || typeIndex < 0) throw new VaultInputException();
        var items = new JsonArray();
        var folders = new JsonArray();
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        while (!csv.EndOfData)
        {
            var columns = csv.ReadFields() ?? throw new VaultInputException();
            if (columns.Length != header.Length || items.Count >= 10000) throw new VaultInputException();
            string? Field(string field) => Array.FindIndex(header, name => name.Equals(field, StringComparison.OrdinalIgnoreCase)) is var index &&
                index >= 0 && columns[index].Length > 0 ? columns[index] : null;
            var type = columns[typeIndex].ToLowerInvariant() switch { "login" => 1, "note" => 2, _ => throw new VaultInputException() };
            var item = new JsonObject
            {
                ["name"] = columns[nameIndex], ["type"] = type, ["notes"] = Field("notes"),
                ["favorite"] = Field("favorite") is "1" or "true", ["reprompt"] = Field("reprompt") == "1" ? 1 : 0,
            };
            if (Field("folder") is { } folder)
            {
                if (!ids.TryGetValue(folder, out var id))
                {
                    ids[folder] = id = Guid.NewGuid();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["name"] = folder });
                }
                item["folderId"] = id.ToString();
            }
            if (Field("fields") is { } custom)
                item["fields"] = new JsonArray(custom.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                    .Select(line => line.TrimEnd('\r').Split(':', 2)).Where(pair => pair.Length == 2)
                    .Select(pair => (JsonNode?)new JsonObject { ["type"] = 0, ["name"] = pair[0], ["value"] = pair[1].TrimStart() }).ToArray());
            if (type == 1)
            {
                item["login"] = new JsonObject
                {
                    ["username"] = Field("login_username"), ["password"] = Field("login_password"), ["totp"] = Field("login_totp"),
                    ["uris"] = Field("login_uri") is { } uri ? new JsonArray(new JsonObject { ["uri"] = uri }) : null,
                };
            }
            items.Add((JsonNode)item);
        }
        return new JsonObject { ["items"] = items, ["folders"] = folders };
    }
}
