using System.Security.Cryptography;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Microsoft.VisualBasic.FileIO;

namespace Bytewarden.Core;

public enum VaultImportFormat { BitwardenJson, BitwardenCsv, BrowserCsv, LastPassCsv, OnePasswordCsv, KeePassXml }
public enum VaultExportFormat { PasswordProtectedJson, AccountRestrictedJson, Json, Csv, Zip }

public sealed class VaultImportUnconfirmedException(Exception inner)
    : Exception("The server may have imported the backup. Sync and check the vault before importing again.", inner);

public sealed partial class VaultSession
{
    public const int MaxTransferBytes = 64 * 1024 * 1024;
    private const int BackupIterations = 600_000;
    private const int DisablePersonalExportPolicy = 10;
    private const int RestrictedItemTypesPolicy = 15;
    private static readonly string[] ExportMetadata =
        ["id", "type", "folderId", "favorite", "reprompt", "revisionDate", "creationDate", "archivedDate"];
    private static readonly string[] ExportProperties =
        [..ExportMetadata, "name", "notes", "login", "secureNote", "card", "identity", "sshKey",
         "bankAccount", "driversLicense", "passport", "fields", "passwordHistory"];
    private static readonly string[] SecretParts = ["login", "card", "identity", "sshKey", "bankAccount", "driversLicense", "passport", "fields", "passwordHistory"];

    public bool CanExportPersonalVault
    {
        get { lock (_state) return _key is not null && !PersonalExportDisabled(); }
    }

    private bool PersonalExportDisabled() => _snapshot.Body.Array("policies")
        .Any(policy => policy.Number("type") == DisablePersonalExportPolicy && PolicyApplies(policy));

    private HashSet<int> RestrictedPersonalItemTypes()
    {
        var types = new HashSet<int>();
        foreach (var policy in _snapshot.Body.Array("policies"))
        {
            if (policy.Number("type") != RestrictedItemTypesPolicy || !PolicyApplies(policy)) continue;
            var data = policy.Field("data");
            if (data.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) types.Add(3);
            else if (data.ValueKind == JsonValueKind.Array)
                foreach (var type in data.EnumerateArray())
                    if (type.ValueKind == JsonValueKind.Number && type.TryGetInt32(out var number)) types.Add(number);
        }
        return types;
    }

    private long BeginExport()
    {
        lock (_state)
        {
            EnsureExportAccess(_itemAccessEpoch);
            return _itemAccessEpoch;
        }
    }

    private void EnsureExportAccess(long epoch)
    {
        lock (_state)
        {
            if (_key is null || _itemAccessEpoch != epoch) throw new BitwardenException(BitwardenProblem.SessionExpired);
            if (PersonalExportDisabled()) throw new VaultInputException();
        }
    }

    public async Task ExportVaultAsync(VaultExportFormat format, string? password, Stream output, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var epoch = BeginExport();
        if (format == VaultExportFormat.Zip)
        {
            await ExportZipAsync(output, epoch, cancellation).ConfigureAwait(false);
            return;
        }
        var result = format switch
        {
            VaultExportFormat.PasswordProtectedJson => await ExportBackupAsync(password ?? "", epoch, cancellation).ConfigureAwait(false),
            VaultExportFormat.AccountRestrictedJson => ExportItems(epoch, cancellation, accountRestricted: true).ToJsonString(),
            VaultExportFormat.Json => ExportItems(epoch, cancellation).ToJsonString(),
            VaultExportFormat.Csv => WriteCsv(ExportItems(epoch, cancellation)),
            _ => throw new VaultInputException(),
        };
        EnsureExportAccess(epoch);
        cancellation.ThrowIfCancellationRequested();
        await using var writer = new StreamWriter(output, new UTF8Encoding(false), leaveOpen: true);
        await writer.WriteAsync(result.AsMemory(), cancellation).ConfigureAwait(false);
        await writer.FlushAsync(cancellation).ConfigureAwait(false);
        EnsureExportAccess(epoch);
    }

    public Task<string> ExportBackupAsync(string password, CancellationToken cancellation) =>
        ExportBackupAsync(password, BeginExport(), cancellation);

    private async Task<string> ExportBackupAsync(string password, long epoch, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (password.Length < 12) throw new VaultInputException();
        var salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var key = await BackupKeyAsync(password, new(0, BackupIterations, 0, 0, salt)).ConfigureAwait(false);
        try
        {
            cancellation.ThrowIfCancellationRequested();
            var source = ExportItems(epoch, cancellation);
            using var clear = new MemoryStream();
            try
            {
                using (var writer = new Utf8JsonWriter(clear)) source.WriteTo(writer);
                if (clear.Length > MaxTransferBytes / 2) throw new VaultInputException();
                var backup = new JsonObject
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
                EnsureExportAccess(epoch);
                cancellation.ThrowIfCancellationRequested();
                return backup;
            }
            finally { CryptographicOperations.ZeroMemory(clear.GetBuffer()); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public bool CanImportPersonalVault
    {
        get { lock (_state) return !_offline && AllowsPersonalOwnership && (_v2Keys is null || WritesPersonalBlobs); }
    }

    public Task<int> ImportBackupAsync(byte[] data, bool csv, string? password, CancellationToken cancellation) =>
        ImportBackupAsync(data, csv ? VaultImportFormat.BitwardenCsv : VaultImportFormat.BitwardenJson, password, cancellation);

    public async Task<int> ImportBackupAsync(byte[] data, VaultImportFormat format, string? password, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (data.Length is <= 0 or > MaxTransferBytes) throw new VaultInputException();
        byte[] vaultKey;
        long epoch;
        Guid userId;
        bool useBlob;
        HashSet<int> restrictedTypes;
        lock (_state)
        {
            if (_offline) throw new BitwardenException(BitwardenProblem.Offline);
            if (!CanImportPersonalVault) throw new VaultInputException();
            epoch = _itemAccessEpoch;
            userId = _snapshot.UserId;
            useBlob = WritesPersonalBlobs;
            restrictedTypes = RestrictedPersonalItemTypes();
            vaultKey = RequireVaultKey();
        }
        byte[]? decrypted = null;
        byte[]? backupKey = null;
        JsonObject payload;
        try
        {
            var json = format switch
            {
                VaultImportFormat.BitwardenJson => ParseJson(data),
                VaultImportFormat.BitwardenCsv => ParseCsv(data),
                VaultImportFormat.BrowserCsv or VaultImportFormat.LastPassCsv or VaultImportFormat.OnePasswordCsv =>
                    ParseExternalCsv(data, format),
                VaultImportFormat.KeePassXml => ParseKeePassXml(data),
                _ => throw new VaultInputException(),
            };
            var accountRestricted = false;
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
                    accountRestricted = true;
                }
            }
            cancellation.ThrowIfCancellationRequested();
            payload = EncodeImport(json, vaultKey, accountRestricted, useBlob, userId, restrictedTypes, cancellation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            if (decrypted is not null) CryptographicOperations.ZeroMemory(decrypted);
            if (backupKey is not null) CryptographicOperations.ZeroMemory(backupKey);
        }
        var ciphers = payload["ciphers"]!.AsArray();
        var importedTypes = ciphers.Select(item => item!["type"]!.GetValue<int>()).ToHashSet();
        _ = await WithAccessAsync(async token =>
        {
            lock (_state)
            {
                if (!CanImportPersonalVault || epoch != _itemAccessEpoch || useBlob != WritesPersonalBlobs
                    || RestrictedPersonalItemTypes().Overlaps(importedTypes)) throw new VaultInputException();
            }
            cancellation.ThrowIfCancellationRequested();
            try
            {
                return await _client.SendAsync(_account, token, HttpMethod.Post, "ciphers/import", payload, cancellation,
                    expectJson: false).ConfigureAwait(false);
            }
            catch (Exception error) when (error is HttpRequestException network
                && (network.StatusCode is null || (int)network.StatusCode >= 500)
                || error is OperationCanceledException && !cancellation.IsCancellationRequested)
            {
                throw new VaultImportUnconfirmedException(error);
            }
        }, cancellation, allowV2: useBlob, accessEpoch: epoch).ConfigureAwait(false);
        return ciphers.Count;
    }

    private JsonObject ExportItems(long epoch, CancellationToken cancellation, bool accountRestricted = false)
    {
        JsonElement snapshot;
        byte[] vaultKey;
        HashSet<int> restrictedTypes;
        bool requireVerifiedUris;
        lock (_state)
        {
            EnsureExportAccess(epoch);
            snapshot = _snapshot.Body;
            restrictedTypes = RestrictedPersonalItemTypes();
            requireVerifiedUris = _v2Keys is not null;
            vaultKey = RequireVaultKey();
        }
        try
        {
            var folders = new JsonArray();
            foreach (var folder in snapshot.Array("folders"))
            {
                cancellation.ThrowIfCancellationRequested();
                var wrapped = folder.Text("name");
                var name = accountRestricted ? wrapped : BitwardenCrypto.DecryptText(wrapped, vaultKey);
                if (!Guid.TryParse(folder.Text("id"), out var id) || string.IsNullOrEmpty(name))
                    throw new VaultInputException();
                folders.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["name"] = name });
            }
            var items = new JsonArray();
            foreach (var cipher in snapshot.Array("ciphers"))
            {
                cancellation.ThrowIfCancellationRequested();
                var type = cipher.Number("type");
                if (cipher.Field("organizationId").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
                    || cipher.Text("deletedDate") is not null || restrictedTypes.Contains(type)) continue;
                if (!IsSupportedItemType(type) || !HasReadPermission(cipher) || !CanViewPasswords(cipher))
                    throw new VaultInputException();

                if (BitwardenCipherBlob.IsPresent(cipher))
                {
                    items.Add((JsonNode)ExportBlob(cipher, type, vaultKey, accountRestricted));
                    continue;
                }

                if (cipher.Text("name") is null) throw new VaultInputException();
                var item = CopyProperties(cipher, ExportProperties);
                if (accountRestricted)
                {
                    if (cipher.Text("key") is { } itemKeyEnvelope) item["key"] = itemKeyEnvelope;
                }
                else
                {
                    var itemKey = ItemKey(cipher, vaultKey);
                    try
                    {
                        if (requireVerifiedUris && type == 1)
                            FilterUnverifiedExportUris(cipher, item, vaultKey, itemKey);
                        TransformItem(item, itemKey ?? vaultKey, encrypt: false);
                    }
                    finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
                }
                items.Add((JsonNode)item);
            }
            var result = new JsonObject { ["encrypted"] = accountRestricted, ["folders"] = folders, ["items"] = items };
            if (accountRestricted)
                result["encKeyValidation_DO_NOT_EDIT"] = EncryptVaultText(Guid.NewGuid().ToString(), vaultKey);
            lock (_state)
            {
                EnsureExportAccess(epoch);
                if (!RestrictedPersonalItemTypes().IsSubsetOf(restrictedTypes)) throw new VaultInputException();
            }
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(vaultKey); }
    }

    private static void FilterUnverifiedExportUris(JsonElement cipher, JsonObject item, byte[] vaultKey, byte[]? itemKey)
    {
        if (item["login"] is not JsonObject login) return;
        var content = new CipherContent(cipher, vaultKey, itemKey, null);
        var source = content.TypeData(1);
        login.Remove("uri");
        login["uris"] = new JsonArray(source.Array("uris")
            .Where(entry => content.ReadUri(entry, requireChecksum: true) is not null)
            .Select(entry => JsonNode.Parse(entry.GetRawText())).ToArray());
    }

    private JsonObject ExportBlob(JsonElement cipher, int type, byte[] vaultKey, bool accountRestricted)
    {
        using var content = OpenCipherContent(cipher, vaultKey, type);
        var item = CopyProperties(cipher, ExportMetadata);
        if (accountRestricted)
        {
            item["data"] = cipher.Text("data");
            if (cipher.Text("key") is { } itemKey) item["key"] = itemKey;
            return item;
        }

        WritePlainBlobContent(item, content.CloneBlobContent(), type);
        return item;
    }

    private static void WritePlainBlobContent(JsonObject item, JsonObject clear, int type)
    {
        foreach (var field in new[] { "name", "notes", "fields", "passwordHistory" })
            if (clear.Remove(field, out var value)) item[field] = value;
        var data = clear["typeData"]!.AsObject();
        clear.Remove("typeData");
        data.Remove("type");
        if (type == 2 && data.Remove("secureNoteType", out var noteType)) data["type"] = noteType;
        if (type == 5 && data.Remove("fingerprint", out var fingerprint)) data["keyFingerprint"] = fingerprint;
        if (type == 1 && data["fido2Credentials"] is JsonArray passkeys)
        {
            foreach (var entry in passkeys.OfType<JsonObject>())
            {
                if (entry["counter"] is JsonValue counter && counter.GetValueKind() == JsonValueKind.Number)
                    entry["counter"] = counter.ToJsonString();
                if (entry["discoverable"] is JsonValue discoverable && discoverable.TryGetValue<bool>(out var value))
                    entry["discoverable"] = value ? "true" : "false";
            }
        }
        item[TypeNames[type - 1]] = data;
    }

    private async Task ExportZipAsync(Stream output, long epoch, CancellationToken cancellation)
    {
        var vault = ExportItems(epoch, cancellation);
        using var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true);
        await using (var entry = zip.CreateEntry("data.json").Open())
        await using (var writer = new StreamWriter(entry, new UTF8Encoding(false), leaveOpen: true))
            await writer.WriteAsync(vault.ToJsonString().AsMemory(), cancellation).ConfigureAwait(false);
        zip.CreateEntry("attachments/");
        var itemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var value in vault["items"]!.AsArray())
        {
            cancellation.ThrowIfCancellationRequested();
            EnsureExportAccess(epoch);
            if (!Guid.TryParse(value?["id"]?.ToString(), out var item)) throw new VaultInputException();
            var files = ReadAttachments(item, forExport: true);
            if (files.Count == 0) continue;
            var itemName = UniqueZipName(itemNames, SafeZipName(value?["name"]?.ToString() ?? "", "item"));
            var attachmentNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var attachment in files)
            {
                var safeName = SafeZipName(attachment.Name, "attachment");
                var ext = Path.GetExtension(safeName);
                var name = UniqueZipName(attachmentNames, Path.GetFileNameWithoutExtension(safeName), ext);
                await using var entry = zip.CreateEntry($"attachments/{itemName}/{name}").Open();
                await DownloadAttachmentAsync(item, attachment.Id, entry, cancellation, forExport: true).ConfigureAwait(false);
                EnsureExportAccess(epoch);
            }
        }
    }

    private static string SafeZipName(string value, string fallback)
    {
        var name = string.Concat(value.Take(160).Select(c => c < 32 || "\\/:*?\"<>|".Contains(c) ? '_' : c)).Trim(' ', '.');
        return name.Length == 0 ? fallback : name;
    }

    private static string UniqueZipName(HashSet<string> names, string stem, string extension = "")
    {
        var result = stem + extension;
        for (var index = 1; !names.Add(result); index++) result = $"{stem}_{index}{extension}";
        return result;
    }

    private static string WriteCsv(JsonObject vault)
    {
        var folders = vault["folders"]!.AsArray().ToDictionary(folder => folder!["id"]!.ToString(), folder => folder!["name"]!.ToString());
        var output = new StringBuilder("folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\r\n");
        foreach (var item in vault["items"]!.AsArray())
        {
            if (item is null || item["type"]?.GetValue<int>() is not (1 or 2)) continue;
            var login = item["login"] as JsonObject;
            var uris = (login is null ? null : Property(login, "uris") as JsonArray)?.Select(value => value?["uri"]?.ToString())
                .Where(uri => !string.IsNullOrEmpty(uri)) ?? [];
            var fields = (item["fields"] as JsonArray)?.OfType<JsonObject>()
                .Select(field => $"{field["name"]}: {field["value"]}") ?? [];
            string?[] values =
            [
                folders.GetValueOrDefault(item["folderId"]?.ToString() ?? ""),
                item["favorite"]?.GetValue<bool>() == true ? "1" : "",
                item["type"]!.GetValue<int>() == 2 ? "note" : "login",
                item["name"]?.ToString(), item["notes"]?.ToString(), string.Join('\n', fields),
                item["reprompt"]?.ToString(), item["archivedDate"]?.ToString(), string.Join(',', uris),
                login?["username"]?.ToString(), login?["password"]?.ToString(), login?["totp"]?.ToString(),
            ];
            output.AppendJoin(',', values.Select(value => $"\"{(value ?? "").Replace("\"", "\"\"")}\"")).Append("\r\n");
        }
        return output.ToString();
    }

    private static JsonObject EncodeImport(JsonObject document, byte[] userKey, bool accountRestricted, bool useBlob,
        Guid userId, HashSet<int> restrictedTypes, CancellationToken cancellation)
    {
        if (document["items"] is not JsonArray items || items.Count > 10000)
            throw new VaultInputException();
        var folders = new JsonArray();
        var relationships = new JsonArray();
        var positions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in document["folders"] as JsonArray ?? new JsonArray())
        {
            cancellation.ThrowIfCancellationRequested();
            if (folder is not JsonObject value || Property(value, "id")?.ToString() is not { Length: > 0 } id ||
                Property(value, "name")?.GetValue<string>() is not { Length: > 0 } name || positions.ContainsKey(id))
                throw new VaultInputException();
            if (accountRestricted) name = BitwardenCrypto.DecryptText(name, userKey) ?? throw new VaultInputException();
            positions[id] = folders.Count;
            folders.Add((JsonNode)new JsonObject { ["name"] = EncryptVaultText(name, userKey) });
        }
        var userKeyId = useBlob ? BitwardenCoseCrypto.KeyId(userKey) : null;
        var ciphers = new JsonArray();
        foreach (var node in items)
        {
            cancellation.ThrowIfCancellationRequested();
            if (node is not JsonObject item || Property(item, "organizationId") is not null
                || Property(item, "type")?.GetValue<int>() is not { } type || !IsSupportedItemType(type))
                throw new VaultInputException();
            if (Property(item, "deletedDate") is not null || restrictedTypes.Contains(type)) continue;

            var content = accountRestricted ? OpenRestrictedImportItem(item, type, userKey, useBlob)
                : useBlob ? ReadPlainImportBlob(item, type) : CopyImportItem(item);
            if (string.IsNullOrWhiteSpace(Property(content, "name")?.GetValue<string>()))
                throw new VaultInputException();
            var cipher = SealImportedItem(item, content, type, userKey, userId, userKeyId);
            if (Property(item, "folderId")?.ToString() is { } folder && positions.TryGetValue(folder, out var position))
                relationships.Add((JsonNode)new JsonObject { ["key"] = ciphers.Count, ["value"] = position });
            ciphers.Add((JsonNode)cipher);
        }
        if (ciphers.Count == 0 && folders.Count == 0) throw new VaultInputException();
        return new JsonObject { ["ciphers"] = ciphers, ["folders"] = folders, ["folderRelationships"] = relationships };
    }

    private static JsonObject CopyImportItem(JsonObject item)
    {
        var content = new JsonObject();
        foreach (var property in EditableRequestFields)
            if (property is not ("key" or "folderId" or "organizationId" or "collectionIds") && Property(item, property) is { } value)
                content[property] = value.DeepClone();
        return content;
    }

    private static JsonObject SealImportedItem(JsonObject original, JsonObject content, int type, byte[] userKey, Guid userId, string? userKeyId)
    {
        var itemKey = RandomNumberGenerator.GetBytes(64);
        try
        {
            if (userKeyId is null)
            {
                if (type == 2 && content["secureNote"] is null) content["secureNote"] = new JsonObject { ["type"] = 0 };
                if (content[TypeNames[type - 1]] is not JsonObject) throw new VaultInputException();
                TransformItem(content, itemKey, encrypt: true);
                content["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, userKey);
                return content;
            }

            var payload = new JsonObject
            {
                ["type"] = type,
                ["encryptedFor"] = userId,
                ["encryptedByKeyId"] = userKeyId,
                ["key"] = BitwardenCrypto.WrapSymmetricKey(itemKey, userKey),
                ["data"] = BitwardenCipherBlob.Seal(content, itemKey),
            };
            foreach (var field in new[] { "favorite", "reprompt", "archivedDate" })
                if (Property(original, field) is { } value) payload[field] = value.DeepClone();
            return payload;
        }
        finally { CryptographicOperations.ZeroMemory(itemKey); }
    }

    private static void TransformItem(JsonObject item, byte[] key, bool encrypt)
    {
        foreach (var property in new[] { "name", "notes" })
            if (Property(item, property) is JsonValue value && value.TryGetValue<string>(out var text))
                SetProperty(item, property, ConvertText(text, key, encrypt));
        foreach (var property in SecretParts)
            if (Property(item, property) is { } data) TransformFields(data, key, encrypt,
                property == "passwordHistory" ? "lastUsedDate" : null, property == "login");
    }

    private static void TransformFields(JsonNode node, byte[] key, bool encrypt, string? plainTimestamp = null, bool login = false)
    {
        if (node is JsonArray array)
        {
            foreach (var child in array)
                if (child is not null) TransformFields(child, key, encrypt, plainTimestamp);
            return;
        }
        if (node is not JsonObject entry) return;
        var uri = encrypt && entry.All(pair => pair.Key.ToLowerInvariant() is "uri" or "match" or "urichecksum") &&
            Property(entry, "uri") is JsonValue address &&
            address.TryGetValue<string>(out var clearAddress) ? clearAddress : null;
        foreach (var (property, value) in entry.ToArray())
        {
            // Only known history/passkey timestamps are public metadata. A
            // similarly named field in another section remains encrypted.
            if (property.Equals(plainTimestamp, StringComparison.OrdinalIgnoreCase)) continue;
            if (property.Equals("uriChecksum", StringComparison.OrdinalIgnoreCase)) { entry.Remove(property); continue; }
            if (encrypt && plainTimestamp == "creationDate" && property.Equals("counter", StringComparison.OrdinalIgnoreCase)
                && value is JsonValue count && count.TryGetValue<ulong>(out var number))
                entry[property] = EncryptVaultText(number.ToString(System.Globalization.CultureInfo.InvariantCulture), key);
            else if (value is JsonValue stringValue && stringValue.TryGetValue<string>(out var text))
                entry[property] = ConvertText(text, key, encrypt);
            else if (value is JsonArray or JsonObject)
                TransformFields(value, key, encrypt, login && property.Equals("fido2Credentials", StringComparison.OrdinalIgnoreCase)
                    ? "creationDate" : null);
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
            if (Field("archivedDate") is { } archive)
                item["archivedDate"] = ItemDate(archive) ?? throw new VaultInputException();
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
                    ["uris"] = Field("login_uri") is { } uri ? ImportUris(uri) : null,
                };
            }
            items.Add((JsonNode)item);
        }
        return new JsonObject { ["items"] = items, ["folders"] = folders };
    }

    private static JsonArray ImportUris(string value) =>
        new(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(uri => (JsonNode?)new JsonObject { ["uri"] = uri }).ToArray());

    private static JsonObject ParseExternalCsv(byte[] data, VaultImportFormat format)
    {
        using var stream = new MemoryStream(data);
        using var csv = new TextFieldParser(stream, Encoding.UTF8) { HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        var header = (csv.ReadFields() ?? throw new VaultInputException()).Select(name => name.Trim()).ToArray();
        var indices = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < header.Length; i++) indices.TryAdd(header[i], i);
        if (!indices.ContainsKey("password") ||
            (format == VaultImportFormat.OnePasswordCsv
                ? !indices.ContainsKey("title") && !indices.ContainsKey("name")
                : !indices.ContainsKey("url") && !indices.ContainsKey("website")))
            throw new VaultInputException();

        var items = new JsonArray();
        var folders = new JsonArray();
        var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
        while (!csv.EndOfData)
        {
            var row = csv.ReadFields() ?? throw new VaultInputException();
            if (row.Length != header.Length || items.Count >= 10000) throw new VaultInputException();
            string? Value(params string[] names) => names.Select(name => indices.TryGetValue(name, out var i) ? row[i] : null)
                .FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
            var url = Value("url", "website");
            var user = Value("username", "login");
            var secret = Value("password");
            var notes = Value("notes", "note", "extra");
            var totp = Value("totp", "otpauth", "otp", "one-time password");
            var type = format == VaultImportFormat.LastPassCsv && url is "http://sn" or "https://sn" ? 2 : 1;
            if (type == 1 && url is null && user is null && secret is null && totp is null)
            {
                if (notes is null) continue;
                type = 2;
            }
            var title = Value("name", "title") ??
                (Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.Host : url) ?? user ?? "Imported";
            var item = new JsonObject
            {
                ["type"] = type, ["name"] = title, ["notes"] = notes,
                ["favorite"] = Value("fav", "favorite") is "1" or "true",
            };
            if (Value("grouping", "folder", "vault") is { } folder)
            {
                if (!folderIds.TryGetValue(folder, out var id))
                {
                    folderIds[folder] = id = Guid.NewGuid();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
                }
                item["folderId"] = id;
            }
            if (type == 1)
                item["login"] = new JsonObject
                {
                    ["username"] = user, ["password"] = secret, ["totp"] = totp,
                    ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                };
            else
                item["secureNote"] = new JsonObject { ["type"] = 0 };
            if (Value("tags") is { } tags)
                item["fields"] = new JsonArray(new JsonObject { ["type"] = 0, ["name"] = "Tags", ["value"] = tags });
            items.Add((JsonNode)item);
        }
        return new JsonObject { ["items"] = items, ["folders"] = folders };
    }

    private static JsonObject ParseKeePassXml(byte[] data)
    {
        using var input = new MemoryStream(data);
        using var reader = XmlReader.Create(input, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxTransferBytes,
        });
        var xml = XDocument.Load(reader);
        var root = xml.Root?.Element("Root") ?? throw new VaultInputException();
        if (xml.Root!.Name.LocalName != "KeePassFile") throw new VaultInputException();
        var recycle = xml.Root.Element("Meta")?.Element("RecycleBinUUID")?.Value;
        var folders = new JsonArray();
        var items = new JsonArray();
        foreach (var group in root.Elements("Group")) ParseGroup(group, "", 0);
        return new JsonObject { ["items"] = items, ["folders"] = folders };

        void ParseGroup(XElement group, string parent, int depth)
        {
            if (depth > 32 || folders.Count > 10000) throw new VaultInputException();
            if (!string.IsNullOrEmpty(recycle) && group.Element("UUID")?.Value == recycle) return;
            var segment = group.Element("Name")?.Value.Trim();
            var path = string.IsNullOrEmpty(segment) ? parent : parent.Length == 0 ? segment : $"{parent}/{segment}";
            var id = Guid.NewGuid();
            if (path.Length > 0)
                folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = path });
            foreach (var entry in group.Elements("Entry"))
            {
                if (items.Count >= 10000) throw new VaultInputException();
                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var field in entry.Elements("String"))
                    if (field.Element("Key") is { } name && field.Element("Value") is { } value &&
                        !fields.TryAdd(name.Value, value.Value)) throw new VaultInputException();
                var title = fields.GetValueOrDefault("Title");
                if (string.IsNullOrWhiteSpace(title)) title = "KeePass entry";
                var url = fields.GetValueOrDefault("URL");
                var user = fields.GetValueOrDefault("UserName");
                var secret = fields.GetValueOrDefault("Password");
                var otp = fields.GetValueOrDefault("otp");
                if (string.IsNullOrWhiteSpace(otp) && fields.GetValueOrDefault("TimeOtp-Secret-Base32") is { Length: > 0 } seed)
                    otp = seed;
                var type = new[] { url, user, secret, otp }.All(string.IsNullOrEmpty) ? 2 : 1;
                var item = new JsonObject
                {
                    ["name"] = title, ["type"] = type, ["notes"] = fields.GetValueOrDefault("Notes"),
                    ["folderId"] = path.Length > 0 ? JsonValue.Create(id) : null,
                };
                if (type == 1)
                    item["login"] = new JsonObject
                    {
                        ["username"] = user, ["password"] = secret, ["totp"] = otp,
                        ["uris"] = string.IsNullOrEmpty(url) ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                    };
                else item["secureNote"] = new JsonObject { ["type"] = 0 };
                var standard = new HashSet<string>(["Title", "URL", "UserName", "Password", "Notes", "otp", "TimeOtp-Secret-Base32"],
                    StringComparer.OrdinalIgnoreCase);
                item["fields"] = new JsonArray(fields.Where(field => !standard.Contains(field.Key))
                    .Select(field => (JsonNode?)new JsonObject { ["type"] = 1, ["name"] = field.Key, ["value"] = field.Value }).ToArray());
                items.Add((JsonNode)item);
            }
            foreach (var child in group.Elements("Group")) ParseGroup(child, path, depth + 1);
        }
    }
}
