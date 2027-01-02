using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public enum VaultExportFormat { PasswordProtectedJson, AccountRestrictedJson, Json, Csv, Zip }

public sealed partial class VaultSession
{
    private static readonly string[] ExportMetadata =
        ["id", "type", "folderId", "favorite", "reprompt", "revisionDate", "creationDate", "archivedDate"];
    private static readonly string[] ExportProperties =
        [..ExportMetadata, "name", "notes", "login", "secureNote", "card", "identity", "sshKey",
         "bankAccount", "driversLicense", "passport", "fields", "passwordHistory"];

    public bool CanExportPersonalVault
    {
        get { lock (_state) return _key is not null && !PersonalExportDisabled(); }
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

    public Task ExportVaultAsync(VaultExportFormat format, string? password, Stream output, CancellationToken cancellation) =>
        ExportVaultAsync(format, password, output, skipUnavailableAttachments: false, cancellation);

    internal Task<int> ExportVaultWithSkippedAttachmentsAsync(VaultExportFormat format, string? password, Stream output,
        CancellationToken cancellation) => ExportVaultAsync(format, password, output, skipUnavailableAttachments: true, cancellation);

    private async Task<int> ExportVaultAsync(VaultExportFormat format, string? password, Stream output,
        bool skipUnavailableAttachments, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var epoch = BeginExport();
        if (format == VaultExportFormat.Zip)
            return await ExportZipAsync(output, epoch, skipUnavailableAttachments, cancellation).ConfigureAwait(false);
        var result = format switch
        {
            VaultExportFormat.PasswordProtectedJson => await ExportBackupAsync(password ?? "", epoch, cancellation).ConfigureAwait(false),
            VaultExportFormat.AccountRestrictedJson => ExportItems(epoch, cancellation, accountRestricted: true).ToJsonString(),
            VaultExportFormat.Json => ExportItems(epoch, cancellation).ToJsonString(),
            VaultExportFormat.Csv => WriteCsv(ExportItems(epoch, cancellation)),
            _ => throw new VaultInputException(),
        };
        EnsureExportAccess(epoch);
        await WriteExportAsync(output, result, cancellation).ConfigureAwait(false);
        EnsureExportAccess(epoch);
        return 0;
    }

    private static async Task WriteExportAsync(Stream output, string result, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        await using var writer = new StreamWriter(output, new UTF8Encoding(false), leaveOpen: true);
        await writer.WriteAsync(result.AsMemory(), cancellation).ConfigureAwait(false);
        await writer.FlushAsync(cancellation).ConfigureAwait(false);
    }

    public Task<string> ExportBackupAsync(string password, CancellationToken cancellation) =>
        ExportBackupAsync(password, BeginExport(), cancellation);

    private async Task<string> ExportBackupAsync(string password, long epoch, CancellationToken cancellation)
    {
        var backup = await ProtectExportAsync(password, () => ExportItems(epoch, cancellation), cancellation).ConfigureAwait(false);
        EnsureExportAccess(epoch);
        cancellation.ThrowIfCancellationRequested();
        return backup;
    }

    private static async Task<string> ProtectExportAsync(string password, Func<JsonObject> readExport, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (password.Length < MinimumBackupPasswordLength) throw new VaultInputException();
        var salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var key = await BackupKeyAsync(password, new(0, BackupIterations, 0, 0, salt)).ConfigureAwait(false);
        try
        {
            cancellation.ThrowIfCancellationRequested();
            var source = readExport();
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
                cancellation.ThrowIfCancellationRequested();
                return backup;
            }
            finally { CryptographicOperations.ZeroMemory(clear.GetBuffer()); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private JsonObject ExportItems(long epoch, CancellationToken cancellation, bool accountRestricted = false,
        Dictionary<Guid, JsonElement>? exportAttachments = null)
    {
        JsonElement snapshot;
        IEnumerable<JsonElement> ciphers, folderRecords;
        byte[] vaultKey;
        HashSet<int> restrictedTypes;
        bool requireVerifiedUris;
        lock (_state)
        {
            EnsureExportAccess(epoch);
            snapshot = _snapshot.Body;
            ciphers = SnapshotCipherChanges() ?? snapshot.Array("ciphers");
            folderRecords = CurrentFolderRecords;
            restrictedTypes = RestrictedPersonalItemTypes();
            requireVerifiedUris = _v2Keys is not null;
            vaultKey = RequireVaultKey();
        }
        try
        {
            var folders = new JsonArray();
            var seenFolders = new HashSet<Guid>();
            foreach (var folder in folderRecords)
            {
                cancellation.ThrowIfCancellationRequested();
                var wrapped = folder.Text("name");
                var name = accountRestricted ? wrapped : BitwardenCrypto.DecryptText(wrapped, vaultKey);
                if (!Guid.TryParse(folder.Text("id"), out var id) || string.IsNullOrEmpty(name))
                    throw new VaultInputException();
                if (!seenFolders.Add(id)) continue;
                folders.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["name"] = name });
            }
            var items = new JsonArray();
            foreach (var cipher in ciphers)
            {
                cancellation.ThrowIfCancellationRequested();
                var type = cipher.Number("type");
                if (cipher.Field("organizationId").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
                    || cipher.Text("deletedDate") is not null || restrictedTypes.Contains(type)) continue;
                if (!IsSupportedItemType(type) || !HasReadPermission(cipher) || !CanViewPasswords(cipher))
                    throw new VaultInputException();

                if (exportAttachments is not null && cipher.Field("attachments") is { ValueKind: JsonValueKind.Array } attachments
                    && attachments.GetArrayLength() > 0)
                {
                    if (!Guid.TryParse(cipher.Text("id"), out var id) || !exportAttachments.TryAdd(id, attachments))
                        throw new VaultInputException();
                }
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

    private async Task<int> ExportZipAsync(Stream output, long epoch, bool skipUnavailableAttachments, CancellationToken cancellation)
    {
        var expectedAttachments = new Dictionary<Guid, JsonElement>();
        var vault = ExportItems(epoch, cancellation, exportAttachments: expectedAttachments);
        var items = vault["items"]!.AsArray();
        var types = items.Select(item => item!["type"]!.GetValue<int>()).ToHashSet();
        var skipped = 0;
        using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
        {
            await using (var entry = zip.CreateEntry("data.json").Open())
            await using (var writer = new StreamWriter(entry, new UTF8Encoding(false), leaveOpen: true))
                await writer.WriteAsync(vault.ToJsonString().AsMemory(), cancellation).ConfigureAwait(false);
            zip.CreateEntry("attachments/");
            var itemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var value in items)
            {
                cancellation.ThrowIfCancellationRequested();
                if (!Guid.TryParse(value?["id"]?.ToString(), out var item)) throw new VaultInputException();
                if (!expectedAttachments.TryGetValue(item, out var files)) continue;
                var itemName = UniqueZipName(itemNames, SafeZipName(value?["name"]?.ToString() ?? "", "item"));
                var attachmentNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var attachmentIds = new HashSet<string>(StringComparer.Ordinal);
                foreach (var attachment in files.EnumerateArray())
                {
                    EnsureZipAccess();
                    var writingEntry = false;
                    try
                    {
                        if (attachment.Text("id") is not { } id || !attachmentIds.Add(id))
                            throw new VaultInputException();
                        await ProcessAttachmentAsync(item, id, async (encrypted, key, fileName) =>
                        {
                            // Validate the entire file before creating an entry. The staging file remains encrypted.
                            if (skipUnavailableAttachments)
                                await SendFile.DecryptAsync(encrypted, Stream.Null, key, cancellation).ConfigureAwait(false);
                            EnsureZipAccess();
                            var safeName = SafeZipName(fileName ?? "attachment", "attachment");
                            var ext = Path.GetExtension(safeName);
                            var name = UniqueZipName(attachmentNames, Path.GetFileNameWithoutExtension(safeName), ext);
                            writingEntry = true;
                            await using var entry = zip.CreateEntry($"attachments/{itemName}/{name}").Open();
                            await SendFile.DecryptAsync(encrypted, entry, key, cancellation).ConfigureAwait(false);
                        }, cancellation, exportRecord: attachment).ConfigureAwait(false);
                    }
                    catch (Exception error) when (skipUnavailableAttachments && !writingEntry && IsUnavailableZipAttachment(error))
                    {
                        EnsureZipAccess();
                        skipped++;
                    }
                }
            }
        }
        EnsureZipAccess();
        return skipped;

        void EnsureZipAccess()
        {
            cancellation.ThrowIfCancellationRequested();
            lock (_state)
            {
                EnsureExportAccess(epoch);
                if (RestrictedPersonalItemTypes().Overlaps(types)) throw new VaultInputException();
            }
        }
    }

    private static bool IsUnavailableZipAttachment(Exception error) => error is HttpRequestException or CryptographicException
        or VaultInputException or FormatException or OperationCanceledException
        or BitwardenException { Problem: BitwardenProblem.InvalidServerResponse or BitwardenProblem.Offline or BitwardenProblem.UnsupportedEncryption };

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

    private static string WriteCsv(JsonObject vault, bool organization = false)
    {
        var groups = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in vault[organization ? "collections" : "folders"]!.AsArray())
        {
            if (group?["id"]?.ToString() is { } groupId && group["name"]?.ToString() is { } groupName)
                groups.TryAdd(groupId, groupName);
        }
        var output = new StringBuilder(organization ? "collections," : "folder,favorite,");
        output.Append("type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\r\n");
        foreach (var item in vault["items"]!.AsArray())
        {
            if (item is null || item["type"]?.GetValue<int>() is not (1 or 2)) continue;
            var login = item["login"] as JsonObject;
            var uris = (login is null ? null : Property(login, "uris") as JsonArray)?.Select(value => value?["uri"]?.ToString())
                .Where(uri => !string.IsNullOrEmpty(uri)) ?? [];
            var fields = (item["fields"] as JsonArray)?.OfType<JsonObject>()
                .Select(field => $"{field["name"]}: {field["value"]}") ?? [];
            string?[] grouping = organization
                ? [string.Join(',', (item["collectionIds"] as JsonArray ?? []).Select(id => groups.GetValueOrDefault(id?.ToString() ?? ""))
                    .OfType<string>())]
                : [groups.GetValueOrDefault(item["folderId"]?.ToString() ?? ""), item["favorite"]?.GetValue<bool>() == true ? "1" : ""];
            string?[] values =
            [
                .. grouping, item["type"]!.GetValue<int>() == 2 ? "note" : "login",
                item["name"]?.ToString(), item["notes"]?.ToString(), string.Join('\n', fields),
                item["reprompt"]?.ToString(), item["archivedDate"]?.ToString(), string.Join(',', uris),
                login?["username"]?.ToString(), login?["password"]?.ToString(), login?["totp"]?.ToString(),
            ];
            output.AppendJoin(',', values.Select(value => $"\"{(value ?? "").Replace("\"", "\"\"")}\"")).Append("\r\n");
        }
        return output.ToString();
    }
}
