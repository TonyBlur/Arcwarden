using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class VaultTypeChecks
{
    // Field names follow the public Bitwarden request models, not the app's schema arrays.
    private static readonly (int Type, string Section, Dictionary<string, string> Fields)[] Examples =
    [
        (6, "bankAccount", new()
        {
            ["bankName"] = "Synthetic test bank", ["nameOnAccount"] = "Synthetic account owner",
            ["accountType"] = "certificateOfDeposit", ["accountNumber"] = "00019000999",
            ["routingNumber"] = "123456789", ["branchNumber"] = "00102", ["pin"] = "075014",
            ["swiftCode"] = "SYNTHETICXX", ["iban"] = "GB00SYNTH00000000000000", ["bankContactPhone"] = "+1 555 010 0999",
        }),
        (7, "driversLicense", new()
        {
            ["firstName"] = "Synthetic given", ["middleName"] = "Synthetic middle", ["lastName"] = "Synthetic family",
            ["dateOfBirth"] = "1992-02-29", ["licenseNumber"] = "SYNTHETIC-DL-0001", ["issuingCountry"] = "Synthetic country",
            ["issuingState"] = "Synthetic region", ["issueDate"] = "2020-02-29", ["expirationDate"] = "2032-02-29",
            ["issuingAuthority"] = "Synthetic road authority", ["licenseClass"] = "Synthetic vehicle class",
        }),
        (8, "passport", new()
        {
            ["surname"] = "Synthetic surname", ["givenName"] = "Synthetic given name", ["dateOfBirth"] = "1992-02-29",
            ["sex"] = "Synthetic sex", ["birthPlace"] = "Synthetic birthplace", ["nationality"] = "Synthetic nationality",
            ["issuingCountry"] = "Synthetic country", ["passportNumber"] = "SYNTHETIC-PASSPORT-0001", ["passportType"] = "Synthetic passport type",
            ["nationalIdentificationNumber"] = "SYNTHETIC-NATIONAL-ID-0001", ["issuingAuthority"] = "Synthetic document authority",
            ["issueDate"] = "2020-02-29", ["expirationDate"] = "2032-02-29",
        }),
    ];

    internal static async Task RunAsync()
    {
        foreach (var userKeyBytes in new[] { 32, 64 }) await CheckTypesAsync(userKeyBytes);
    }

    private static async Task CheckTypesAsync(int userKeyBytes)
    {
        using var server = new OrganizationChecks.OrganizationServer(userKeyBytes);
        using var http = new HttpClient(server); using var session = server.Open(http);
        var token = CancellationToken.None;
        var personal = new Dictionary<int, Guid>();
        foreach (var (type, section, fields) in Examples)
        {
            var values = new Dictionary<string, string>(fields) { ["name"] = $"Synthetic extended type {type}", ["notes"] = "Synthetic private notes" };
            var draft = VaultSession.NewDraft(type) with { Fields = values,
                CustomFields = [new("Synthetic hidden field", VaultFieldType.Hidden, "Synthetic hidden value")] };
            await session.CreateItemAsync(draft, token);
            var id = server.Created; personal[type] = id;
            AssertEncrypted(server.LastWrite!, section, fields, server.UserKey);
            await session.SyncAsync(token);
            var read = session.ReadEditDraft(id)!;
            Check(read.Type == type && values.All(pair => read.Fields.GetValueOrDefault(pair.Key) == pair.Value), "All new-type fields must survive creation and sync");
            var details = session.ReadItemDetails(id)!;
            var listed = session.ReadItems().Items.Single(item => item.Id == id);
            foreach (var field in listed.CopyFields ?? [])
            {
                Check(fields.TryGetValue(field, out var expected) && session.ReadItemCopyValue(id, listed.Modified, field) == expected,
                    "Every offered quick-copy action must return the exact typed field value");
                Check(session.ReadItemCopyValue(id, listed.Modified?.AddSeconds(-1), field) is null, "Stale quick-copy actions must be rejected");
            }
            Check(session.ReadItemCopyValue(id, listed.Modified, "unknownField") is null, "Quick-copy readers must reject unadvertised fields");
            foreach (var field in fields)
                Check(details.Fields[field.Key] == (VaultSession.IsSensitiveField(field.Key) ? "••••••••" : field.Value), "Detail views must mask the official sensitive fields");
            foreach (var field in fields.Where(pair => VaultSession.IsSensitiveField(pair.Key)))
                Check(session.ReadItemSecret(id, session.ReadItems().Items.Single(item => item.Id == id).Modified, field.Key) == field.Value,
                    "Authorized reveal/copy readers must support new-type secrets without converting numeric strings");

            var itemKey = BitwardenCrypto.Decrypt(server.LastWrite!["key"]!.GetValue<string>(), server.UserKey);
            try
            {
                var future = BitwardenCrypto.EncryptMessage("Synthetic future secret date"u8, itemKey);
                server.Cipher(id)[section]!["futureSecretDate"] = future;
                server.Cipher(id)[section]!["creationDate"] = BitwardenCrypto.EncryptMessage("Synthetic future creation date"u8, itemKey);
                server.Cipher(id)["passwordHistory"] = new JsonArray((JsonNode)new JsonObject
                {
                    ["password"] = BitwardenCrypto.EncryptMessage("Synthetic historical secret"u8, itemKey),
                    ["lastUsedDate"] = "2024-04-05T06:07:08Z",
                });
                await session.SyncAsync(token);
                read = session.ReadEditDraft(id)!;
                await session.UpdateItemAsync(read with { Fields = new Dictionary<string, string>(read.Fields) { ["notes"] = "Changed synthetic notes" } }, token);
                Check(server.LastWrite![section]!["futureSecretDate"]!.GetValue<string>() == future, "Editing must preserve future encrypted fields verbatim");
                AssertEncrypted(server.LastWrite!, section, fields, server.UserKey);
            }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
            await session.SyncAsync(token);

            read = session.ReadEditDraft(id)!;
            await session.CreateItemAsync(read with { Id = Guid.Empty, CloneSource = id,
                OrganizationId = server.Organization, CollectionIds = [server.Collection] }, token);
            var cloneKey = BitwardenCrypto.Decrypt(server.LastWrite!["key"]!.GetValue<string>(), server.OrganizationKey);
            var originalKey = BitwardenCrypto.Decrypt(server.Cipher(id)["key"]!.GetValue<string>(), server.UserKey);
            try { Check(!CryptographicOperations.FixedTimeEquals(cloneKey, originalKey), "Cross-owner cloning must use a new independent key"); }
            finally { CryptographicOperations.ZeroMemory(cloneKey); CryptographicOperations.ZeroMemory(originalKey); }
            AssertEncrypted(server.LastWrite!, section, fields, server.OrganizationKey);
            await session.SyncAsync(token);
            Check(session.ReadEditDraft(server.Created)!.Fields.All(pair => pair.Key == "notes" || read.Fields.GetValueOrDefault(pair.Key) == pair.Value),
                "Organization clones must preserve all supported new-type content");

            server.Cipher(id)["viewPassword"] = false;
            await session.SyncAsync(token);
            Check(session.ReadEditDraft(id) is null, "Hidden-password permissions must prevent editing new-type secrets");
            foreach (var field in fields.Where(pair => VaultSession.IsSensitiveField(pair.Key)))
                Check(session.ReadItemSecret(id, null, field.Key) is null
                    && session.ReadItemCopyValue(id, session.ReadItems().Items.Single(item => item.Id == id).Modified, field.Key) is null
                    && !session.ReadItems().Items.Single(item => item.Id == id).CopyFields!.Contains(field.Key),
                    "Hidden-password permissions must guard every secret reader and quick-copy action");
            server.Cipher(id)["viewPassword"] = true;
            server.Cipher(id)["edit"] = false;
            await session.SyncAsync(token);
            Check(session.ReadItemDetails(id) is not null && session.ReadEditDraft(id) is null, "Read-only new types must still support viewing");
            server.Cipher(id)["edit"] = true;
            server.Cipher(id)["reprompt"] = 1;
            await session.SyncAsync(token);
            var protectedItem = session.ReadItems().Items.Single(item => item.Id == id);
            Check(protectedItem.CopyFields!.All(field => session.ReadItemCopyValue(id, protectedItem.Modified, field) is null),
                "Quick-copy fields must require the same scoped master-password authorization as other readers");
            server.Cipher(id)["reprompt"] = 0;
            await session.SyncAsync(token);
            await session.ModifyItemAsync(id, VaultMutation.Archive, token); await session.SyncAsync(token);
            Check(session.ReadItems().Items.Single(item => item.Id == id).IsArchived, "New types must support personal archiving");
            await session.ModifyItemAsync(id, VaultMutation.Unarchive, token);
            await session.ModifyItemAsync(id, VaultMutation.Trash, token); await session.SyncAsync(token);
            Check(session.ReadEditDraft(id) is not null && session.ReadItems().Items.Single(item => item.Id == id).IsDeleted,
                "New types must retain editable content in trash");
            await session.ModifyItemAsync(id, VaultMutation.Restore, token); await session.SyncAsync(token);
        }

        var login = VaultSession.NewDraft(1) with
        {
            Fields = new Dictionary<string, string> { ["name"] = "Synthetic timestamp regression login" },
            CustomFields =
            [
                new("Duplicate label", VaultFieldType.Text, "visible fixture"),
                new("Duplicate label", VaultFieldType.Hidden, "hidden fixture"),
                new("Linked username", VaultFieldType.Linked, LinkedId: 100),
            ],
        };
        await session.CreateItemAsync(login, token);
        var loginKey = BitwardenCrypto.Decrypt(server.Cipher(server.Created)["key"]!.GetValue<string>(), server.UserKey);
        try
        {
            server.Cipher(server.Created)["login"]!["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject
            {
                ["rpName"] = BitwardenCrypto.EncryptMessage("Synthetic timestamp passkey"u8, loginKey),
                ["keyValue"] = BitwardenCrypto.EncryptMessage("Synthetic passkey secret"u8, loginKey),
                ["counter"] = BitwardenCrypto.EncryptMessage("12"u8, loginKey), ["creationDate"] = "2024-03-04T05:06:07Z",
            });
        }
        finally { CryptographicOperations.ZeroMemory(loginKey); }
        await session.SyncAsync(token);
        var loginId = server.Created;
        var editable = session.ReadEditDraft(loginId)!;
        var originalFields = editable.CustomFields!;
        await session.UpdateItemAsync(editable with { CustomFields = [originalFields[2], originalFields[1], originalFields[0]] }, token);
        await session.SyncAsync(token);
        Check(session.ReadEditDraft(loginId)!.CustomFields is
            [{ Type: VaultFieldType.Linked, LinkedId: 100 }, { Type: VaultFieldType.Hidden, Value: "hidden fixture" },
                { Type: VaultFieldType.Text, Value: "visible fixture" }]
            && session.ReadPasswordHistory(loginId).Count == 0, "Reordering must preserve linked and duplicate-name field values without adding password history");

        foreach (var format in new[] { VaultExportFormat.Json, VaultExportFormat.AccountRestrictedJson, VaultExportFormat.PasswordProtectedJson, VaultExportFormat.Zip })
        {
            using var output = new MemoryStream();
            await session.ExportVaultAsync(format, "SyntheticBackupPassword!", output, token);
            byte[] exported;
            if (format == VaultExportFormat.Zip)
            {
                output.Position = 0;
                using var zip = new ZipArchive(output, ZipArchiveMode.Read, leaveOpen: true);
                using var content = new MemoryStream();
                await zip.GetEntry("data.json")!.Open().CopyToAsync(content, token); exported = content.ToArray();
            }
            else exported = output.ToArray();
            if (format is VaultExportFormat.Json or VaultExportFormat.Zip)
            {
                var exportedItems = JsonNode.Parse(exported)!["items"]!.AsArray();
                foreach (var (type, section, fields) in Examples)
                {
                    var item = exportedItems.Single(item => item!["type"]!.GetValue<int>() == type)!;
                    Check(fields.All(pair => item[section]![pair.Key]!.GetValue<string>() == pair.Value)
                        && item[section]!["futureSecretDate"]!.GetValue<string>() == "Synthetic future secret date"
                        && item[section]!["creationDate"]!.GetValue<string>() == "Synthetic future creation date"
                        && item["passwordHistory"]![0]!["lastUsedDate"]!.GetValue<string>() == "2024-04-05T06:07:08Z",
                        "JSON and ZIP exports must decrypt every field, including document dates and future encrypted date fields");
                }
                Check(exportedItems.Single(item => item!["type"]!.GetValue<int>() == 1)!["login"]!["fido2Credentials"]![0]!["creationDate"]!.GetValue<string>()
                    == "2024-03-04T05:06:07Z", "Passkey timestamps must retain their public metadata encoding");
            }
            var count = await session.ImportBackupAsync(exported, VaultImportFormat.BitwardenJson,
                format == VaultExportFormat.PasswordProtectedJson ? "SyntheticBackupPassword!" : null, token);
            Check(count >= 3, "Each supported JSON export must be importable");
            foreach (var (type, section, fields) in Examples)
                foreach (var imported in server.LastWrite!["ciphers"]!.AsArray().OfType<JsonObject>().Where(item => item["type"]!.GetValue<int>() == type))
                {
                    AssertEncrypted(imported, section, fields, server.UserKey);
                    var key = BitwardenCrypto.Decrypt(imported["key"]!.GetValue<string>(), server.UserKey);
                    try { Check(BitwardenCrypto.DecryptText(imported[section]!["futureSecretDate"]!.GetValue<string>(), key) == "Synthetic future secret date"
                        && BitwardenCrypto.DecryptText(imported[section]!["creationDate"]!.GetValue<string>(), key) == "Synthetic future creation date"
                        && imported["passwordHistory"]![0]!["lastUsedDate"]!.GetValue<string>() == "2024-04-05T06:07:08Z",
                        "Imported future date fields must be encrypted with the new item key"); }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }
            Check(server.LastWrite!["ciphers"]!.AsArray().Single(item => item!["type"]!.GetValue<int>() == 1)!["login"]!["fido2Credentials"]![0]!["creationDate"]!.GetValue<string>()
                == "2024-03-04T05:06:07Z", "Passkey timestamps must retain their metadata encoding after import");
        }

        var beforeInvalid = server.Writes;
        foreach (var type in new[] { 7, 8 })
        {
            var read = session.ReadEditDraft(personal[type])!;
            foreach (var invalid in new[] { "2026-02-29", "2024-13-01", "2024-04-31", "2024-02-", "24-02-10" })
                await Reject(() => session.UpdateItemAsync(read with { Fields = new Dictionary<string, string>(read.Fields) { ["issueDate"] = invalid } }, token));
            await Reject(() => session.UpdateItemAsync(read with { Fields = new Dictionary<string, string>(read.Fields) { ["issuingAuthority"] = new string('x', 1001) } }, token));
        }
        var bank = session.ReadEditDraft(personal[6])!;
        await Reject(() => session.UpdateItemAsync(bank with { Fields = new Dictionary<string, string>(bank.Fields) { ["pin"] = "12ab" } }, token));
        Check(server.Writes == beforeInvalid, "Invalid fields must be rejected before any server write");
        Check(VaultSession.IsValidItemDate("") && VaultSession.IsValidItemDate("2024-2-29") && VaultSession.IsValidItemDate("9999-12-31"),
            "Optional and valid leap-day document dates must be accepted");
        session.Lock();
        Check(personal.Values.All(id => session.ReadItemDetails(id) is null && session.ReadEditDraft(id) is null
            && session.ReadItemCopyValue(id, null, "accountNumber") is null), "Locked sessions must not return decrypted new-type contents");
        Console.WriteLine($"PASS: new types with {userKeyBytes}-byte user key; bank accounts, driver's licenses and passports; all fields, independent personal/org keys, secret masking, permissions, editing/future fields, clone, archive/trash/restore, four export/import paths, encrypted dates, PIN/date/length validation and locked access.");
    }

    private static void AssertEncrypted(JsonObject cipher, string section, Dictionary<string, string> fields, byte[] ownerKey)
    {
        var key = BitwardenCrypto.Decrypt(cipher["key"]!.GetValue<string>(), ownerKey);
        try
        {
            Check(key.Length == 64, "New-type item keys must use authenticated encryption");
            foreach (var pair in fields)
            {
                var encrypted = cipher[section]![pair.Key]!.GetValue<string>();
                Check(encrypted.StartsWith("2.", StringComparison.Ordinal) && BitwardenCrypto.DecryptText(encrypted, key) == pair.Value,
                    $"{section}.{pair.Key} must be encrypted and round-trip exactly");
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject(Func<Task> operation)
    {
        try { await operation(); } catch (VaultInputException) { return; }
        throw new Exception("Invalid new-type fields were accepted");
    }
}
