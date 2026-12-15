using System.Security.Cryptography;
using System.Text;
using Arcwarden.Core;

internal static partial class OrganizationChecks
{
    private static async Task CheckV2OrganizationImportAsync()
    {
        using var server = new OrganizationServer(modern: true) { PersistOrganizationImports = true };
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var token = CancellationToken.None;
        await session.SyncAsync(token);
        var personalFolder = session.ReadFolders().Single();
        var draft = VaultSession.NewDraft(1, folder: personalFolder.Id) with
        {
            Fields = new Dictionary<string, string>
            {
                ["name"] = "Local V2 import fixture", ["username"] = "synthetic user", ["password"] = "fixture V2 password",
            },
            Websites = [new("https://v2-import.example.invalid/", 2)],
            CustomFields = [new("Private fixture", VaultFieldType.Hidden, "masked value")],
        };
        await session.CreateItemAsync(draft, token);
        await session.SyncAsync(token);
        using var backup = new MemoryStream();
        await session.ExportVaultAsync(VaultExportFormat.AccountRestrictedJson, null, backup, token);
        var encryptedBackup = backup.ToArray();
        var csv = "folder,favorite,type,name,notes\nMigrated/Operations,0,note,V2 CSV note,Synthetic note\n"u8.ToArray();

        await RejectAsync(() => Import(encryptedBackup));
        server.ManageCollection(true);
        server.OwnershipPolicy(true);
        await session.SyncAsync(token);
        Check(session.CanImportOrganizationVault && !session.CanImportPersonalVault,
            "V2 accounts can import into a managed collection even when personal ownership is restricted.");
        await RejectAsync(() => Import(encryptedBackup, collection: server.ReadOnlyCollection));

        Check(await Import(encryptedBackup) == 1, "An account-restricted V2 backup should import into the existing collection.");
        var cipher = server.LastWrite!["ciphers"]![0]!;
        Check(cipher["data"] is null && cipher["encryptedByKeyId"] is null && cipher["key"]!.ToString().StartsWith("2.", StringComparison.Ordinal)
            && server.LastWrite["folders"]![0]!["name"]!.ToString().StartsWith("7.", StringComparison.Ordinal)
            && !server.LastWrite.ToJsonString().Contains("fixture V2 password", StringComparison.Ordinal),
            "The shared item must use authenticated field encryption, with the separate personal folder sealed under the V2 account key.");
        await session.SyncAsync(token);
        var result = session.ReadItems();
        var shared = result.Items.Single(item => item.Name == "Local V2 import fixture" && item.OrganizationId == server.Organization);
        Check(shared.CollectionIds!.SequenceEqual([server.Collection]), "The imported item must belong to the chosen collection.");
        Check(shared.FolderId is { } folder && result.Folders.Single(entry => entry.Id == folder).Name == personalFolder.Name,
            "The imported item must retain its personal folder relationship.");
        Check(session.ReadPassword(shared.Id) == "fixture V2 password", "The imported password must decrypt.");
        Check(session.ReadItemDetails(shared.Id)?.Websites.Single().Address == "https://v2-import.example.invalid/",
            "The imported URL must match its authenticated checksum.");
        Check(session.ReadEditDraft(shared.Id)?.CustomFields?.Single().Value == "masked value",
            "The imported hidden field must decrypt for authorized editing.");

        Check(await Import(csv, VaultImportFormat.BitwardenCsv) == 1, "The V2 account can import a grouped CSV.");
        await session.SyncAsync(token);
        result = session.ReadItems();
        var child = result.Collections.Single(value => value.Name == "Engineering/Migrated/Operations");
        Check(result.Items.Single(item => item.Name == "V2 CSV note").CollectionIds!.SequenceEqual([child.Id]),
            "An encrypted child collection and its project should both sync.");

        server.ManageCollection(false);
        var writes = server.Writes;
        await RejectAsync(() => Import(csv, VaultImportFormat.BitwardenCsv));
        Check(server.Writes == writes && !session.ReadItems().Collections.Single(value => value.Id == server.Collection).CanManage
            && session.AccountSecurityVersion == 2, "A fresh signed snapshot must reject a revoked import permission before uploading.");
        Console.WriteLine("PASS: V2 organization import converts encrypted personal backups, preserves verified fields and folder relationships, and refreshes authorization before upload.");

        Task<int> Import(byte[] data, VaultImportFormat format = VaultImportFormat.BitwardenJson, Guid? collection = null) =>
            session.ImportOrganizationBackupAsync(data, format, null, server.Organization, collection ?? server.Collection, token);
    }

    private static async Task CheckOrganizationImportAsync()
    {
        using var server = new OrganizationServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var token = CancellationToken.None;
        const string backup = """
            {"collections":[{"id":"one","name":"Old Workspace"},{"id":"two","name":"Shared"}],
             "items":[{"type":1,"organizationId":"external","collectionIds":["one","two"],
               "name":"Synthetic organization import","login":{"username":"unit test","password":"mock import secret"}},
               {"type":2,"name":"Unassigned fixture"},{"type":2,"name":"Trashed fixture","deletedDate":"2026-01-01"}]}
            """;

        Task<int> Import(string data, VaultImportFormat format = VaultImportFormat.BitwardenJson, Guid? collection = null) =>
            session.ImportOrganizationBackupAsync(Encoding.UTF8.GetBytes(data), format, null,
                server.Organization, collection ?? server.Collection, token);

        await RejectAsync(() => Import(backup));
        Check(server.Writes == 0, "Edit access alone does not authorize a shared import");
        server.ManageCollection(true);
        server.OwnershipPolicy(true);
        await session.SyncAsync(token);
        Check(!session.CanImportPersonalVault && session.ReadItems().Collections.Single(c => c.Id == server.Collection).CanManage,
            "The ownership policy still allows import into a managed collection");
        await RejectAsync(() => Import(backup, collection: server.ReadOnlyCollection));
        Check(await Import(backup) == 2, "Only active items are imported");
        var request = server.LastWrite!;
        Check(!request.ToJsonString().Contains("mock import secret", StringComparison.Ordinal)
            && !request.ToJsonString().Contains("Old Workspace", StringComparison.Ordinal), "The import request is encrypted");
        var collections = request["collections"]!.AsArray();
        Check(collections.Count == 3 && collections[0]!["id"]!.ToString() == server.Collection.ToString()
            && BitwardenCrypto.DecryptText(collections[1]!["name"]!.ToString(), server.OrganizationKey) == "Engineering/Old Workspace",
            "Existing collection is reused and both source collections become children");
        var relationships = request["collectionRelationships"]!.AsArray();
        Check(relationships.Select(relation => relation!["value"]!.GetValue<int>()).SequenceEqual(new[] { 1, 2, 0 }),
            "Multi-collection items and unassigned items keep their respective links");
        var login = request["ciphers"]![0]!;
        Check(login["organizationId"]!.ToString() == server.Organization.ToString() && login["folderId"] is null,
            "Source ownership and destination folder IDs are excluded from the shared record");
        var itemKey = BitwardenCrypto.UnwrapSymmetricKey(login["key"]!.ToString(), server.OrganizationKey);
        try
        {
            Check(BitwardenCrypto.DecryptText(login["login"]!["password"]!.ToString(), itemKey) == "mock import secret",
                "Independent imported item key is wrapped by the destination organization");
        }
        finally { CryptographicOperations.ZeroMemory(itemKey); }

        Check(await Import("folder,favorite,type,name,notes\nArchive/Year,0,note,CSV organization fixture,Synthetic\n",
            VaultImportFormat.BitwardenCsv) == 1, "The shared import accepts a grouped CSV");
        Check(BitwardenCrypto.DecryptText(server.LastWrite!["collections"]![1]!["name"]!.ToString(), server.OrganizationKey)
            == "Engineering/Archive/Year", "External source folders become scoped collections");
        Check(await Import(DashlaneImportChecks.Credentials, VaultImportFormat.DashlaneCsv) == 1,
            "Dashlane can import to a managed collection");
        request = server.LastWrite!;
        Check(BitwardenCrypto.DecryptText(request["collections"]![1]!["name"]!.ToString(), server.OrganizationKey)
            == "Engineering/Work" && !request.ToJsonString().Contains("dashlane fixture password", StringComparison.Ordinal),
            "Dashlane categories become encrypted child collections and secrets stay encrypted");

        Check(await Import(DelineaImportChecks.Csv, VaultImportFormat.DelineaCsv) == 2,
            "Delinea secrets import into a managed collection");
        request = server.LastWrite!;
        Check(BitwardenCrypto.DecryptText(request["collections"]![1]!["name"]!.ToString(), server.OrganizationKey)
            == "Engineering/Projects/West" && request["collectionRelationships"]!.AsArray()
                .Select(link => link!["value"]!.GetValue<int>()).SequenceEqual([1, 1])
            && !request.ToJsonString().Contains("local fixture secret", StringComparison.Ordinal),
            "The Delinea template folder and secrets are encrypted for the destination organization");
        Check(await session.ImportOrganizationKeePassDatabaseAsync(KeePassImportChecks.Fixture("synthetic-4-argon2d.kdbx"),
            null, KeePassImportChecks.Fixture("synthetic.keyx"), server.Organization, server.Collection, token) == 1,
            "KDBX key-file-only import can target a managed collection");
        Check(server.LastWrite!["collections"]!.AsArray().Any(item =>
            BitwardenCrypto.DecryptText(item!["name"]!.ToString(), server.OrganizationKey) == "Engineering/Migration fixture/Nested"),
            "KDBX nested groups become child collections");
        Check(await session.ImportOrganizationBackupAsync(VendorCsvImportChecks.KeePassCsv, VaultImportFormat.KeePassXCsv,
            null, server.Organization, server.Collection, token) == 3, "KeePassXC CSV can target a managed collection");
        Check(server.LastWrite!["collections"]!.AsArray().Count == 2
            && BitwardenCrypto.DecryptText(server.LastWrite["collections"]![1]!["name"]!.ToString(), server.OrganizationKey) == "Engineering/Work/Team"
            && server.LastWrite["collectionRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>())
                .SequenceEqual(new[] { 1, 1, 0 }),
            "KeePassXC groups map to an encrypted child collection and root rows keep the requested collection");
        Check(await Import(PasswordBossImportChecks.Modern, VaultImportFormat.PasswordBossJson) == 3,
            "Password Boss can import typed records to a managed collection");
        request = server.LastWrite!;
        Check(BitwardenCrypto.DecryptText(request["collections"]![1]!["name"]!.ToString(), server.OrganizationKey)
            == "Engineering/Work/Services" && request["collectionRelationships"]!.AsArray()
                .Select(link => link!["value"]!.GetValue<int>()).SequenceEqual([1, 1, 0])
            && !request.ToJsonString().Contains("synthetic-pb-password", StringComparison.Ordinal),
            "Password Boss paths become encrypted subcollections and ungrouped items stay in the target");
        Check(await Import(DesktopMigrationChecks.Passbolt, VaultImportFormat.PassboltCsv) == 2,
            "Passbolt can import credentials into a managed organization collection");
        request = server.LastWrite!;
        Check(BitwardenCrypto.DecryptText(request["collections"]![1]!["name"]!.ToString(), server.OrganizationKey)
            == "Engineering/Workspace/Operations" && request["collectionRelationships"]!.AsArray()
                .Select(link => link!["value"]!.GetValue<int>()).SequenceEqual([1, 0])
            && !request.ToJsonString().Contains("Passbolt password", StringComparison.Ordinal),
            "Passbolt folders become encrypted subcollections and ungrouped items stay in the target");
        Check(await Import(DesktopMigrationChecks.Zoho, VaultImportFormat.ZohoVaultCsv) == 2,
            "Zoho Vault can import credentials and notes into a managed organization collection");
        request = server.LastWrite!;
        Check(request["collections"]!.AsArray().Count == 3
            && BitwardenCrypto.DecryptText(request["collections"]![1]!["name"]!.ToString(), server.OrganizationKey)
                == "Engineering/Enterprise/Operations"
            && BitwardenCrypto.DecryptText(request["collections"]![2]!["name"]!.ToString(), server.OrganizationKey)
                == "Engineering/Enterprise"
            && request["collectionRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>()).SequenceEqual([1, 2])
            && !request.ToJsonString().Contains("zoho, pass:with colon", StringComparison.Ordinal),
            "Zoho folder hierarchy and credentials are encrypted for the selected organization");
        Check(await Import(DesktopMigrationChecks.RememBear, VaultImportFormat.RememBearCsv) == 3,
            "RememBear can import its active records to a managed organization collection");
        request = server.LastWrite!;
        Check(request["collections"]!.AsArray().Count == 1
            && request["collectionRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>()).SequenceEqual([0, 0, 0])
            && !request.ToJsonString().Contains("4111111111111111", StringComparison.Ordinal),
            "RememBear records remain in the chosen collection and payment data is encrypted");

        server.ManageCollection(true, isDefault: true);
        await session.SyncAsync(token);
        await RejectAsync(() => Import(backup));
        Check(await Import(backup.Replace(",\"two\"],", "],", StringComparison.Ordinal)) == 2,
            "A default collection accepts items with a single grouping");
        request = server.LastWrite!;
        Check(request["collections"]!.AsArray().Count == 1 && request["folderRelationships"]!.AsArray().Count == 1
            && BitwardenCrypto.DecryptText(request["folders"]![0]!["name"]!.ToString(), server.UserKey) == "Old Workspace",
            "Default destination restores collection labels as user-encrypted personal folders");
        server.Revoke();
        await session.SyncAsync(token);
        var writes = server.Writes;
        await RejectAsync(() => Import(backup));
        Check(server.Writes == writes, "A revoked membership prevents upload");
        Console.WriteLine("PASS: organization import, destination management permission, encrypted collections and items, legacy ownership policy, source hierarchy, default collection and revocation.");
    }
}
