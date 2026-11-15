using System.Security.Cryptography;
using System.Text;
using Bytewarden.Core;

internal static partial class OrganizationChecks
{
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
        Check(await session.ImportOrganizationKeePassDatabaseAsync(KeePassImportChecks.Fixture("synthetic-4-argon2d.kdbx"),
            null, KeePassImportChecks.Fixture("synthetic.keyx"), server.Organization, server.Collection, token) == 1,
            "KDBX key-file-only import can target a managed collection");
        Check(server.LastWrite!["collections"]!.AsArray().Any(item =>
            BitwardenCrypto.DecryptText(item!["name"]!.ToString(), server.OrganizationKey) == "Engineering/Migration fixture/Nested"),
            "KDBX nested groups become child collections");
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
