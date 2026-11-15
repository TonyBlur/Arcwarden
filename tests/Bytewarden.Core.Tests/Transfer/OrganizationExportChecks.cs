using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static partial class OrganizationChecks
{
    private static async Task CheckOrganizationExportAsync()
    {
        using var server = new OrganizationServer();
        using var http = new HttpClient(server);
        var token = CancellationToken.None;
        const string master = "Synthetic master passphrase";
        const string backup = "Synthetic export passphrase";
        server.ManageCollection(true);
        server.Cipher(server.ReadOnly)["collectionIds"] = new JsonArray(server.ReadOnlyCollection.ToString());
        server.Cipher(server.Limited)["collectionIds"] = new JsonArray(server.Collection.ToString());
        var accessible = server.Cipher(server.Editable);
        accessible["reprompt"] = 1;
        // The shared editing fixture also has a plaintext sentinel and an invalid
        // key on an unrelated item. Use a compatible encrypted record for round trips.
        accessible["login"]!.AsObject().Remove("fixtureFutureField");
        server.ExcludeInvalidCipherFromExport();
        using var session = await server.OpenWithPasswordAsync(http, master, new KdfParameters(0, 6000, 0, 0, "org@example.invalid"));

        async Task<string> Export(VaultExportFormat format, string password = master, Guid? owner = null)
        {
            using var output = new MemoryStream();
            await session.ExportOrganizationVaultAsync(owner ?? server.Organization, format, password, backup, output, token);
            return Encoding.UTF8.GetString(output.ToArray());
        }

        await RejectAsync(() => Export(VaultExportFormat.Json, "wrong password"));
        await RejectAsync(() => Export(VaultExportFormat.Zip));
        await RejectAsync(() => Export(VaultExportFormat.Json, owner: Guid.NewGuid()));
        var json = JsonNode.Parse(await Export(VaultExportFormat.Json))!;
        Check(json["collections"]!.AsArray().Count == 1 && json["collections"]![0]!["name"]!.ToString() == "Engineering"
            && json["items"]!.AsArray().Count == 1, "Export includes only the readable item from the managed collection");
        var item = json["items"]![0]!;
        Check(item["login"]!["password"]!.ToString() == "fixture org password"
            && item["organizationId"]!.ToString() == server.Organization.ToString()
            && item["collectionIds"]!.AsArray().Single()!.ToString() == server.Collection.ToString()
            && item["key"] is null && item["folderId"] is null, "Organization JSON contains scoped grouping and decrypted fields only");

        var csv = await Export(VaultExportFormat.Csv);
        Check(csv.StartsWith("collections,type,name,", StringComparison.Ordinal) && csv.Contains("fixture org password", StringComparison.Ordinal)
            && !csv.Contains("fixture hidden password", StringComparison.Ordinal), "CSV preserves only allowed logins and secure notes");
        var restricted = await Export(VaultExportFormat.AccountRestrictedJson);
        var encrypted = JsonNode.Parse(restricted)!;
        Check(encrypted["encrypted"]!.GetValue<bool>() && !restricted.Contains("fixture org password", StringComparison.Ordinal)
            && BitwardenCrypto.DecryptText(encrypted["collections"]![0]!["name"]!.ToString(), server.OrganizationKey) == "Engineering",
            "Organization-bound export preserves encrypted organization data");
        Check(await session.ImportOrganizationBackupAsync(Encoding.UTF8.GetBytes(restricted), VaultImportFormat.BitwardenJson, null,
            server.Organization, server.Collection, token) == 1, "Organization-bound export can be restored into the same organization");
        var otherOwner = json["items"]![0]!["organizationId"]!.ToString();
        var replaced = restricted.Replace(otherOwner, Guid.NewGuid().ToString(), StringComparison.Ordinal);
        var priorWrites = server.Writes;
        await RejectAsync(() => session.ImportOrganizationBackupAsync(Encoding.UTF8.GetBytes(replaced), VaultImportFormat.BitwardenJson, null,
            server.Organization, server.Collection, token));
        Check(server.Writes == priorWrites, "A mismatched source organization never uploads");

        var protectedExport = await Export(VaultExportFormat.PasswordProtectedJson);
        Check(!protectedExport.Contains("fixture org password", StringComparison.Ordinal)
            && await session.ImportOrganizationBackupAsync(Encoding.UTF8.GetBytes(protectedExport), VaultImportFormat.BitwardenJson,
                backup, server.Organization, server.Collection, token) == 1, "Password-protected export is encrypted and restorable");
        Check(await session.ImportOrganizationBackupAsync(Encoding.UTF8.GetBytes(csv), VaultImportFormat.BitwardenCsv,
                null, server.Organization, server.Collection, token) == 1
            && BitwardenCrypto.DecryptText(server.LastWrite!["collections"]![1]!["name"]!.ToString(), server.OrganizationKey) == "Engineering/Engineering",
            "CSV restores collection names under the destination");
        server.ManageCollection(false);
        await RejectAsync(() => Export(VaultExportFormat.Json));
        Check(!session.ReadItems().Collections.Single(row => row.Id == server.Collection).CanExport,
            "Permission loss is refreshed before preparing output");
        Console.WriteLine("PASS: managed organization export scope, password verification, fresh permissions, CSV and JSON restore, and organization-key binding.");
    }
}
