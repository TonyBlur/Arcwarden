using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifyExportsAsync(VaultSession session, V2Server server, Guid login, string masterPassword)
    {
        const string backupPassword = "Synthetic export backup password";
        const string folderName = "Synthetic export folder";
        const string attachmentName = "v2-export-test.txt";
        const string attachmentText = "The synthetic attachment is part of the ZIP backup.";
        var cancellation = CancellationToken.None;
        var directory = Path.Combine(Path.GetTempPath(), "bytewarden-v2-export-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(directory, attachmentName);
        Directory.CreateDirectory(directory);

        async Task<byte[]> Export(VaultExportFormat format)
        {
            using var output = new MemoryStream();
            await session.ExportVaultAsync(format, backupPassword, output, cancellation);
            return output.ToArray();
        }

        try
        {
            server.OmitPlaceholderAttachment = true;
            await session.SaveFolderAsync(Guid.Empty, folderName, cancellation);
            await session.SyncAsync(cancellation);
            var folder = session.ReadItems().Folders.Single(item => item.Name == folderName);
            var draft = session.ReadEditDraft(login)!;
            await session.UpdateItemAsync(draft with { FolderId = folder.Id }, cancellation);
            await session.SyncAsync(cancellation);
            await session.ModifyItemAsync(login, VaultMutation.Archive, cancellation);
            var trash = session.ReadItems().Items.Single(item => item.Name == "Cloned V2 login").Id;
            await session.ModifyItemAsync(trash, VaultMutation.Trash, cancellation);
            await session.SyncAsync(cancellation);

            var organization = server.Cipher(login).DeepClone().AsObject();
            var shared = Guid.NewGuid();
            organization["id"] = shared.ToString();
            organization["organizationId"] = Guid.NewGuid();
            server.MigrationItems.Add(organization);
            await session.SyncAsync(cancellation);

            await File.WriteAllTextAsync(path, attachmentText, cancellation);
            await session.AddAttachmentAsync(login, path, cancellation);
            await session.SyncAsync(cancellation);
            Assert(session.CanExportPersonalVault, "V2 export is available for an unlocked personal vault");

            var json = JsonNode.Parse(await Export(VaultExportFormat.Json))!.AsObject();
            var items = json["items"]!.AsArray().OfType<JsonObject>().ToDictionary(item => Guid.Parse(item["id"]!.ToString()));
            Assert(json["encrypted"]!.GetValue<bool>() == false
                && json["folders"]!.AsArray().Single()!["name"]!.GetValue<string>() == folderName
                && items.Values.Select(item => item["type"]!.GetValue<int>()).Distinct().Count() == 8
                && !items.ContainsKey(trash) && !items.ContainsKey(shared)
                && items.Values.All(item => !item.ContainsKey("key") && !item.ContainsKey("data") && !item.ContainsKey("attachments")),
                "Plain export includes all supported personal types and folders while omitting keys, trash, organizations and attachments");
            var loginExport = items[login];
            var loginData = loginExport["login"]!;
            Assert(loginExport["folderId"]!.ToString() == folder.Id.ToString()
                && loginExport["archivedDate"] is not null && loginExport["favorite"]!.GetValue<bool>()
                && loginData["password"]!.GetValue<string>() == "updated fixture password"
                && loginData["fido2Credentials"]![0]!["rpName"]!.GetValue<string>() == "Fixture Relying Party"
                && loginData["fido2Credentials"]![0]!["counter"]!.GetValue<string>().Length > 0
                && loginData["fido2Credentials"]![0]!["discoverable"]!.GetValue<string>() is "true" or "false"
                && loginData["futureBoolean"]!.GetValue<bool>()
                && loginExport["passwordHistory"]![0]!["password"]!.GetValue<string>() == "synthetic-not-a-secret"
                && items.Values.Any(item => item["sshKey"]?["keyFingerprint"]?.GetValue<string>() == "synthetic fingerprint")
                && items.Values.Any(item => item["secureNote"]?["type"]?.GetValue<int>() == 0),
                "JSON preserves the folder, archive, favorites, login fields, history, passkeys, secure-note type and SSH fingerprint");
            var verified = items.Values.Single(item => item["name"]!.GetValue<string>() == "Verified legacy URL");
            var invalid = items.Values.Single(item => item["name"]!.GetValue<string>() == "Mismatched legacy URL");
            Assert(verified["login"]!["uris"]!.AsArray().Count == 1 && invalid["login"]!["uris"]!.AsArray().Count == 0,
                "Clear exports of a mixed V2 vault exclude old URLs without a valid checksum");

            var restrictedText = Encoding.UTF8.GetString(await Export(VaultExportFormat.AccountRestrictedJson));
            var restricted = JsonNode.Parse(restrictedText)!.AsObject();
            var sealedItems = restricted["items"]!.AsArray().OfType<JsonObject>()
                .ToDictionary(item => Guid.Parse(item["id"]!.ToString()));
            Assert(restricted["encrypted"]!.GetValue<bool>() && !restrictedText.Contains("updated fixture password", StringComparison.Ordinal)
                && sealedItems.Keys.ToHashSet().SetEquals(items.Keys)
                && JsonNode.DeepEquals(sealedItems[login]["data"], server.Cipher(login)["data"])
                && JsonNode.DeepEquals(sealedItems[login]["key"], server.Cipher(login)["key"])
                && !sealedItems[login].ContainsKey("name") && !sealedItems[login].ContainsKey("login")
                && sealedItems[Guid.Parse(verified["id"]!.ToString())]["name"] is not null
                && !sealedItems[Guid.Parse(verified["id"]!.ToString())].ContainsKey("data")
                && restricted["folders"]![0]!["name"]!.ToString().StartsWith("7.", StringComparison.Ordinal),
                "Account-restricted output carries only sealed blob content and its item key, with encrypted legacy fields alongside");

            var passwordProtected = JsonNode.Parse(await Export(VaultExportFormat.PasswordProtectedJson))!.AsObject();
            Assert(passwordProtected["encrypted"]!.GetValue<bool>() && passwordProtected["passwordProtected"]!.GetValue<bool>()
                && passwordProtected["data"]!.ToString().StartsWith("2.", StringComparison.Ordinal)
                && !passwordProtected.ToJsonString().Contains("updated fixture password", StringComparison.Ordinal),
                "Password-protected export stays encrypted with an independent backup key");

            var csv = Encoding.UTF8.GetString(await Export(VaultExportFormat.Csv));
            Assert(csv.Contains("reprompt,archivedDate,login_uri", StringComparison.Ordinal)
                && csv.Contains("Edited V2 login", StringComparison.Ordinal)
                && csv.Contains("updated fixture password", StringComparison.Ordinal)
                && csv.Contains(folderName, StringComparison.Ordinal)
                && !csv.Contains("Created V2 type 3", StringComparison.Ordinal), "CSV includes archive and folder metadata and only its supported types");

            using var zip = new ZipArchive(new MemoryStream(await Export(VaultExportFormat.Zip)), ZipArchiveMode.Read);
            using var dataReader = new StreamReader(zip.GetEntry("data.json")!.Open());
            using var fileReader = new StreamReader(zip.GetEntry("attachments/Edited V2 login/" + attachmentName)!.Open());
            Assert(JsonNode.DeepEquals(json, JsonNode.Parse(await dataReader.ReadToEndAsync(cancellation)))
                && await fileReader.ReadToEndAsync(cancellation) == attachmentText,
                "ZIP includes the same personal items and the authenticated attachment bytes");

            if (Environment.GetEnvironmentVariable("BYTEWARDEN_V2_EXPORT_FIXTURE") is { Length: > 0 } fixture)
            {
                await File.WriteAllTextAsync(fixture, new JsonObject
                {
                    ["json"] = json, ["restricted"] = restricted, ["passwordProtected"] = passwordProtected,
                    ["sources"] = new JsonArray(items.Keys.Select(id => server.Cipher(id).DeepClone()).ToArray()),
                }.ToJsonString(), cancellation);
            }

            var orgId = Guid.NewGuid().ToString();
            server.OrganizationFixtures.Add((JsonNode)new JsonObject
            {
                ["id"] = orgId, ["enabled"] = true, ["status"] = 2, ["type"] = 2, ["usePolicies"] = true,
            });
            server.PolicyFixtures.Add((JsonNode)new JsonObject
            {
                ["organizationId"] = orgId, ["enabled"] = true, ["type"] = 15, ["data"] = new JsonArray(JsonValue.Create(3)),
            });
            await session.SyncAsync(cancellation);
            Assert(JsonNode.Parse(await Export(VaultExportFormat.Json))!["items"]!.AsArray()
                .All(item => item!["type"]!.GetValue<int>() != 3),
                "Restricted types are omitted from a personal export");
            server.PolicyFixtures.Add((JsonNode)new JsonObject
            {
                ["organizationId"] = orgId, ["enabled"] = true, ["type"] = 10,
            });
            await session.SyncAsync(cancellation);
            Assert(!session.CanExportPersonalVault, "Organization policy disables the export controls");
            foreach (var format in Enum.GetValues<VaultExportFormat>())
                await ExpectInput(() => Export(format));
            server.OrganizationFixtures[0]!["type"] = 1;
            await session.SyncAsync(cancellation);
            Assert(session.CanExportPersonalVault && JsonNode.Parse(await Export(VaultExportFormat.Json))!["items"]!.AsArray()
                .Any(item => item!["type"]!.GetValue<int>() == 3),
                "Organization admins retain their export permission");
            server.PolicyFixtures.Clear();
            server.OrganizationFixtures.Clear();
            await session.SyncAsync(cancellation);

            var key = session.ExportUnlockKey()!;
            try
            {
                server.BeforeAttachmentDownload = () =>
                {
                    session.Lock();
                    Assert(session.Unlock(key), "The fixture can unlock during a ZIP download");
                };
                await ExpectProblem(() => Export(VaultExportFormat.Zip), BitwardenProblem.SessionExpired);
                server.BeforeAttachmentDownload = null;
                session.Lock();
                await ExpectProblem(() => Export(VaultExportFormat.Json), BitwardenProblem.SessionExpired);
                Assert(session.Unlock(key), "The fixture can unlock after the export checks");
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            await VerifyImportsAsync(session, server, login, json, restricted, passwordProtected, backupPassword, csv, masterPassword);
        }
        finally
        {
            server.BeforeAttachmentDownload = null;
            File.Delete(path);
            Directory.Delete(directory);
        }
        Console.WriteLine("PASS: all five V2 personal export formats, mixed-format records, policies, ZIP attachment bytes, and lock cancellation.");
    }
}
