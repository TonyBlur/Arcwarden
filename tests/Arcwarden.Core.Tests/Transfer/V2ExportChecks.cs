using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifyExportsAsync(VaultSession session, V2Server server, Guid login, string masterPassword)
    {
        const string backupPassword = "Synthetic export backup password";
        const string folderName = "Synthetic export folder";
        const string attachmentName = "v2-export-test.txt";
        const string attachmentText = "The synthetic attachment is part of the ZIP backup.";
        var cancellation = CancellationToken.None;
        var directory = Path.Combine(Path.GetTempPath(), "arcwarden-v2-export-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(directory, attachmentName);
        var unavailablePath = Path.Combine(directory, "unavailable-fixture.txt");
        var corruptPath = Path.Combine(directory, "corrupt-fixture.txt");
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

            await File.WriteAllTextAsync(unavailablePath, "An unavailable synthetic attachment.", cancellation);
            await File.WriteAllTextAsync(corruptPath, "A corrupt synthetic attachment.", cancellation);
            await session.AddAttachmentAsync(login, unavailablePath, cancellation);
            await session.SyncAsync(cancellation);
            await session.AddAttachmentAsync(login, corruptPath, cancellation);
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

            var descriptors = session.ReadAttachments(login);
            var unavailableId = descriptors.Single(file => file.Name == Path.GetFileName(unavailablePath)).Id;
            var corruptId = descriptors.Single(file => file.Name == Path.GetFileName(corruptPath)).Id;
            JsonObject recoveredVault;
            server.UnavailableAttachmentDownload = unavailableId;
            server.Uploads[corruptId][17] ^= 0xff;
            try
            {
                try
                {
                    await Export(VaultExportFormat.Zip);
                    throw new InvalidOperationException("The strict export API must fail for an unavailable attachment.");
                }
                catch (HttpRequestException) { }

                using var partial = new MemoryStream();
                Assert(await session.ExportVaultWithSkippedAttachmentsAsync(VaultExportFormat.Zip, null, partial, cancellation) == 2,
                    "The desktop export counts both a missing and a tampered attachment");
                partial.Position = 0;
                using var partialZip = new ZipArchive(partial, ZipArchiveMode.Read);
                using var partialData = new StreamReader(partialZip.GetEntry("data.json")!.Open());
                var paths = partialZip.Entries.Select(entry => entry.FullName).ToArray();
                using var healthyFile = new StreamReader(partialZip.GetEntry("attachments/Edited V2 login/" + attachmentName)!.Open());
                recoveredVault = JsonNode.Parse(await partialData.ReadToEndAsync(cancellation))!.AsObject();
                Assert(JsonNode.DeepEquals(json, recoveredVault)
                    && paths.Length == 3 && !paths.Any(name => name.EndsWith("fixture.txt", StringComparison.Ordinal))
                    && await healthyFile.ReadToEndAsync(cancellation) == attachmentText,
                    "A partial export keeps the exact vault JSON and valid later attachment, without empty or partial entries");
            }
            finally
            {
                server.UnavailableAttachmentDownload = null;
                server.Uploads[corruptId][17] ^= 0xff;
            }

            using (var abort = new CancellationTokenSource())
            using (var target = new MemoryStream())
            {
                server.BeforeAttachmentDownload = abort.Cancel;
                try
                {
                    await session.ExportVaultWithSkippedAttachmentsAsync(VaultExportFormat.Zip, null, target, abort.Token);
                    throw new InvalidOperationException("Cancelled attachment export returned a success result.");
                }
                catch (OperationCanceledException) when (abort.IsCancellationRequested) { }
                finally { server.BeforeAttachmentDownload = null; }
            }

            if (Environment.GetEnvironmentVariable("ARCWARDEN_V2_EXPORT_FIXTURE") is { Length: > 0 } fixture)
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
                using var interrupted = new MemoryStream();
                await ExpectProblem(() => session.ExportVaultWithSkippedAttachmentsAsync(VaultExportFormat.Zip, null, interrupted, cancellation),
                    BitwardenProblem.SessionExpired);
                server.BeforeAttachmentDownload = null;
                session.Lock();
                await ExpectProblem(() => Export(VaultExportFormat.Json), BitwardenProblem.SessionExpired);
                Assert(session.Unlock(key), "The fixture can unlock after the export checks");
            }
            finally { CryptographicOperations.ZeroMemory(key); }
            await VerifyImportsAsync(session, server, login, recoveredVault, restricted, passwordProtected, backupPassword, csv, masterPassword);
        }
        finally
        {
            server.BeforeAttachmentDownload = null;
            File.Delete(path);
            File.Delete(unavailablePath);
            File.Delete(corruptPath);
            Directory.Delete(directory);
        }
        Console.WriteLine("PASS: all five V2 personal export formats, mixed-format records, policies, ZIP attachment authentication, partial exports, and cancellation.");
    }
}
