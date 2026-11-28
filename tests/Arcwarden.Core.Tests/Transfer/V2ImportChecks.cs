using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifyImportsAsync(VaultSession session, V2Server server, Guid originalLogin,
        JsonObject clear, JsonObject restricted, JsonObject passwordProtected, string password, string csv, string masterPassword)
    {
        var cancellation = CancellationToken.None;
        var originalItems = clear["items"]!.AsArray().OfType<JsonObject>().ToArray();
        var originalIds = originalItems.Select(item => Guid.Parse(item["id"]!.ToString())).ToHashSet();
        var originalKeys = restricted["items"]!.AsArray().OfType<JsonObject>()
            .Select(item => item["key"]?.GetValue<string>()).Where(value => value is not null).ToHashSet(StringComparer.Ordinal);
        var initialRequests = server.ImportRequests;
        var batches = new JsonArray();
        Task<int> Import(JsonObject document, string? backup = null) =>
            session.ImportBackupAsync(Encoding.UTF8.GetBytes(document.ToJsonString()), VaultImportFormat.BitwardenJson, backup, cancellation);

        Assert(session.CanImportPersonalVault, "A signed-in V2 personal vault supports import");
        await ExpectInput(() => Import(passwordProtected));
        await ExpectCryptoFailure(() => Import(passwordProtected, "an incorrect backup password"));
        var tampered = restricted.DeepClone().AsObject();
        var blob = tampered["items"]!.AsArray().OfType<JsonObject>().First(item => item["data"] is not null);
        var envelope = JsonNode.Parse(blob["data"]!.GetValue<string>())!.AsObject();
        var encrypted = envelope["envelope"]!.GetValue<string>();
        envelope["envelope"] = encrypted[0] == 'A' ? "B" + encrypted[1..] : "A" + encrypted[1..];
        blob["data"] = envelope.ToJsonString();
        await ExpectCryptoFailure(() => Import(tampered));
        Assert(server.ImportRequests == initialRequests, "Bad passwords and tampered backups never submit a partial batch");

        var allNewKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (document, backup) in new (JsonObject, string?)[] { (clear, null), (restricted, null), (passwordProtected, password) })
        {
            var imported = await Import(document, backup);
            Assert(imported == originalItems.Length, "Each JSON form imports all eight personal types and mixed legacy records");
            var posted = server.LastImport!.ToJsonString();
            Assert(!posted.Contains("updated fixture password", StringComparison.Ordinal)
                && !posted.Contains("Synthetic export folder", StringComparison.Ordinal)
                && !posted.Contains("Fixture Relying Party", StringComparison.Ordinal),
                "The batch request contains neither plaintext credentials nor folder and passkey names");
            Assert(server.LastImport["ciphers"]!.AsArray().OfType<JsonObject>().All(item =>
                item["encryptedByKeyId"]!.GetValue<string>() == V2Server.KeyId && item["encryptedFor"]!.ToString() == session.UserId.ToString()
                && item["name"] is null && item["login"] is null && item["id"] is null && item["folderId"] is null
                && item["key"]!.GetValue<string>() is { } key && !originalKeys.Contains(key) && allNewKeys.Add(key)),
                "Every submitted record has its own fresh key, correct account binding and no source identity");

            await session.SyncAsync(cancellation);
            var items = session.ReadItems();
            var newIds = server.LastImportedIds.ToHashSet();
            Assert(!newIds.Overlaps(originalIds), "The server assigns new IDs when restoring a backup");
            var newLogin = items.Items.Single(item => newIds.Contains(item.Id) && item.Name == "Edited V2 login");
            var source = items.Items.Single(item => item.Id == originalLogin);
            Assert(newLogin.FolderId is { } newFolder && newFolder != source.FolderId
                && items.Folders.Single(folder => folder.Id == newFolder).Name == "Synthetic export folder"
                && newLogin.IsArchived && newLogin.Favorite,
                "The restored copy retains archive and favorite flags and points to the imported folder ID");
            var draft = session.ReadEditDraft(newLogin.Id)!;
            Assert(draft.Fields["password"] == "updated fixture password" && draft.Passkeys!.Count == 1
                && draft.Websites!.Single().Address == "https://updated.invalid"
                && session.ReadPasswordHistory(newLogin.Id).First().Password == "synthetic-not-a-secret"
                && session.ReadAttachments(newLogin.Id).Count == 0,
                "Restored login has its URL, password history and passkey, and no attachment entries");
            var unverified = items.Items.Single(item => newIds.Contains(item.Id) && item.Name == "Mismatched legacy URL");
            Assert(unverified.Website is null && session.ReadEditDraft(unverified.Id)!.Websites!.All(website => website.Address.Length == 0),
                "A legacy URL with a mismatched checksum stays excluded");

            batches.Add((JsonNode)new JsonArray(server.LastImportedIds.Select(id => server.Cipher(id).DeepClone()).ToArray()));
        }
        if (Environment.GetEnvironmentVariable("ARCWARDEN_V2_IMPORT_FIXTURE") is { Length: > 0 } output)
            await File.WriteAllTextAsync(output, new JsonObject { ["source"] = clear.DeepClone(), ["batches"] = batches }.ToJsonString(), cancellation);

        var expectedCsvItems = originalItems.Count(item => item["type"]!.GetValue<int>() is 1 or 2);
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(csv), VaultImportFormat.BitwardenCsv, null, cancellation) == expectedCsvItems,
            "Bitwarden CSV restores its login and note rows");
        await session.SyncAsync(cancellation);
        Assert(session.ReadItems().Items.Any(item => server.LastImportedIds.Contains(item.Id) && item.Name == "Edited V2 login"
            && item.IsArchived && item.FolderId is not null), "CSV import keeps the archived login and its folder");
        var browserCsv = "name,url,username,password\nBrowser fixture,https://browser-fixture.invalid,browser-user,browser-pass\n";
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(browserCsv), VaultImportFormat.BrowserCsv, null, cancellation) == 1,
            "Existing browser CSV parser also reaches V2 import");
        await session.SyncAsync(cancellation);
        Assert(session.ReadPassword(server.LastImportedIds.Single()) == "browser-pass", "Browser CSV reaches synchronized V2 content");

        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(ProtonPassImportChecks.Export),
            VaultImportFormat.ProtonPassJson, null, cancellation) == 10, "Proton Pass reaches the V2 import endpoint");
        Assert(!server.LastImport!.ToJsonString().Contains("private recovery", StringComparison.Ordinal),
            "V2 Proton Pass imports also encrypt the request");
        await session.SyncAsync(cancellation);
        var protonLogin = session.ReadItems().Items.Single(item => server.LastImportedIds.Contains(item.Id) && item.Name == "Imported service");
        var protonDraft = session.ReadEditDraft(protonLogin.Id)!;
        Assert(session.ReadPassword(protonLogin.Id) == " secret with spaces " && protonDraft.Websites!.Count == 2
            && protonDraft.CustomFields!.Any(field => field.Name == "Recovery" && field.Value == "private recovery" && field.Type == VaultFieldType.Hidden),
            "V2 sync restores imported passwords, websites and masked extra fields");

        Assert(await session.ImportBackupAsync(OnePasswordImportChecks.ExportBytes(), VaultImportFormat.OnePassword1Pux, null, cancellation) == 10,
            "1Password 8 reaches the V2 endpoint");
        Assert(!server.LastImport!.ToJsonString().Contains("fixture import password", StringComparison.Ordinal),
            "V2 1PUX import encrypts the request before upload");
        await session.SyncAsync(cancellation);
        var onePassword = session.ReadItems().Items.Single(item => server.LastImportedIds.Contains(item.Id) && item.Name == "1Password login fixture");
        using (var access = await session.AuthorizeItemsAsync([onePassword.Id], masterPassword, cancellation))
        {
            Assert(access is not null && onePassword.IsArchived && onePassword.Favorite && onePassword.RequiresMasterPassword
                && session.ReadPassword(onePassword.Id) == " fixture import password "
                && session.ReadPasswordHistory(onePassword.Id).First().Password == "newer fixture password",
                "V2 sync restores archive, favorites, guarded access and password history");
        }

        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DashlaneImportChecks.Credentials), VaultImportFormat.DashlaneCsv, null, cancellation) == 1,
            "Dashlane CSV reaches the V2 importer");
        await session.SyncAsync(cancellation);
        Assert(session.ReadPassword(server.LastImportedIds.Single()) == " dashlane fixture password ",
            "Dashlane credentials retain their exact value after V2 sync");

        foreach (var (content, format, count, title, secret) in new[]
        {
            (EnpassImportChecks.JsonExport, VaultImportFormat.EnpassJson, 3, "Enpass login", " enpass fixture password "),
            (EnpassImportChecks.CsvExport, VaultImportFormat.EnpassCsv, 4, "CSV login", " sample, fixture "),
        })
        {
            Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(content), format, null, cancellation) == count,
                "Enpass creates all items through the V2 import endpoint");
            Assert(!server.LastImport!.ToJsonString().Contains(secret.Trim(), StringComparison.Ordinal),
                "The V2 upload contains encrypted Enpass fields");
            await session.SyncAsync(cancellation);
            var imported = session.ReadItems().Items.Single(item => server.LastImportedIds.Contains(item.Id) && item.Name == title);
            Assert(session.ReadPassword(imported.Id) == secret && session.ReadTotp(imported.Id, DateTimeOffset.UtcNow) is not null,
                "Password whitespace and TOTP survive the V2 Enpass import and sync");
        }

        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(RoboFormImportChecks.Export),
            VaultImportFormat.RoboFormCsv, null, cancellation) == 3, "RoboForm reaches the V2 importer");
        Assert(!server.LastImport!.ToJsonString().Contains("private fixture password", StringComparison.Ordinal),
            "RoboForm V2 uploads use encrypted records");
        await session.SyncAsync(cancellation);
        var roboForm = session.ReadItems().Items.Single(item => server.LastImportedIds.Contains(item.Id) && item.Name == "RoboForm login");
        Assert(session.ReadPassword(roboForm.Id) == " private fixture password "
            && session.ReadTotp(roboForm.Id, DateTimeOffset.UtcNow) is not null
            && roboForm.FolderId is { } roboFormFolder
            && session.ReadFolders().Any(folder => folder.Id == roboFormFolder && folder.Name == "Work/Accounts"),
            "RoboForm credentials, TOTP and their folder survive V2 sync");

        Assert(await session.ImportKeePassDatabaseAsync(KeePassImportChecks.Fixture("synthetic-4-argon2d.kdbx"), null,
            KeePassImportChecks.Fixture("synthetic.keyx"), null, cancellation) == 1,
            "KeePass key-file import reaches the V2 endpoint");
        await session.SyncAsync(cancellation);
        var keePassItem = server.LastImportedIds.Single();
        Assert(session.ReadPassword(keePassItem) == " current fixture credential "
            && session.ReadPasswordHistory(keePassItem).Single().Password == "previous fixture credential"
            && session.ReadTotp(keePassItem, DateTimeOffset.FromUnixTimeSeconds(135)) is { Period: 45 },
            "KeePass passwords, history and TOTP remain usable after V2 sync");

        await session.SaveFolderAsync(Guid.Empty, "Synthetic import destination", cancellation);
        await session.SyncAsync(cancellation);
        var destination = session.ReadFolders().Single(folder => folder.Name == "Synthetic import destination").Id;
        var previousFolders = server.Folders.Count;
        var previousRequests = server.ImportRequests;
        var withDestination = clear.DeepClone().AsObject();
        var first = withDestination["items"]!.AsArray().OfType<JsonObject>().Single(item => item["name"]?.ToString() == "Edited V2 login");
        first["folderId"] = Guid.NewGuid().ToString();
        var nestedSource = withDestination["items"]!.AsArray().OfType<JsonObject>().First(item => item != first);
        nestedSource["folderId"] = withDestination["folders"]![0]!["id"]!.ToString();

        Task<int> ImportInto(Guid folder) => session.ImportBackupAsync(Encoding.UTF8.GetBytes(withDestination.ToJsonString()),
            VaultImportFormat.BitwardenJson, null, folder, cancellation);

        await ExpectInput(() => ImportInto(Guid.NewGuid()));
        Assert(server.ImportRequests == previousRequests, "A missing destination is rejected before upload");
        Assert(await ImportInto(destination) == originalItems.Length && server.Folders.Count == previousFolders + 1,
            "An existing destination is reused and only the imported folder is created");
        Assert(server.LastImport!["folders"]![0]!["id"]!.ToString() == destination.ToString()
            && !server.LastImport.ToJsonString().Contains("Synthetic import destination", StringComparison.Ordinal),
            "The first folder row carries the existing ID and encrypted name");
        await session.SyncAsync(cancellation);
        var placed = session.ReadItems();
        var placedImports = placed.Items.Where(item => server.LastImportedIds.Contains(item.Id)).ToArray();
        Assert(placedImports.Single(item => item.Name == "Edited V2 login").FolderId == destination
            && placedImports.Any(item => placed.Folders.Any(folder => folder.Id == item.FolderId
                && folder.Name == "Synthetic import destination/Synthetic export folder")),
            "Items with an unknown source folder go to the existing target while source folders are nested");

        var (folderSyncEntered, releaseFolderSync) = server.PauseNextSync();
        var folderSync = session.SyncAsync(cancellation);
        await folderSyncEntered.WaitAsync(TimeSpan.FromSeconds(5), cancellation);
        var requestsBeforeRename = server.ImportRequests;
        Task<int> beforeRename;
        try
        {
            beforeRename = ImportInto(destination);
            Assert(!beforeRename.IsCompleted, "Import waits for a pending sync");
            server.Folders.Remove(destination);
        }
        finally { releaseFolderSync(); }
        await folderSync;
        await ExpectInput(() => beforeRename);
        Assert(server.ImportRequests == requestsBeforeRename, "Destination deletion during sync cancels the queued import");

        var organization = Guid.NewGuid().ToString();
        server.OrganizationFixtures.Add((JsonNode)new JsonObject
        {
            ["id"] = organization, ["enabled"] = true, ["status"] = 2, ["type"] = 2, ["usePolicies"] = true,
        });
        server.PolicyFixtures.Add((JsonNode)new JsonObject
        {
            ["organizationId"] = organization, ["enabled"] = true, ["type"] = 15, ["data"] = new JsonArray(JsonValue.Create(3)),
        });
        await session.SyncAsync(cancellation);
        var reordered = clear.DeepClone().AsObject();
        var sorted = reordered["items"]!.AsArray().OrderByDescending(item => item!["type"]!.GetValue<int>()).ToArray();
        reordered["items"] = new JsonArray(sorted.Select(item => item!.DeepClone()).ToArray());
        Assert(await Import(reordered) == originalItems.Count(item => item["type"]!.GetValue<int>() != 3)
            && server.LastImport!["ciphers"]!.AsArray().All(item => item!["type"]!.GetValue<int>() != 3),
            "Restricted card items are omitted before building folder indices");
        await session.SyncAsync(cancellation);
        var afterFilter = session.ReadItems();
        var filteredLogin = afterFilter.Items.Single(item => server.LastImportedIds.Contains(item.Id) && item.Name == "Edited V2 login");
        Assert(afterFilter.Folders.Single(folder => folder.Id == filteredLogin.FolderId).Name == "Synthetic export folder",
            "Skipping earlier restricted items keeps the login's imported folder");
        server.PolicyFixtures.Add((JsonNode)new JsonObject
        {
            ["organizationId"] = organization, ["enabled"] = true, ["type"] = 5,
        });
        await session.SyncAsync(cancellation);
        Assert(!session.CanImportPersonalVault, "Organization ownership policy disables personal import");
        var beforeDenied = server.ImportRequests;
        await ExpectInput(() => Import(clear));
        Assert(server.ImportRequests == beforeDenied, "Ownership policy prevents submission");
        server.PolicyFixtures.Clear();
        server.OrganizationFixtures.Clear();
        await session.SyncAsync(cancellation);

        var unlockKey = session.ExportUnlockKey()!;
        try
        {
            var (entered, release) = server.PauseNextSync();
            var sync = session.SyncAsync(cancellation);
            await entered.WaitAsync(TimeSpan.FromSeconds(5), cancellation);
            Task<int> queued;
            try
            {
                queued = Import(clear);
                Assert(!queued.IsCompleted, "The import waits for the in-flight sync");
                session.Lock();
                Assert(session.Unlock(unlockKey), "Fixture can unlock before the queued import resumes");
            }
            finally { release(); }
            await sync;
            await ExpectInput(() => queued);
            Assert(server.ImportRequests == beforeDenied, "An import queued before a lock cannot send after unlocking");
        }
        finally { CryptographicOperations.ZeroMemory(unlockKey); }
        var uncertain = new JsonObject { ["items"] = new JsonArray((JsonNode)new JsonObject
        {
            ["name"] = "Unconfirmed import fixture", ["type"] = 2, ["notes"] = "synthetic note",
        }) };
        server.FailNextImportResponse = true;
        try
        {
            await Import(uncertain);
            throw new InvalidOperationException("An unconfirmed server response must be reported");
        }
        catch (VaultImportUnconfirmedException) { }
        await session.SyncAsync(cancellation);
        Assert(server.ImportRequests == beforeDenied + 1
            && session.ReadItems().Items.Count(item => item.Name == "Unconfirmed import fixture") == 1,
            "A lost response after commit is reported without retrying and creating duplicates");
        Console.WriteLine("PASS: V2 bulk import of plain, password-protected and account-restricted JSON, Bitwarden and browser CSV, policy and lock guards, and an unconfirmed commit.");
    }

    private static async Task ExpectCryptoFailure(Func<Task> action)
    {
        try
        {
            await action();
            throw new InvalidOperationException("Expected invalid backup ciphertext to be rejected");
        }
        catch (CryptographicException) { }
    }
}
