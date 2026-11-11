using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifyImportsAsync(VaultSession session, V2Server server, Guid originalLogin,
        JsonObject clear, JsonObject restricted, JsonObject passwordProtected, string password, string csv)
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
        if (Environment.GetEnvironmentVariable("BYTEWARDEN_V2_IMPORT_FIXTURE") is { Length: > 0 } output)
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
