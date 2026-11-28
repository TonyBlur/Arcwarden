using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class VaultIncrementalSyncChecks
{
    internal static async Task RunAsync()
    {
        const string email = "incremental@example.invalid";
        const string password = "Synthetic incremental master password!";
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var cancellation = timeout.Token;
        var user = Guid.NewGuid();
        var existing = Guid.NewGuid();
        var added = Guid.NewGuid();
        var duplicate = Guid.NewGuid();
        var revision = DateTimeOffset.UtcNow.AddDays(-1);
        var key = RandomNumberGenerator.GetBytes(64);
        var kdf = new KdfParameters(0, 6000, 0, 0, email);
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        var master = await BitwardenCrypto.DeriveMasterKeyAsync(passwordBytes, kdf);
        try
        {
            var account = new AccountProfile(Guid.NewGuid(), email, AccountServer.SelfHosted, "https://incremental.invalid");
            var wrapped = BitwardenCrypto.EncryptMessage(key, master);
            JsonObject Cipher(Guid id, string name, DateTimeOffset updated, int reprompt = 0) => new()
            {
                ["object"] = "cipherDetails", ["id"] = id, ["type"] = 1, ["revisionDate"] = updated,
                ["name"] = Encrypt(name), ["organizationId"] = null, ["reprompt"] = reprompt,
                ["login"] = new JsonObject { ["password"] = Encrypt("synthetic incremental secret") },
            };
            string Encrypt(string value) => BitwardenCrypto.EncryptMessage(Encoding.UTF8.GetBytes(value), key);

            var first = Cipher(existing, "Old title", revision, reprompt: 1);
            var original = new JsonArray(first, Cipher(duplicate, "Invalid one", revision), Cipher(duplicate, "Invalid two", revision));
            var full = new JsonObject
            {
                ["profile"] = new JsonObject { ["id"] = user, ["email"] = email, ["key"] = wrapped },
                ["ciphers"] = original,
            };
            using var handler = new FixtureHandler();
            using var http = new HttpClient(handler);
            var client = new BitwardenClient(http);
            using var session = new VaultSession(client, account, "fixture-token", "fixture-refresh-token",
                new VaultSnapshot(user, JsonSerializer.SerializeToElement(full)), key.ToArray(), wrapped, kdf);
            var syncTime = session.LastSynced;
            var originalRevision = session.Revision;
            using var grant = await session.AuthorizeItemsAsync([existing], password, cancellation)
                ?? throw new InvalidOperationException("The synthetic key must authorize item access.");
            var changed = Cipher(existing, "New title", revision.AddHours(1), reprompt: 1);
            var newCipher = Cipher(added, "Introduced title", revision.AddHours(1));
            handler.Responses.Add(existing, changed);
            handler.Responses.Add(added, newCipher);

            Check(await session.TrySyncPersonalCiphersAsync([existing, added], cancellation)
                && session.Revision == originalRevision + 1 && session.LastSynced == syncTime,
                "A batch of personal changes advances the vault once and preserves the full-sync schedule.");
            var items = session.ReadItems();
            Check(items.Unavailable == 2 && items.Items.Select(item => item.Name).SequenceEqual(["Introduced title", "New title"])
                && session.ReadPassword(existing) is null && session.ReadPassword(added) == "synthetic incremental secret",
                "List, lookup, and item authorization follow the same merged records.");
            using (var replacement = await session.AuthorizeItemsAsync([existing], password, cancellation))
            {
                grant.Dispose();
                Check(replacement is not null && session.ReadPassword(existing) is not null,
                    "Disposing an old lease must leave a fresh authorization active.");
            }
            Check(handler.Requests == 2, "The accepted batch makes one authorized details request per distinct ID.");

            var saved = session.EncodeCache();
            using var cacheStream = new MemoryStream();
            await saved.WriteAsync(cacheStream, cancellation);
            var encoded = cacheStream.ToArray();
            Check(saved.Size == encoded.LongLength, "The cache size estimate must match its on-disk encoding.");
            using var reopened = await VaultSession.DecodeCacheAsync(client, account, password, encoded, cancellation);
            Check(reopened is { IsOffline: true } && reopened.LastSynced == syncTime
                && reopened.ReadItems().Unavailable == 2
                && reopened.ReadItems().Items.Select(item => item.Name).SequenceEqual(["Introduced title", "New title"])
                && !Encoding.UTF8.GetString(encoded).Contains("Introduced title", StringComparison.Ordinal),
                "The latest merged records and original validation state survive an encrypted offline restore.");

            using (var output = new MemoryStream())
            {
                await session.ExportVaultAsync(VaultExportFormat.Json, null, output, cancellation);
                var export = Encoding.UTF8.GetString(output.ToArray());
                Check(export.Contains("Introduced title", StringComparison.Ordinal)
                    && export.Contains("New title", StringComparison.Ordinal)
                    && !export.Contains("Old title", StringComparison.Ordinal), "Personal exports contain the merged records.");
            }

            handler.Responses[existing] = first;
            Check(await session.TrySyncPersonalCiphersAsync([existing], cancellation) && session.Revision == originalRevision + 1,
                "An older response cannot replace a newer record.");
            handler.Responses[existing] = Cipher(existing, "Uncommitted", revision.AddHours(2));
            handler.Responses[added] = Cipher(Guid.NewGuid(), "Wrong ID", revision.AddHours(2));
            Check(!await session.TrySyncPersonalCiphersAsync([existing, added], cancellation)
                && session.Revision == originalRevision + 1 && session.ReadItems().Items.Any(item => item.Name == "New title"),
                "An invalid detail rejects the whole batch and requests a full sync.");
            handler.Responses[added] = newCipher;
            newCipher["organizationId"] = Guid.NewGuid();
            Check(!await session.TrySyncPersonalCiphersAsync([added], cancellation)
                && !await session.TrySyncPersonalCiphersAsync([duplicate], cancellation)
                && session.Revision == originalRevision + 1, "Ownership changes and ambiguous IDs require a full sync.");
            newCipher["organizationId"] = null;
            handler.Responses.Remove(added);
            Check(!await session.TrySyncPersonalCiphersAsync([added], cancellation) && !session.IsOffline,
                "A missing details endpoint requests fallback without marking the session offline.");
            Check(!await session.TrySyncPersonalCiphersAsync([existing, existing], cancellation),
                "A caller cannot request the same ID twice in a batch.");

            handler.Block = true;
            var delayed = session.TrySyncPersonalCiphersAsync([existing], cancellation);
            await handler.Started.Task.WaitAsync(cancellation);
            session.Lock();
            Check(session.Unlock(key), "The synthetic vault can be unlocked after the request starts.");
            var reopenedRevision = session.Revision;
            handler.Release.TrySetResult();
            Check(!await delayed && session.Revision == reopenedRevision && session.IsUnlocked,
                "Changes fetched before lock cannot publish into the reopened vault session.");
            handler.Block = false;
            handler.Responses[existing] = first;
            handler.RotateToken = true;
            Check(await session.TrySyncPersonalCiphersAsync([existing], cancellation)
                && session.Revision == reopenedRevision + 1 && handler.Refreshes == 1
                && session.ReadItems().Items.Any(item => item.Name == "New title"),
                "An older response is ignored while a rotated refresh token still triggers a cache write.");
            handler.Full = full;
            await session.SyncAsync(cancellation);
            Check(session.ReadItems().Items.Select(item => item.Name).SequenceEqual(["Old title"]),
                "A later full sync replaces the incremental index.");

            var untouchedId = Guid.NewGuid();
            var invalidId = Guid.NewGuid();
            var invalid = Cipher(invalidId, "Invalid username", revision);
            invalid["login"]!["username"] = "not ciphertext";
            full["ciphers"] = new JsonArray(first.DeepClone(), Cipher(untouchedId, "Unchanged", revision), invalid);
            await session.SyncAsync(cancellation);
            var firstView = session.ReadItemsForDisplay();
            Check(firstView.Unavailable == 1 && firstView.Items.Count == 2 && ReferenceEquals(firstView, session.ReadItemsForDisplay()),
                "An unchanged display revision retains its list and unavailable count.");
            var untouched = firstView.Items.Single(item => item.Id == untouchedId);

            handler.Responses[existing] = Cipher(existing, "Unchanged", revision.AddHours(4));
            handler.Responses[invalidId] = Cipher(invalidId, "Repaired", revision.AddHours(4));
            Check(await session.TrySyncPersonalCiphersAsync([existing, invalidId], cancellation), "The corrected fixture batch applies.");
            var updatedView = session.ReadItemsForDisplay();
            var fresh = session.ReadItems();
            Check(ReferenceEquals(untouched, updatedView.Items.Single(item => item.Id == untouchedId))
                && updatedView.Unavailable == 0 && updatedView.Unavailable == fresh.Unavailable
                && updatedView.Items.Select(item => item.Id).SequenceEqual(fresh.Items.Select(item => item.Id))
                && updatedView.Items.All(item => !item.RequiresMasterPassword),
                "Only affected summaries change, with correct order, permissions and unavailable count.");

            handler.Responses[existing] = Cipher(existing, "First missed revision", revision.AddHours(5));
            Check(await session.TrySyncPersonalCiphersAsync([existing], cancellation), "The first unseen update succeeds.");
            handler.Responses[invalidId] = Cipher(invalidId, "Second missed revision", revision.AddHours(5));
            Check(await session.TrySyncPersonalCiphersAsync([invalidId], cancellation), "The second unseen update succeeds.");
            Check(session.ReadItemsForDisplay().Items.Any(item => item.Name == "First missed revision"),
                "A display reader that skips a revision includes all updates through the current revision.");

            var oldFolder = Guid.NewGuid();
            var newFolder = Guid.NewGuid();
            JsonObject Folder(Guid id, string title, DateTimeOffset updated) =>
                new() { ["id"] = id, ["name"] = Encrypt(title), ["revisionDate"] = updated, ["object"] = "folder" };

            full["folders"] = new JsonArray(Folder(oldFolder, "Previous folder", revision));
            full["ciphers"] = new JsonArray(first.DeepClone(), Cipher(untouchedId, "Unchanged", revision), Cipher(invalidId, "Repaired", revision));
            await session.SyncAsync(cancellation);
            var beforeFolderView = session.ReadItemsForDisplay();
            var beforeFolderRevision = session.Revision;
            var beforeFolderSync = session.LastSynced;
            handler.Folders[oldFolder] = Folder(oldFolder, "Renamed folder", revision.AddHours(1));
            Check(await session.TrySyncPersonalChangesAsync(new([], [oldFolder]), cancellation),
                "An authenticated folder rename applies independently.");
            var renamedView = session.ReadItemsForDisplay();
            Check(renamedView.Folders.Single() == new VaultFolder(oldFolder, "Renamed folder")
                && ReferenceEquals(renamedView.Items, beforeFolderView.Items)
                && session.Revision == beforeFolderRevision + 1 && session.LastSynced == beforeFolderSync,
                "Folder-only updates refresh the sidebar and keep all existing display rows.");

            // A bad cipher must not expose part of an otherwise valid folder batch.
            var moving = Cipher(existing, "Moved into new folder", revision.AddHours(2));
            moving["folderId"] = newFolder;
            handler.Folders[newFolder] = Folder(newFolder, "Created folder", revision.AddHours(2));
            handler.Responses[existing] = Cipher(Guid.NewGuid(), "Wrong cipher", revision.AddHours(2));
            Check(!await session.TrySyncPersonalChangesAsync(new([existing], [newFolder]), cancellation)
                && session.ReadFolders().Count == 1, "Mixed batches fail atomically.");

            handler.Responses[existing] = moving;
            Check(await session.TrySyncPersonalChangesAsync(new([existing], [newFolder]), cancellation)
                && session.ReadItemsForDisplay().Items.Single(item => item.Id == existing).FolderId == newFolder
                && session.ReadFolders().Any(folder => folder.Id == newFolder),
                "An item can refer to a folder created within the same batch.");
            handler.Folders[oldFolder] = Folder(oldFolder, "Outdated folder", revision);
            Check(await session.TrySyncPersonalChangesAsync(new([], [oldFolder]), cancellation)
                && session.ReadFolders().Single(folder => folder.Id == oldFolder).Name == "Renamed folder",
                "A stale folder response cannot replace a newer record.");
            handler.Folders[oldFolder] = Folder(oldFolder, "Ambiguous rename", revision.AddHours(1));
            Check(!await session.TrySyncPersonalChangesAsync(new([], [oldFolder]), cancellation),
                "Conflicting folder names with the same revision require a full refresh.");

            handler.Folders[oldFolder]["name"] = "invalid encrypted name";
            Check(!await session.TrySyncPersonalChangesAsync(new([], [oldFolder]), cancellation)
                && session.ReadFolders().Single(folder => folder.Id == oldFolder).Name == "Renamed folder",
                "An unauthenticated folder name cannot enter the vault snapshot.");
            handler.Folders.Remove(oldFolder);
            Check(!await session.TrySyncPersonalChangesAsync(new([], [oldFolder]), cancellation) && !session.IsOffline,
                "A missing folder endpoint asks the caller to sync without marking the vault offline.");

            using (var output = new MemoryStream())
            {
                await session.ExportVaultAsync(VaultExportFormat.Json, null, output, cancellation);
                using var exported = JsonDocument.Parse(output.ToArray());
                Check(exported.RootElement.Array("folders").Select(folder => folder.Text("name")).Order()
                    .SequenceEqual(["Created folder", "Renamed folder"]), "Exports contain both up-to-date folders.");
            }

            using (var output = new MemoryStream())
            {
                await session.EncodeCache().WriteAsync(output, cancellation);
                using var local = await VaultSession.DecodeCacheAsync(client, account, password, output.ToArray(), cancellation);
                Check(local is { IsOffline: true } && local.ReadFolders().Select(folder => folder.Name)
                    .SequenceEqual(session.ReadFolders().Select(folder => folder.Name)),
                    "Encrypted offline restart preserves the latest created and renamed folders.");
            }

            full["folders"] = new JsonArray();
            await session.SyncAsync(cancellation);
            Check(session.ReadFolders().Count == 0, "Full synchronization replaces previously merged folders.");

            handler.FailRequests = true;
            try
            {
                await session.SyncAsync(cancellation);
                throw new InvalidOperationException("The synthetic offline sync should fail.");
            }
            catch (HttpRequestException) { }
            var offlineView = session.ReadItemsForDisplay();
            Check(offlineView.Items.Count == 3 && offlineView.Items.All(item => !item.CanModify && !item.Editable),
                "The cached display cannot preserve write permissions after the session goes offline.");
            session.Lock();
            Check(session.ReadItemsForDisplay().Items.Count == 0, "Lock drops the display list.");
            Check(session.Unlock(key) && !ReferenceEquals(offlineView, session.ReadItemsForDisplay()),
                "A reopened vault creates its display from the currently encrypted records.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(key);
        }
        Console.WriteLine("PASS: authenticated item and folder batches, stale and invalid responses, atomic mixed updates, encrypted offline restore, exports, display row reuse, and lock/full-sync races.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class FixtureHandler : HttpMessageHandler
    {
        internal Dictionary<Guid, JsonObject> Responses { get; } = [];
        internal Dictionary<Guid, JsonObject> Folders { get; } = [];
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Requests;
        internal bool Block;
        internal bool RotateToken;
        internal bool FailRequests;
        internal int Refreshes;
        internal JsonObject? Full;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (FailRequests) throw new HttpRequestException("Synthetic offline network");
            var uri = request.RequestUri!;
            Check(uri.Host == "incremental.invalid", "Requests stay on the configured profile origin.");
            if (uri.AbsolutePath == "/identity/connect/token" && request.Method == HttpMethod.Post && RotateToken)
            {
                Refreshes++;
                return Json(new() { ["access_token"] = "rotated-access", ["refresh_token"] = "rotated-refresh" });
            }
            if (RotateToken && request.Headers.Authorization?.Parameter == "fixture-token") return new(HttpStatusCode.Unauthorized);
            Check(request.Method == HttpMethod.Get && request.Headers.Authorization?.Parameter == (RotateToken ? "rotated-access" : "fixture-token"),
                "The API request is scoped to the authenticated profile.");
            if (uri.AbsolutePath == "/api/sync" && Full is not null) return Json(Full);
            var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var folders = segments is ["api", "folders", _];
            Check((folders || segments is ["api", "ciphers", _, "details"]) && uri.Query.Length == 0,
                "Batch reads use the authorized item and folder details endpoints.");
            Requests++;
            if (Block)
            {
                Started.TrySetResult();
                await Release.Task.WaitAsync(cancellationToken);
            }
            return (folders ? Folders : Responses).TryGetValue(Guid.Parse(segments[2]), out var item) ? Json(item) : new(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(JsonObject item) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(item.ToJsonString(), Encoding.UTF8, "application/json"),
        };
    }
}
