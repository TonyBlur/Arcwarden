using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    public static async Task RunAsync()
    {
        using var unlock = Fixture("v2-master-unlock");
        using var state = Fixture("v2-account-state");
        using var blob = Fixture("v2-cipher-blobs");
        using var server = new V2Server(unlock.RootElement, state.RootElement, blob.RootElement);
        using var http = new HttpClient(server);
        var client = new BitwardenClient(http);
        var account = new AccountProfile(Guid.NewGuid(), V2Server.Email, AccountServer.SelfHosted, "https://v2-sign-in.invalid");
        var password = unlock.RootElement.Text("password")!;
        var firstSync = server.PauseNextSync();
        var login = client.SignInAsync(account, password, Guid.NewGuid(), null, CancellationToken.None);
        try
        {
            await firstSync.Entered.WaitAsync(TimeSpan.FromSeconds(5));
            await server.FirstKeyRequest.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert(!login.IsCompleted, "Login must await both the initial snapshot and the account keys");
        }
        finally { firstSync.Release(); }
        using var session = await login;
        Assert(session.AccountSecurityVersion == 2 && !session.CanWriteLegacyActions && session.CanWriteFolders && !session.IsOffline,
            "Authenticated V2 account exposes encrypted folder operations");
        Assert(server.KeyRequests == 1 && session.ReadItems().Items.Count == 10, "Signed account state and SDK cipher sync");
        var listed = session.ReadItems();
        var item = listed.Items.Single(item => item.Name == "V2 fixture login");
        Assert(item.CanLoadWebsiteIcon
            && listed.Items.Single(item => item.Name == "Verified legacy URL").CanLoadWebsiteIcon
            && !listed.Items.Single(item => item.Name == "Mismatched legacy URL").CanLoadWebsiteIcon,
            "Only authenticated URI bindings permit a V2 icon request");
        Assert(session.ReadPassword(item.Id) == "synthetic-not-a-secret" && item.Editable && item.CanModify && item.CanEditAttachments
            && session.CanCreatePersonalBlobItems, "V2 account exposes supported personal item operations");
        Assert(await session.VerifyMasterPasswordAsync(password, CancellationToken.None)
            && !await session.VerifyMasterPasswordAsync(password + "wrong", CancellationToken.None), "V2 password re-prompt");
        var words = AccountFingerprintChecks.Words;
        var fingerprint = session.ReadAccountFingerprint(words);
        Assert(fingerprint?.Split('-').Length == 5, "Authenticated V2 key state provides an account fingerprint");
        var raw = session.ExportUnlockKey()!;
        var wrong = raw.ToArray();
        wrong[^2] ^= 1;
        session.Lock();
        Assert(session.ReadAccountFingerprint(words) is null, "Locked V2 accounts do not expose a fingerprint");
        Assert(!session.Unlock(wrong) && session.Unlock(raw) && session.ReadItems().Items.Count == 10,
            "Memory protection preserves the encoded key and rejects another key");
        CryptographicOperations.ZeroMemory(raw);
        CryptographicOperations.ZeroMemory(wrong);

        using var buffer = new MemoryStream();
        await session.EncodeCache().WriteAsync(buffer, CancellationToken.None);
        var image = buffer.ToArray();
        Assert(!Encoding.UTF8.GetString(image).Contains("synthetic-not-a-secret", StringComparison.Ordinal),
            "Offline image carries no plaintext vault password");
        var remembered = account with { MinimumSecurityVersion = session.AccountSecurityVersion };
        using var restored = await VaultSession.DecodeCacheAsync(client, remembered, password, image, CancellationToken.None);
        Assert(restored is { IsOffline: true, AccountSecurityVersion: 2 } && restored.ReadPassword(item.Id) == "synthetic-not-a-secret",
            "Offline restart re-verifies signed V2 account state");
        Assert(restored!.ReadAccountFingerprint(words) == fingerprint && server.KeyRequests == 1,
            "The V2 fingerprint is stable after offline restart and requires no key fetch");
        Assert((await restored.ListSendsAsync(CancellationToken.None)).Length == 0, "Older caches without Sends still open offline.");
        restored.Lock();
        Assert(!await restored.UnlockWithMasterPasswordAsync("Wrong fixture password", CancellationToken.None)
            && await restored.UnlockWithMasterPasswordAsync(password, CancellationToken.None)
            && restored.ReadPassword(item.Id) == "synthetic-not-a-secret",
            "The password can re-open the authenticated V2 session in memory");
        await restored.SyncAsync(CancellationToken.None);
        Assert(!restored.IsOffline && server.KeyRequests == 2, "Reconnecting re-reads account keys");

        await VerifyWritesAsync(restored, server, item, Convert.FromBase64String(blob.RootElement.Text("userKey")!));
        await VerifyItemSendsAsync(restored, server, item.Id);
        await VerifySendPoliciesAsync(restored, server, item.Id);
        await VerifySessionPoliciesAsync(restored, server, client, password);
        await VerifyGeneratorPoliciesAsync(restored, server, client, password);
        await VerifyManagementAsync(restored, server, item.Id);
        await VerifyExportsAsync(restored, server, item.Id, password);
        await VerifyMigrationsAsync(restored, server);
        await VerifySendsAsync(restored, server.Sends);
        await VerifyOfflineSendsAsync(restored, server, client, password);
        await VerifyVendorCsvImportsAsync(restored, server);
        await VerifyPasswordSafeV2Async(restored, server);
        await VerifyVendorXmlV2Async(restored, server);
        await VerifyDelineaV2Async(restored, server);
        await VerifyOnePasswordPifV2Async(restored, server);
        await VerifyOnePasswordDelimitedV2Async(restored, server);
        await VerifyKeeperV2Async(restored, server);
        await VerifyPasswordBossV2Async(restored, server);
        await VerifyDesktopMigrationV2Async(restored, server);
        server.UseOldSignedState = true;
        await ExpectProblem(() => restored.SyncAsync(CancellationToken.None), BitwardenProblem.SessionExpired);
        Assert(!restored.IsUnlocked, "Replayed signed version closes the unlocked session");
        try
        {
            using var replayed = await client.SignInAsync(remembered, password, Guid.NewGuid(), null, CancellationToken.None);
            throw new InvalidOperationException("Saved floor must block signed replay on fresh login");
        }
        catch (CryptographicException) { }
        server.UseOldSignedState = false;
        server.MismatchKeyId = true;
        await ExpectProblem(() => client.SignInAsync(remembered, password, Guid.NewGuid(), null, CancellationToken.None),
            BitwardenProblem.InvalidServerResponse);
        Console.WriteLine("PASS: V2 sign-in, separate KDFs, signed account state, protected quick unlock, encrypted offline restore, reconnect, and rollback rejection.");
    }

    private static async Task VerifyWritesAsync(VaultSession session, V2Server server, VaultItem login, byte[] userKey)
    {
        var token = CancellationToken.None;
        var ids = new List<Guid>();
        for (var type = 1; type <= 8; type++)
        {
            var draft = VaultSession.NewDraft(type);
            var fields = new Dictionary<string, string>(draft.Fields) { ["name"] = $"Created V2 type {type}" };
            if (type == 1)
            {
                fields["username"] = "created user";
                fields["password"] = "created fixture password";
                draft = draft with
                {
                    CustomFields =
                    [
                        new("Duplicate label", VaultFieldType.Hidden, "first fixture"),
                        new("Duplicate label", VaultFieldType.Text, "second fixture"),
                    ],
                    Websites = [new("https://private-authority-fixture@xn--bcher-kva.example.invalid/caf%C3%A9/資料")],
                };
            }
            var id = await session.CreateItemWithIdAsync(draft with { Fields = fields }, token);
            ids.Add(id);
            Assert(server.Payloads[id]["name"] is null && server.Payloads[id]["data"] is JsonValue
                && server.Payloads[id]["encryptedByKeyId"]?.GetValue<string>() == V2Server.KeyId,
                "Only opaque blob content and authenticated key metadata are sent");
        }

        var original = session.ReadEditDraft(login.Id)!;
        var fieldsToSave = new Dictionary<string, string>(original.Fields)
        {
            ["name"] = "Edited V2 login",
            ["password"] = "updated fixture password",
        };
        await session.UpdateItemAsync(original with { Fields = fieldsToSave, Websites = [new("https://updated.invalid", 0, 0)] }, token);
        var payload = server.Payloads[login.Id];
        Assert(payload["lastKnownRevisionDate"]?.GetValue<string>() == original.Revision && payload["name"] is null
            && payload["attachments2"]?["v2-test-file"]?["fileName"]?.GetValue<string>() == server.AttachmentName,
            "Edits keep the revision guard and the encrypted attachment metadata");
        var itemKey = BitwardenCrypto.UnwrapSymmetricKey(payload["key"]!.GetValue<string>(), userKey);
        try
        {
            using var edited = BitwardenCipherBlob.Open(payload["data"]!.GetValue<string>(), itemKey, "login");
            Assert(edited.TypeData.Field("futureBoolean").ValueKind == JsonValueKind.True
                && edited.TypeData.Array("fido2Credentials").Single().Text("rpName") == "Fixture Relying Party",
                "Edits preserve unknown properties and passkey data");
        }
        finally { CryptographicOperations.ZeroMemory(itemKey); }

        await session.SyncAsync(token);
        var items = session.ReadItems().Items;
        Assert(ids.All(id => items.Any(item => item.Id == id)), "All eight created types appear after sync");
        var updated = items.Single(item => item.Id == login.Id);
        Assert(updated.Name == "Edited V2 login" && updated.Website == "https://updated.invalid"
            && session.ReadPassword(login.Id) == "updated fixture password"
            && session.ReadPasswordHistory(login.Id).First().Password == "synthetic-not-a-secret"
            && session.ReadAttachments(login.Id).Single().Name == "synthetic-attachment.txt",
            "Edited blob, history and attachments are readable after sync");
        try
        {
            await session.UpdateItemAsync(original with { Fields = fieldsToSave }, token);
            throw new InvalidOperationException("Stale blob draft should be rejected");
        }
        catch (VaultInputException) { }

        var reorderedId = ids[0];
        var searchView = session.ReadItemsForDisplay();
        async Task<Guid[]> Find(string query) => (await session.SearchItemsAsync(searchView, searchView.Items, query, token))!
            .Select(item => item.Id).ToArray();
        Assert((await Find("bücher.example.invalid")).SequenceEqual([reorderedId])
            && (await Find(">login.uris:*cafe/資料*")).SequenceEqual([reorderedId])
            && (await Find(">login.uris:*private\\-authority\\-fixture*")).Length == 0,
            "International URL searches over authenticated V2 content exclude embedded credentials.");

        var created = session.ReadEditDraft(reorderedId)!;
        var originalFields = created.CustomFields!;
        await session.UpdateItemAsync(created with { CustomFields = [originalFields[1], originalFields[0]] }, token);
        await session.SyncAsync(token);
        Assert(session.ReadEditDraft(reorderedId)!.CustomFields is
            [{ Type: VaultFieldType.Text, Value: "second fixture" }, { Type: VaultFieldType.Hidden, Value: "first fixture" }]
            && session.ReadPasswordHistory(reorderedId).Count == 0, "V2 preserves duplicate-name fields in their new order without adding password history");

        var preview = session.ReadClonePreview(login.Id) ?? throw new InvalidOperationException("V2 clone preview unavailable.");
        Assert(preview.HasPasskeys, "A passkey in an authenticated blob triggers the clone warning");
        var cloneDraft = session.ReadCloneDraft(preview) ?? throw new InvalidOperationException("V2 clone draft unavailable.");
        Assert(cloneDraft.Passkeys is null && cloneDraft.CloneSource == login.Id, "Clone form omits the source passkey");
        var clone = cloneDraft with
        {
            Fields = new Dictionary<string, string>(cloneDraft.Fields) { ["name"] = "Cloned V2 login" },
        };
        var cloneId = await session.CreateItemWithIdAsync(clone, token);
        var sourceKey = BitwardenCrypto.UnwrapSymmetricKey(payload["key"]!.GetValue<string>(), userKey);
        var cloneKey = BitwardenCrypto.UnwrapSymmetricKey(server.Payloads[cloneId]["key"]!.GetValue<string>(), userKey);
        try { Assert(!CryptographicOperations.FixedTimeEquals(sourceKey, cloneKey), "Clone gets its own item key"); }
        finally
        {
            CryptographicOperations.ZeroMemory(sourceKey);
            CryptographicOperations.ZeroMemory(cloneKey);
        }
        await session.SyncAsync(token);
        Assert(session.ReadItemDetails(cloneId)!.Passkeys.Count == 0 && session.ReadItemDetails(login.Id)!.Passkeys.Count == 1,
            "Clone never duplicates passkey private material and leaves the source unchanged");

        var beforeQueuedClone = server.Payloads.Count;
        var hadFavorite = server.Payloads[login.Id].TryGetPropertyValue("favorite", out var originalFavorite);
        var pausedCloneSync = server.PauseNextSync();
        var cloneSync = session.SyncAsync(token);
        await pausedCloneSync.Entered.WaitAsync(TimeSpan.FromSeconds(5), token);
        var queuedClone = session.CreateItemWithIdAsync(clone, token);
        try { server.Payloads[login.Id]["favorite"] = !session.ReadItems().Items.Single(item => item.Id == login.Id).Favorite; }
        finally { pausedCloneSync.Release(); }
        await cloneSync;
        try
        {
            await queuedClone;
            throw new InvalidOperationException("A queued clone sent its payload after the source changed.");
        }
        catch (VaultInputException) { }
        Assert(server.Payloads.Count == beforeQueuedClone && session.ReadCloneDraft(preview) is null
            && session.ReadEditDraft(login.Id)!.Revision == preview.Revision,
            "Same-revision source changes invalidate a warning and block a clone queued behind sync");
        if (hadFavorite) server.Payloads[login.Id]["favorite"] = originalFavorite;
        else server.Payloads[login.Id].Remove("favorite");
        await session.SyncAsync(token);
        var beforeLockPreview = session.ReadClonePreview(login.Id)!;

        var (entered, release) = server.PauseNextSync();
        var sync = session.SyncAsync(token);
        await entered.WaitAsync(TimeSpan.FromSeconds(5), token);
        Task queued;
        try
        {
            queued = session.UpdateItemAsync(session.ReadEditDraft(login.Id)!, token);
            session.Lock();
            Assert(session.Unlock(userKey), "The fixture can unlock again while a write is queued");
            Assert(session.ReadCloneDraft(beforeLockPreview) is null, "The original preview expires at vault lock");
        }
        finally { release(); }
        await sync;
        try
        {
            await queued;
            throw new InvalidOperationException("Queued save from before lock must be rejected");
        }
        catch (VaultInputException) { }

        if (Environment.GetEnvironmentVariable("ARCWARDEN_V2_WRITE_FIXTURE") is { Length: > 0 } output)
            File.WriteAllText(output, server.WrittenCiphers().ToJsonString());
    }

    private static async Task VerifyManagementAsync(VaultSession session, V2Server server, Guid login)
    {
        var token = CancellationToken.None;
        VaultItem Read(Guid id) => session.ReadItems().Items.Single(item => item.Id == id);
        var data = server.Cipher(login)["data"]!.GetValue<string>();
        var other = session.ReadItems().Items.Single(item => item.Name == "Created V2 type 2").Id;

        await session.ModifyItemAsync(login, VaultMutation.Favorite, token);
        await session.SyncAsync(token);
        Assert(Read(login).Favorite && server.Cipher(login)["data"]!.GetValue<string>() == data,
            "Favoriting updates personal metadata without replacing encrypted data");

        await session.ModifyItemsAsync([login, other], VaultMutation.Archive, token);
        await session.SyncAsync(token);
        Assert(Read(login).IsArchived && Read(other).IsArchived, "V2 personal items can be archived together");
        await session.ModifyItemsAsync([login, other], VaultMutation.Unarchive, token);
        await session.SyncAsync(token);
        Assert(!Read(login).IsArchived && !Read(other).IsArchived && server.BatchUnarchiveRequests == 1
            && server.SingleUnarchiveRequests == 0
            && session.CountConfirmedArchiveAndRestore([login, other], VaultMutation.Unarchive) == 2,
            "A compatible server handles both unarchives in one request");

        await session.ModifyItemsAsync([login, other], VaultMutation.Archive, token);
        await session.SyncAsync(token);
        server.UnsupportedBatchUnarchive = HttpStatusCode.BadRequest;
        try
        {
            await session.ModifyItemsAsync([login, other], VaultMutation.Unarchive, token);
            throw new InvalidOperationException("Server validation errors must be returned");
        }
        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.BadRequest) { }
        Assert(server.SingleUnarchiveRequests == 0, "Do not retry validation errors with individual writes");

        server.UnsupportedBatchUnarchive = HttpStatusCode.MethodNotAllowed;
        await session.ModifyItemsAsync([login, other], VaultMutation.Unarchive, token);
        server.UnsupportedBatchUnarchive = null;
        await session.SyncAsync(token);
        Assert(server.BatchUnarchiveRequests == 3 && server.SingleUnarchiveRequests == 2
            && session.CountConfirmedArchiveAndRestore([login, other], VaultMutation.Unarchive) == 2,
            "An older self-hosted server can use the individual unarchive routes");

        await ExpectInput(() => session.ModifyItemAsync(other, VaultMutation.PermanentDelete, token));
        await session.ModifyItemsAsync([login, other], VaultMutation.Trash, token);
        await session.SyncAsync(token);
        Assert(Read(login).IsDeleted && Read(other).IsDeleted, "V2 personal items can be moved to trash");
        server.SkipBatchRestoreId = other;
        await session.ModifyItemsAsync([login, other], VaultMutation.Restore, token);
        await session.SyncAsync(token);
        server.SkipBatchRestoreId = null;
        Assert(session.CountConfirmedArchiveAndRestore([login, other, Guid.NewGuid()], VaultMutation.Restore) == 1,
            "Only the visible item with a cleared deletion timestamp is confirmed restored");
        server.RestoreFromAnotherClient(other);
        await ExpectInput(() => session.ModifyItemAsync(other, VaultMutation.PermanentDelete, token));
        Assert(server.PermanentDeleteRequests == 0, "A fresh preflight must never delete an item restored on another client");
        await session.ModifyItemAsync(other, VaultMutation.Trash, token);
        await session.ModifyItemAsync(other, VaultMutation.PermanentDelete, token);
        Assert(!Read(login).IsDeleted, "A V2 personal item can be restored");
        await session.SyncAsync(token);
        Assert(session.ReadItems().Items.All(item => item.Id != other)
            && server.Cipher(login)["data"]!.GetValue<string>() == data,
            "Permanent deletion removes only the selected trashed item and preserves other ciphertext");

        await session.SaveFolderAsync(Guid.Empty, "Synthetic V2 folder", token);
        await session.SyncAsync(token);
        var folder = session.ReadItems().Folders.Single(item => item.Name == "Synthetic V2 folder");
        Assert(server.Folders[folder.Id]["name"]?.GetValue<string>().StartsWith("7.", StringComparison.Ordinal) == true,
            "The V2 folder name is sealed as COSE");
        await session.SaveFolderAsync(folder.Id, "Renamed V2 folder", token);
        await session.SyncAsync(token);
        Assert(session.ReadItems().Folders.Single(item => item.Id == folder.Id).Name == "Renamed V2 folder",
            "V2 folders can be renamed");

        await ExpectInput(() => session.MoveItemsToFolderAsync([login, Guid.NewGuid()], folder.Id, token));
        await ExpectInput(() => session.MoveItemsToFolderAsync([login], Guid.NewGuid(), token));
        await session.MoveItemsToFolderAsync([login, login], folder.Id, token);
        await session.SyncAsync(token);
        Assert(Read(login).FolderId == folder.Id && Read(login).Favorite
            && server.Cipher(login)["data"]!.GetValue<string>() == data,
            "Moving a V2 item changes only personal folder metadata");
        await session.MoveItemsToFolderAsync([login], null, token);
        await session.SyncAsync(token);
        Assert(Read(login).FolderId is null, "Moving to No folder removes the existing association");

        await ExpectInput(() => session.MoveItemsToFolderAsync([login, Guid.NewGuid()], null, "Rejected destination", token));
        Assert(server.Folders.Count == 1, "An invalid batch must not create a folder");
        await session.MoveItemsToFolderAsync([login], null, "Synthetic destination", token);
        await session.SyncAsync(token);
        var createdDestination = session.ReadItems().Folders.Single(item => item.Name == "Synthetic destination");
        Assert(Read(login).FolderId == createdDestination.Id && server.Folders[createdDestination.Id]["name"]?.GetValue<string>()
            .StartsWith("7.", StringComparison.Ordinal) == true && server.Cipher(login)["data"]!.GetValue<string>() == data,
            "A new destination is encrypted and the move uses the returned ID without rewriting the item");

        server.FailNextFolderMove = true;
        try
        {
            await session.MoveItemsToFolderAsync([login], null, "Partially completed move", token);
            throw new InvalidOperationException("Expected a partial move.");
        }
        catch (VaultFolderMoveIncompleteException) { }
        await session.SyncAsync(token);
        var retained = session.ReadItems().Folders.Single(item => item.Name == "Partially completed move");
        Assert(Read(login).FolderId == createdDestination.Id, "A failed move must retain the new folder and the previous association");
        await session.MoveItemsToFolderAsync([login], null, token);
        await session.DeleteFolderAsync(createdDestination.Id, token);
        await session.DeleteFolderAsync(retained.Id, token);
        await session.SyncAsync(token);

        var directory = Path.Combine(Path.GetTempPath(), "arcwarden-v2-attachment-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "synthetic-upload.txt");
        try
        {
            var plaintext = "synthetic V2 attachment content"u8.ToArray();
            await File.WriteAllBytesAsync(path, plaintext, token);
            await session.AddAttachmentAsync(login, path, token);
            await session.SyncAsync(token);
            var attachment = session.ReadAttachments(login).Single(file => file.Name == "synthetic-upload.txt");
            var encrypted = server.Uploads[attachment.Id];
            using var downloaded = new MemoryStream();
            await session.DownloadAttachmentAsync(login, attachment.Id, downloaded, token);
            Assert(downloaded.ToArray().SequenceEqual(plaintext)
                && encrypted.AsSpan().IndexOf(plaintext) < 0
                && server.Cipher(login)["data"]!.GetValue<string>() == data,
                "V2 attachment bytes authenticate and round-trip while the item ciphertext stays identical");
            await ExpectInput(() => session.AddAttachmentAsync(login, path, token));
            using var interrupted = new MemoryStream();
            var unlockKey = session.ExportUnlockKey()!;
            try
            {
                server.BeforeAttachmentDownload = () =>
                {
                    session.Lock();
                    Assert(session.Unlock(unlockKey), "The fixture can unlock during the encrypted file download");
                };
                await ExpectProblem(() => session.DownloadAttachmentAsync(login, attachment.Id, interrupted, token),
                    BitwardenProblem.SessionExpired);
                Assert(interrupted.Length == 0, "A download from before a lock must not write plaintext after unlocking");
            }
            finally
            {
                server.BeforeAttachmentDownload = null;
                CryptographicOperations.ZeroMemory(unlockKey);
            }

            if (Environment.GetEnvironmentVariable("ARCWARDEN_V2_ATTACHMENT_FIXTURE") is { Length: > 0 } output)
                await File.WriteAllTextAsync(output, new JsonObject
                {
                    ["cipher"] = server.Cipher(login).DeepClone(),
                    ["attachmentId"] = attachment.Id,
                    ["encrypted"] = Convert.ToBase64String(encrypted),
                    ["folder"] = server.Folders[folder.Id].DeepClone(),
                }.ToJsonString(), token);

            await session.RemoveAttachmentAsync(login, attachment.Id, token);
            await session.SyncAsync(token);
            Assert(session.ReadAttachments(login).Single().Id == "v2-test-file"
                && server.Cipher(login)["data"]!.GetValue<string>() == data,
                "Deleting a V2 attachment preserves the original attachment and opaque item content");

            server.FailNextAttachmentUpload = true;
            try
            {
                await session.AddAttachmentAsync(login, path, token);
                throw new InvalidOperationException("The fixture upload must fail");
            }
            catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.ServiceUnavailable) { }
            Assert(server.AttachmentSlots.Count == 0 && server.Uploads.Count == 0,
                "Failed upload must remove the allocated V2 attachment slot");
        }
        finally
        {
            File.Delete(path);
            Directory.Delete(directory);
        }

        await session.DeleteFolderAsync(folder.Id, token);
        await session.SyncAsync(token);
        Assert(session.ReadItems().Folders.Count == 0 && Read(login).Favorite && Read(login).Editable,
            "Deleting a V2 folder preserves personal items and their metadata");
        Console.WriteLine("PASS: V2 personal item metadata, encrypted folders, attachment upload/download/delete, duplicate rejection, and failed-upload cleanup.");
    }

    private static async Task ExpectInput(Func<Task> action)
    {
        try { await action(); }
        catch (VaultInputException) { return; }
        throw new InvalidOperationException("Expected rejection of the item or attachment operation.");
    }

    private static async Task<JsonObject> ReadObjectAsync(HttpRequestMessage request, CancellationToken cancellation) =>
        JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();

    private static JsonDocument Fixture(string name)
    {
        using var stream = typeof(V2SignInChecks).Assembly.GetManifestResourceStream(
            $"Arcwarden.Core.Tests.Fixtures.{name}.json")!;
        return JsonDocument.Parse(stream);
    }

    private static async Task ExpectProblem(Func<Task> action, BitwardenProblem expected)
    {
        try { await action(); }
        catch (BitwardenException error) when (error.Problem == expected) { return; }
        throw new InvalidOperationException($"Expected rejection {expected}.");
    }

    private static void Assert(bool valid, string reason)
    {
        if (!valid) throw new InvalidOperationException(reason);
    }

    private sealed class V2Server(JsonElement unlock, JsonElement fixture, JsonElement blobs) : HttpMessageHandler
    {
        public const string Email = "account-fixture@example.invalid";
        public const string KeyId = "00112233445566778899aabbccddeeff";
        private static readonly Guid User = Guid.NewGuid();
        public bool UseOldSignedState { get; set; }
        public bool MismatchKeyId { get; set; }
        public int KeyRequests { get; private set; }
        public V2SendServer Sends { get; } = new();
        public bool SendPremium { get; set; }
        public int ImportRequests { get; private set; }
        public bool FailNextImportResponse { get; set; }
        public JsonObject? LastImport { get; private set; }
        public List<Guid> LastImportedIds { get; } = [];
        public Dictionary<Guid, JsonObject> Payloads { get; } = [];
        public JsonArray MigrationItems { get; } = [];
        public JsonArray PolicyFixtures { get; } = [];
        public JsonArray OrganizationFixtures { get; } = [];
        public bool OmitPlaceholderAttachment { get; set; }
        public string? AttachmentName { get; private set; }
        public int BatchUnarchiveRequests { get; private set; }
        public int SingleUnarchiveRequests { get; private set; }
        public int PermanentDeleteRequests { get; private set; }
        public HttpStatusCode? UnsupportedBatchUnarchive { get; set; }
        public Guid? SkipBatchRestoreId { get; set; }
        public void RestoreFromAnotherClient(Guid id) => ApplyMetadata(id, "restore");
        public bool FailNextFolderMove { get; set; }
        public bool FailNextAttachmentUpload { get; set; }
        public Action? BeforeAttachmentDownload { get; set; }
        public string? UnavailableAttachmentDownload { get; set; }
        public Dictionary<Guid, JsonObject> Folders { get; } = [];
        public Dictionary<string, (Guid Item, JsonObject Metadata)> AttachmentSlots { get; } = [];
        public Dictionary<string, byte[]> Uploads { get; } = [];
        private readonly Dictionary<Guid, JsonObject> _metadata = [];
        private readonly HashSet<Guid> _removed = [];
        private int _nextAttachment;
        private string? _attachmentKey;
        private string? _withUnknownField;

        internal TaskCompletionSource FirstKeyRequest { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private (TaskCompletionSource Entered, TaskCompletionSource Release)? _pause;

        public (Task Entered, Action Release) PauseNextSync()
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _pause = (entered, release);
            return (entered.Task, () => release.TrySetResult());
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "v2-sign-in.invalid") throw new InvalidOperationException("Unexpected fixture host");
            var path = request.RequestUri.AbsolutePath;
            if (path == "/api/sends" || path.StartsWith("/api/sends/", StringComparison.Ordinal))
                return await Sends.ReplyAsync(request, cancellation);
            if (request.Method == HttpMethod.Post && path.EndsWith("/accounts/prelogin/password"))
                return Json(new JsonObject
                {
                    ["kdfSettings"] = new JsonObject { ["kdfType"] = 0, ["iterations"] = unlock.Number("authIterations") },
                    ["salt"] = unlock.Text("loginSalt"),
                });
            if (request.Method == HttpMethod.Post && path.EndsWith("/connect/token"))
            {
                var form = await request.Content!.ReadAsStringAsync(cancellation);
                Assert(form.Split('&').Select(Uri.UnescapeDataString)
                    .Contains("password=" + unlock.Text("authenticationHash")), "Authentication uses its own KDF");
                return Json(new JsonObject
                {
                    ["access_token"] = "synthetic-access-token",
                    ["refresh_token"] = "synthetic-refresh-token",
                    ["userDecryptionOptions"] = new JsonObject { ["masterPasswordUnlock"] = UnlockOptions() },
                });
            }
            if (request.Method == HttpMethod.Get && path.EndsWith("/sync"))
            {
                if (_pause is { } pause)
                {
                    _pause = null;
                    pause.Entered.TrySetResult();
                    await pause.Release.Task.WaitAsync(cancellation);
                }
                return Json(new JsonObject
                {
                    ["profile"] = new JsonObject { ["id"] = User, ["email"] = Email, ["premium"] = SendPremium,
                        ["organizations"] = OrganizationFixtures.DeepClone() },
                    ["policies"] = PolicyFixtures.DeepClone(),
                    ["userDecryption"] = new JsonObject { ["masterPasswordUnlock"] = UnlockOptions(),
                        ["userKeyId"] = MismatchKeyId ? "abcdef0123456789abcdef0123456789" : KeyId },
                    ["ciphers"] = Ciphers(),
                    ["sends"] = new JsonArray(Sends.Records.Values.Select(send => send.DeepClone()).ToArray()),
                    ["folders"] = new JsonArray(Folders.Values.Select(folder => folder.DeepClone()).ToArray()),
                });
            }
            if (request.Method == HttpMethod.Get && path.EndsWith("/accounts/keys"))
            {
                KeyRequests++;
                FirstKeyRequest.TrySetResult();
                var account = fixture.GetProperty("accounts")[1];
                var state = account.Object("state");
                return Json(new V2AccountKeys(state.Text("signing_key")!, state.Text("private_key")!, state.Text("signed_public_key")!,
                    UseOldSignedState ? account.Text("priorVersion")! : state.Text("security_state")!,
                    UseOldSignedState ? 1UL : 2UL).ToJson());
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/ciphers/import"))
            {
                ImportRequests++;
                LastImport = await ReadObjectAsync(request, cancellation);
                ApplyImport(LastImport);
                if (FailNextImportResponse)
                {
                    FailNextImportResponse = false;
                    return new(HttpStatusCode.ServiceUnavailable);
                }
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/ciphers"))
            {
                var payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                var id = Guid.NewGuid();
                Payloads.Add(id, payload);
                return Json(new JsonObject { ["id"] = id, ["key"] = payload["key"]?.DeepClone(), ["type"] = payload["type"]?.DeepClone() });
            }
            if (request.Method == HttpMethod.Put && path.Contains("/ciphers/", StringComparison.Ordinal)
                && Guid.TryParse(path.Split('/').Last(), out var item))
            {
                Payloads[item] = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                if (Payloads[item].ContainsKey("folderId") && _metadata.TryGetValue(item, out var metadata)) metadata.Remove("folderId");
                return new(HttpStatusCode.NoContent);
            }

            return await ManageAsync(request, path, cancellation) ?? throw new InvalidOperationException("Unexpected fixture request");
        }

        private async Task<HttpResponseMessage?> ManageAsync(HttpRequestMessage request, string path, CancellationToken cancellation)
        {
            var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var method = request.Method;
            Task<JsonObject> Body() => ReadObjectAsync(request, cancellation);
            if (parts is ["api", "folders"] && method == HttpMethod.Post)
            {
                var id = Guid.NewGuid();
                var folder = await Body();
                folder["id"] = id.ToString();
                folder["revisionDate"] = "2026-11-12T00:00:00Z";
                Folders.Add(id, folder);
                return Json(folder);
            }
            if (parts is ["api", "folders", var folderId] && Guid.TryParse(folderId, out var folderKey))
            {
                Assert(Folders.ContainsKey(folderKey), "Folder route must target an existing folder");
                if (method == HttpMethod.Delete) Folders.Remove(folderKey);
                else if (method == HttpMethod.Put) Folders[folderKey]["name"] = (await Body())["name"]?.DeepClone();
                else return null;
                return new(HttpStatusCode.NoContent);
            }
            if (parts is ["files", var fileId] && AttachmentSlots.ContainsKey(fileId))
            {
                Assert(request.Headers.Authorization is null, "Object storage must never receive the vault access token");
                if (method == HttpMethod.Get)
                {
                    BeforeAttachmentDownload?.Invoke();
                    if (UnavailableAttachmentDownload == fileId) return new(HttpStatusCode.NotFound);
                    return new(HttpStatusCode.OK) { Content = new ByteArrayContent(Uploads[fileId]) };
                }
                if (method != HttpMethod.Put) return null;
                if (FailNextAttachmentUpload)
                {
                    FailNextAttachmentUpload = false;
                    return new(HttpStatusCode.ServiceUnavailable);
                }
                var contents = await request.Content!.ReadAsByteArrayAsync(cancellation);
                Assert(contents.LongLength == AttachmentSlots[fileId].Metadata["fileSize"]!.GetValue<long>(),
                    "The encrypted byte count matches the reserved attachment size");
                Uploads.Add(fileId, contents);
                return new(HttpStatusCode.Created);
            }
            if (parts is ["api", "ciphers", var batchAction] && method == HttpMethod.Put)
            {
                if (Guid.TryParse(batchAction, out _)) return null;
                if (batchAction == "unarchive")
                {
                    BatchUnarchiveRequests++;
                    if (UnsupportedBatchUnarchive is { } unsupported) return new(unsupported);
                }
                var body = await Body();
                var ids = body["ids"]!.AsArray().Select(node => Guid.Parse(node!.GetValue<string>())).ToArray();
                if (batchAction == "move")
                {
                    if (FailNextFolderMove)
                    {
                        FailNextFolderMove = false;
                        return new(HttpStatusCode.BadRequest);
                    }
                    Assert(body.Count == 2 && body.ContainsKey("folderId") && ids.Distinct().Count() == ids.Length
                        && ids.All(id => Cipher(id)["deletedDate"] is null),
                        "The move request contains only a destination and unique active item IDs");
                    foreach (var id in ids)
                    {
                        Metadata(id)["folderId"] = body["folderId"]?.DeepClone();
                        if (Payloads.TryGetValue(id, out var existing))
                            existing["folderId"] = body["folderId"]?.DeepClone();
                    }
                }
                else
                    foreach (var id in ids)
                        if (batchAction != "restore" || id != SkipBatchRestoreId)
                            ApplyMetadata(id, batchAction);
                return new(HttpStatusCode.NoContent);
            }
            if (parts is ["api", "ciphers", var deletedId] && method == HttpMethod.Delete)
            {
                var id = Guid.Parse(deletedId);
                PermanentDeleteRequests++;
                Assert(Cipher(id)["deletedDate"] is JsonValue, "Hard delete must target a trashed item");
                _removed.Add(id);
                return new(HttpStatusCode.NoContent);
            }
            if (parts.Length < 4 || parts[0] != "api" || parts[1] != "ciphers" || !Guid.TryParse(parts[2], out var item))
                return null;
            if (parts is [_, _, _, var action] && method == HttpMethod.Put)
            {
                if (action == "partial")
                {
                    var body = await Body();
                    Assert(body.Count == 2 && body.ContainsKey("favorite") && body.ContainsKey("folderId"),
                        "Favorite request must only contain editable metadata");
                    Metadata(item)["favorite"] = body["favorite"]?.DeepClone();
                }
                else
                {
                    if (action == "unarchive") SingleUnarchiveRequests++;
                    ApplyMetadata(item, action);
                }
                return new(HttpStatusCode.NoContent);
            }
            if (parts is [_, _, _, "attachment", "v2"] && method == HttpMethod.Post)
            {
                var metadata = await Body();
                var revision = Cipher(item)["revisionDate"]!.GetValue<string>();
                Assert(metadata.Count == 4 && metadata["lastKnownRevisionDate"]?.GetValue<string>() == revision
                    && metadata["fileName"]?.GetValue<string>() is { Length: > 2 } encryptedName
                    && encryptedName[1] == '.'
                    && metadata["key"] is JsonValue && metadata["fileSize"] is JsonValue,
                    "Attachment allocation sends sealed filename and key, size, and a revision guard");
                var id = $"v2-upload-{++_nextAttachment}";
                AttachmentSlots.Add(id, (item, metadata));
                return Json(new JsonObject { ["attachmentId"] = id, ["url"] = $"https://v2-sign-in.invalid/files/{id}", ["fileUploadType"] = 1 });
            }
            if (parts is [_, _, _, "attachment", var attachment] && AttachmentSlots.TryGetValue(attachment, out var stored)
                && stored.Item == item)
            {
                if (method == HttpMethod.Get)
                    return Json(new JsonObject { ["id"] = attachment, ["url"] = $"https://v2-sign-in.invalid/files/{attachment}" });
                if (method == HttpMethod.Delete)
                {
                    AttachmentSlots.Remove(attachment);
                    Uploads.Remove(attachment);
                    return new(HttpStatusCode.NoContent);
                }
            }
            return null;
        }


        private JsonObject Metadata(Guid id)
        {
            if (!_metadata.TryGetValue(id, out var state)) _metadata.Add(id, state = new JsonObject());
            return state;
        }

        private void ApplyMetadata(Guid id, string action)
        {
            const string now = "2026-11-12T00:00:00Z";
            var state = Metadata(id);
            switch (action)
            {
                case "archive": state["archivedDate"] = now; break;
                case "unarchive": state["archivedDate"] = null; break;
                case "delete": state["deletedDate"] = now; break;
                case "restore": state["deletedDate"] = null; break;
                default: throw new InvalidOperationException("Unexpected metadata route");
            }
        }

        public JsonObject Cipher(Guid id) => Ciphers().OfType<JsonObject>().Single(item => item["id"]?.GetValue<string>() == id.ToString());

        private JsonArray Ciphers()
        {
            var items = new JsonArray(blobs.Array("items").Select(item => JsonNode.Parse(item.Object("cipher").GetRawText())).ToArray());
            var key = Convert.FromBase64String(blobs.Text("userKey")!);
            AddAttachmentFixture(items[0]!.AsObject(), key);
            if (OmitPlaceholderAttachment) items[0]!.AsObject().Remove("attachments");
            string Encrypt(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), key);
            const string uri = "https://fixture-website.invalid";
            var checksum = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(uri)));
            foreach (var valid in new[] { true, false })
            {
                items.Add(new JsonObject
                {
                    ["id"] = valid ? "dff7229c-449b-4c93-80c2-922e54785a28" : "dff7229c-449b-4c93-80c2-922e54785a29",
                    ["type"] = 1,
                    ["name"] = Encrypt(valid ? "Verified legacy URL" : "Mismatched legacy URL"),
                    ["login"] = new JsonObject { ["uris"] = new JsonArray(new JsonObject
                    {
                        ["uri"] = Encrypt(uri), ["uriChecksum"] = Encrypt(valid ? checksum : "invalid checksum"),
                    }) },
                });
            }
            foreach (var cipher in MigrationItems) items.Add(cipher?.DeepClone());
            ApplyWrites(items);
            for (var index = items.Count - 1; index >= 0; index--)
            {
                var item = items[index]!.AsObject();
                var id = Guid.Parse(item["id"]!.GetValue<string>());
                if (_removed.Contains(id)) { items.RemoveAt(index); continue; }
                if (_metadata.TryGetValue(id, out var metadata))
                    foreach (var property in metadata) item[property.Key] = property.Value?.DeepClone();
                foreach (var (fileId, entry) in AttachmentSlots)
                {
                    if (entry.Item != id || !Uploads.ContainsKey(fileId)) continue;
                    if (item["attachments"] is not JsonArray) item["attachments"] = new JsonArray();
                    var attachmentMetadata = Payloads.GetValueOrDefault(id)?["attachments2"]?[fileId] ?? entry.Metadata;
                    item["attachments"]!.AsArray().Add(new JsonObject
                    {
                        ["id"] = fileId, ["fileName"] = attachmentMetadata["fileName"]?.DeepClone(),
                        ["key"] = attachmentMetadata["key"]?.DeepClone(), ["size"] = entry.Metadata["fileSize"]!.GetValue<long>().ToString(),
                    });
                }
            }
            return items;
        }

        public JsonArray WrittenCiphers()
        {
            var items = new JsonArray();
            foreach (var value in Ciphers().OfType<JsonObject>())
                if (Guid.TryParse(value["id"]?.GetValue<string>(), out var id) && Payloads.ContainsKey(id))
                    items.Add(value.DeepClone());
            return items;
        }

        private void AddAttachmentFixture(JsonObject cipher, byte[] userKey)
        {
            var key = BitwardenCrypto.UnwrapSymmetricKey(cipher["key"]!.GetValue<string>(), userKey);
            try
            {
                if (AttachmentName is null)
                {
                    AttachmentName = BitwardenCrypto.EncryptText("synthetic-attachment.txt"u8, key);
                    _attachmentKey = BitwardenCrypto.WrapSymmetricKey(new byte[64], key);
                    using var blob = BitwardenCipherBlob.Open(cipher["data"]!.GetValue<string>(), key, "login");
                    var content = blob.CloneContent();
                    content["typeData"]!["futureBoolean"] = true;
                    _withUnknownField = BitwardenCipherBlob.Seal(content, key);
                }
                cipher["data"] = _withUnknownField;
                cipher["attachments"] = new JsonArray(new JsonObject
                {
                    ["id"] = "v2-test-file", ["fileName"] = AttachmentName, ["key"] = _attachmentKey, ["size"] = "32",
                });
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        private void ApplyImport(JsonObject request)
        {
            LastImportedIds.Clear();
            var folders = new List<Guid>();
            foreach (var value in request["folders"]!.AsArray().OfType<JsonObject>())
            {
                if (Guid.TryParse(value["id"]?.ToString(), out var existing) && Folders.ContainsKey(existing))
                {
                    folders.Add(existing);
                    continue;
                }
                var folder = (JsonObject)value.DeepClone();
                var id = Guid.NewGuid();
                folder["id"] = id.ToString();
                folder["revisionDate"] = "2026-11-12T00:00:00Z";
                Folders.Add(id, folder);
                folders.Add(id);
            }
            foreach (var value in request["ciphers"]!.AsArray().OfType<JsonObject>())
            {
                var id = Guid.NewGuid();
                LastImportedIds.Add(id);
                Payloads.Add(id, (JsonObject)value.DeepClone());
            }
            foreach (var relationship in request["folderRelationships"]!.AsArray().OfType<JsonObject>())
            {
                var item = LastImportedIds[relationship["key"]!.GetValue<int>()];
                var folder = folders[relationship["value"]!.GetValue<int>()];
                Payloads[item]["folderId"] = folder.ToString();
            }
        }

        private void ApplyWrites(JsonArray items)
        {
            foreach (var (id, payload) in Payloads)
            {
                var item = items.OfType<JsonObject>().FirstOrDefault(item => item["id"]?.GetValue<string>() == id.ToString());
                if (item is null)
                {
                    item = new JsonObject { ["id"] = id.ToString(), ["creationDate"] = "2026-11-11T00:00:00Z",
                        ["edit"] = true, ["viewPassword"] = true, ["organizationUseTotp"] = false,
                        ["favorite"] = false, ["reprompt"] = 0, ["collectionIds"] = new JsonArray() };
                    items.Add(item);
                }
                foreach (var property in new[] { "type", "data", "key", "folderId", "favorite", "reprompt", "archivedDate" })
                    if (payload.TryGetPropertyValue(property, out var value)) item[property] = value?.DeepClone();
                if (payload["data"] is JsonValue)
                    foreach (var legacy in new[] { "name", "notes", "login", "secureNote", "card", "identity", "sshKey",
                        "bankAccount", "driversLicense", "passport", "fields", "passwordHistory" })
                        item.Remove(legacy);
                item["revisionDate"] = "2026-11-11T00:01:00Z";
            }
        }

        private JsonObject UnlockOptions() => new()
        {
            ["kdf"] = new JsonObject { ["kdfType"] = 0, ["iterations"] = unlock.Number("unlockIterations") },
            ["salt"] = unlock.Text("unlockSalt"),
            ["masterKeyEncryptedUserKey"] = unlock.Text("wrapped"),
            ["containedKeyId"] = KeyId,
        };

        private static HttpResponseMessage Json(JsonObject body) => new(HttpStatusCode.OK)
        { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
    }
}
