using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class OrganizationChecks
{
    public static async Task RunAsync()
    {
        await CheckOrganizationImportAsync();
        await CheckV2OrganizationImportAsync();
        await CheckOrganizationExportAsync();
        await CheckSharedArchiveAsync();
        await CheckSharedIncrementalSyncAsync();
        using var server = new OrganizationServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var token = CancellationToken.None;
        var vault = session.ReadItems();
        Check(vault.Organizations.Count == 2 && vault.Collections.Count == 3
            && vault.Organizations.Any(o => o.Name == "Fixture team"), "Both RSA wrapping schemes and collection names must decrypt");
        Check(vault.Unavailable == 4, "Unknown, revoked, duplicate and incorrectly wrapped organizations must remain unavailable");
        var item = vault.Items.Single(i => i.Id == server.Editable);
        Check(item.OrganizationId == server.Organization && item.OrganizationName == "Fixture team"
            && item.CollectionIds!.Single() == server.Collection && item.Editable && !item.CanDelete && !item.CanRestore
            && item.CanEditAttachments && !item.CanDeleteAttachments && item.CanClone, "Ownership, collections and independent operation permissions must be preserved");
        Check(session.ReadPassword(server.Editable) == "fixture org password"
            && session.ReadPassword(server.Legacy) == "fixture legacy password"
            && session.ReadTotp(server.Editable, DateTimeOffset.UtcNow) is not null,
            "Item-wrapped and legacy direct organization keys must both work");
        Check(session.ReadPasswordHistory(server.Editable).Single().Password == "fixture old password"
            && session.ReadAttachments(server.Editable).Single().Name == "fixture.txt", "Organization history and attachment metadata must use the organization item key");

        var draft = session.ReadEditDraft(server.Editable)!;
        var changed = new Dictionary<string, string>(draft.Fields) { ["password"] = "fixture changed password" };
        await session.UpdateItemAsync(draft with { Fields = changed }, token);
        var write = server.LastWrite!;
        Check(write["encryptedFor"]?.ToString() == session.UserId.ToString()
            && write["organizationId"]!.GetValue<string>() == server.Organization.ToString()
            && write["collectionIds"]!.AsArray().Single()!.GetValue<string>() == server.Collection.ToString(),
            "Saving an organization item must retain ownership and collection membership");
        var actualItemKey = BitwardenCrypto.Decrypt(write["key"]!.GetValue<string>(), server.OrganizationKey);
        try
        {
            Check(BitwardenCrypto.DecryptText(write["login"]!["password"]!.GetValue<string>(), actualItemKey) == "fixture changed password",
                "Updated fields must be encrypted with the original organization item key");
            Check(write["login"]!["fixtureFutureField"]!.GetValue<string>() == "preserve me", "Unchanged future fields must survive editing");
        }
        finally { CryptographicOperations.ZeroMemory(actualItemKey); }
        await session.SyncAsync(token);
        Check(session.ReadPassword(server.Editable) == "fixture changed password", "Organization edit must round-trip through sync");
        var writes = server.Writes;
        await RejectAsync(() => session.ModifyItemAsync(server.Editable, VaultMutation.Trash, token));
        await RejectAsync(() => session.ModifyItemsAsync([server.Editable, server.Legacy], VaultMutation.Trash, token));
        await RejectAsync(() => session.RemoveAttachmentAsync(server.Editable, "fixture-file", token));
        await RejectAsync(() => session.RemoveAttachmentAsync(server.ReadOnly, "fixture-file", token));
        await RejectAsync(() => session.RemoveAttachmentAsync(server.Hidden, "fixture-file", token));
        await RejectAsync(() => session.RemoveAttachmentAsync(server.Limited, "fixture-file", token));
        Check(server.Writes == writes, "An unauthorized individual or mixed batch deletion must never reach HTTP");
        await session.ModifyItemAsync(server.ReadOnly, VaultMutation.Favorite, token);
        Check(session.ReadEditDraft(server.ReadOnly) is null && !vault.Items.Single(i => i.Id == server.ReadOnly).CanEditAttachments,
            "Read-only items may be favorited but cannot be edited or receive attachments");
        await RejectAsync(() => session.UpdateItemAsync(session.ReadEditDraft(server.Legacy)! with { Id = server.ReadOnly }, token));

        var folder = session.ReadFolders().Single();
        var sharedKey = server.Cipher(server.ReadOnly)["key"]?.GetValue<string>();
        await session.MoveItemsToFolderAsync([server.ReadOnly, server.Hidden], folder.Id, token);
        await session.SyncAsync(token);
        var moved = session.ReadItems().Items.Where(i => i.Id == server.ReadOnly || i.Id == server.Hidden).ToArray();
        Check(moved.Length == 2 && moved.All(i => i.FolderId == folder.Id && i.OrganizationId == server.Organization && i.Editable == (i.Id == server.Hidden))
            && server.Cipher(server.ReadOnly)["key"]?.GetValue<string>() == sharedKey,
            "A personal folder move must preserve organization ownership, encryption and read-only permissions");

        var hidden = vault.Items.Single(i => i.Id == server.Hidden);
        Check(hidden.CanRead && !hidden.CanReadSensitive && !hidden.CanCopyPassword && !hidden.HasTotp && hidden.Editable && !hidden.CanClone && !hidden.CanEditAttachments,
            "Hidden-password permissions must not expose secret actions");
        using (session.AcquireItemAccess([server.Hidden]))
        {
            var details = session.ReadItemDetails(server.Hidden)!;
            Check(details.Fields["password"] == "••••••••" && details.Fields["username"] == "fixture user"
                && details.CustomFields.Single().Value == "••••••••", "Hidden organization details must retain ordinary fields and mask secrets");
            Check(session.ReadPassword(server.Hidden) is null && session.ReadTotp(server.Hidden, DateTimeOffset.UtcNow) is null
                && session.ReadPasswordHistory(server.Hidden).Count == 0
                && session.ReadItemSecret(server.Hidden, hidden.Modified, "password") is null,
                "All direct secret APIs must honor hidden-password access");
            Reject(() => session.ReadAttachments(server.Hidden));
        }
        await CheckHiddenEditingAsync(session, server, token);
        await CheckCreationAsync(session, server);
        Check(!vault.Items.Single(i => i.Id == server.Limited).CanDelete, "Legacy deletion fallback must respect organization restrictions");
        var deletable = vault.Items.Single(i => i.Id == server.Legacy);
        Check(deletable.CanDelete && deletable.CanRestore && deletable.CanDeleteAttachments,
            "Explicit server permissions must authorize deletion, restoration and attachment deletion");
        await session.RemoveAttachmentAsync(server.Legacy, "fixture-file", token);
        await session.SyncAsync(token);
        Check(session.ReadAttachments(server.Legacy).Count == 0, "Authorized attachment deletion must round-trip");
        await session.ModifyItemAsync(server.Legacy, VaultMutation.Trash, token);
        await session.SyncAsync(token);
        Check(session.ReadItems().Items.Single(i => i.Id == server.Legacy).IsDeleted, "Organization deletion must round-trip");
        await session.ModifyItemAsync(server.Legacy, VaultMutation.Restore, token);
        await session.SyncAsync(token);
        Check(!session.ReadItems().Items.Single(i => i.Id == server.Legacy).IsDeleted, "Organization restoration must round-trip");

        session.Lock();
        Check(session.ReadItems().Organizations.Count == 0 && session.ReadPassword(server.Editable) is null,
            "Locking must remove organization keys and metadata from public readers");
        Check(session.Unlock(server.UserKey) && session.ReadPassword(server.Editable) == "fixture changed password",
            "Lazy key restoration after unlock must not require reading the item list first");
        server.UseAccountKeys();
        await session.SyncAsync(token);
        Check(session.ReadPassword(server.Legacy) == "fixture legacy password", "The current accountKeys private-key envelope must work");
        server.Revoke();
        await session.SyncAsync(token);
        Check(session.ReadPassword(server.Editable) is null && !session.ReadItems().Items.Any(i => i.Id == server.Editable),
            "A synchronization that revokes membership must invalidate cached organization keys");
        var revokedDraft = VaultSession.NewDraft(2, organization: server.Organization, collections: [server.Collection]);
        await RejectAsync(() => session.CreateItemAsync(revokedDraft with
            { Fields = new Dictionary<string, string>(revokedDraft.Fields) { ["name"] = "Fixture revoked create" } }, token));
        Console.WriteLine("PASS: organization RSA-SHA256/SHA1 keys, collections, encrypted edits/creation/cloning, independent clone keys, ownership policies and exemptions, read-only/hidden-password access, delete permissions, batch rejection, lock/unlock and revocation.");
    }

    private static async Task CheckHiddenEditingAsync(VaultSession session, OrganizationServer server, CancellationToken token)
    {
        var original = server.Cipher(server.Hidden);
        var login = original["login"]!.AsObject();
        login["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject
        {
            ["keyValue"] = "opaque passkey", ["userName"] = "opaque user",
        });
        original["fields"]!.AsArray().Add((JsonNode)new JsonObject
        {
            ["type"] = (int)VaultFieldType.Hidden, ["name"] = EN("Hidden"), ["value"] = "opaque future encryption format",
        });
        original["fields"]!.AsArray().Add((JsonNode)new JsonObject
        {
            ["type"] = (int)VaultFieldType.Linked, ["name"] = EN("Linked"), ["linkedId"] = 101,
        });
        original["fields"]!.AsArray().Add((JsonNode)new JsonObject
        {
            ["type"] = (int)VaultFieldType.Text, ["name"] = EN("Visible"), ["value"] = EN("original"),
        });
        var snapshot = original.DeepClone().AsObject();
        await session.SyncAsync(token);
        var draft = session.ReadEditDraft(server.Hidden)!;
        Check(draft.SecretsHidden && draft.Fields["username"] == "fixture user"
            && draft.Fields["password"] == "" && draft.Fields["totp"] == "" && draft.Passkeys!.Count == 0
            && draft.CustomFields is [ { Value: "" }, { Value: "" }, { Value: "" }, { Value: "original" } ],
            "Protected values and opaque unsupported encryption must never be decrypted by the editor");
        var fields = new Dictionary<string, string>(draft.Fields) { ["username"] = "updated user", ["notes"] = "updated note" };
        var custom = draft.CustomFields!.ToArray();
        custom[3] = custom[3] with { Value = "updated visible" };
        VaultCustomField[] updated = [custom[2], custom[3], custom[0], custom[1], new("New visible", VaultFieldType.Boolean, "true")];
        var changed = draft with { Fields = fields, CustomFields = updated, Websites = [new("https://fixture.invalid")] };
        await session.UpdateItemAsync(changed, token);
        var payload = server.LastWrite!;
        var output = payload["login"]!.AsObject();
        Check(DE(output["username"]) == "updated user" && DE(payload["notes"]) == "updated note"
            && DE(output["uris"]![0]!["uri"]) == "https://fixture.invalid" && DE(payload["fields"]![1]!["value"]) == "updated visible",
            "Ordinary metadata, websites and custom fields must be encrypted with the original organization key");
        Check(JsonNode.DeepEquals(output["password"], snapshot["login"]!["password"])
            && JsonNode.DeepEquals(output["totp"], snapshot["login"]!["totp"])
            && JsonNode.DeepEquals(output["fido2Credentials"], snapshot["login"]!["fido2Credentials"])
            && JsonNode.DeepEquals(payload["fields"]![2], snapshot["fields"]![0])
            && JsonNode.DeepEquals(payload["fields"]![3], snapshot["fields"]![1])
            && JsonNode.DeepEquals(payload["fields"]![0], snapshot["fields"]![2])
            && JsonNode.DeepEquals(payload["passwordHistory"], snapshot["passwordHistory"])
            && JsonNode.DeepEquals(original["attachments"], snapshot["attachments"]) && payload["attachments"] is null,
            "Protected ciphertext, duplicated names, linked and future values, passkeys and history must be unchanged");

        await session.SyncAsync(token);
        var updatedDraft = session.ReadEditDraft(server.Hidden)!;
        Check(updatedDraft.Fields["username"] == "updated user" && updatedDraft.Fields["password"] == ""
            && updatedDraft.Websites!.Single().Address == "https://fixture.invalid", "A fresh sync keeps the encrypted update and hides secrets");
        var before = server.Writes;
        var modified = new Dictionary<string, string>(updatedDraft.Fields) { ["password"] = "unsafe replacement" };
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with { Fields = modified }, token));
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with { SecretsHidden = false }, token));
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with { RequireMasterPassword = true }, token));
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with { RemovedPasskeys = new HashSet<int> { 0 } }, token));
        var protectedRows = updatedDraft.CustomFields!;
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with { CustomFields = protectedRows.Skip(1).ToArray() }, token));
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with
            { CustomFields = [protectedRows[0] with { Name = "Changed linked" }, .. protectedRows.Skip(1)] }, token));
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with
            { CustomFields = [.. protectedRows, protectedRows[0] with { SourceIndex = -1 }] }, token));
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft with { CustomFields = [.. protectedRows, protectedRows[0]] }, token));
        await RejectAsync(() => session.CreateItemAsync(updatedDraft with { Id = Guid.Empty, CloneSource = server.Hidden }, token));

        var blocked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.BeforeSync = async cancellation =>
        {
            entered.TrySetResult();
            await blocked.Task.WaitAsync(cancellation);
        };
        var sync = session.SyncAsync(token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
        var queuedSave = session.UpdateItemAsync(updatedDraft, token);
        original["login"]!["password"] = EN("updated on another client");
        blocked.TrySetResult();
        await sync;
        server.BeforeSync = null;
        await RejectAsync(() => queuedSave);
        Check(server.Writes == before, "A save queued behind sync cannot restore out-of-date protected ciphertext.");

        original["edit"] = false;
        await session.SyncAsync(token);
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft, token));
        Check(session.ReadEditDraft(server.Hidden) is null && server.Writes == before, "Hidden read-only and stale writes cannot reach the server");
        original["edit"] = true;
        original["viewPassword"] = true;
        await session.SyncAsync(token);
        await RejectAsync(() => session.UpdateItemAsync(updatedDraft, token));
        original["viewPassword"] = false;
        await session.SyncAsync(token);
        Console.WriteLine("PASS: restricted organization editing preserves protected ciphertext, denies secret writes and rechecks permissions.");

        string EN(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), server.OrganizationKey);
        string? DE(JsonNode? value) => BitwardenCrypto.DecryptText(value?.GetValue<string>(), server.OrganizationKey);
    }

    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }

    private static async Task CheckCreationAsync(VaultSession session, OrganizationServer server)
    {
        var token = CancellationToken.None;
        var draft = VaultSession.NewDraft(1, organization: server.Organization, collections: [server.Collection]);
        draft = draft with { Fields = new Dictionary<string, string>(draft.Fields)
            { ["name"] = "Fixture new organization login", ["password"] = "fixture new org password" } };
        await session.CreateItemAsync(draft, token);
        Check(server.LastPath!.EndsWith("/ciphers/create", StringComparison.Ordinal)
            && server.LastCollections!.Single()!.GetValue<string>() == server.Collection.ToString(), "Organization creation must use the collection-aware endpoint");
        var created = server.Created;
        await session.SyncAsync(token);
        Check(session.ReadPassword(created) == "fixture new org password"
            && session.ReadItems().Items.Single(i => i.Id == created).OrganizationId == server.Organization,
            "New organization items must decrypt after sync");
        foreach (var type in new[] { 2, 3, 4, 5 })
        {
            var typed = VaultSession.NewDraft(type, organization: server.Organization, collections: [server.Collection]);
            var values = new Dictionary<string, string>(typed.Fields) { ["name"] = $"Fixture organization type {type}", ["notes"] = "fixture typed private note" };
            values[type switch { 3 => "number", 4 => "ssn", 5 => "privateKey", _ => "notes" }] = "fixture typed secret";
            await session.CreateItemAsync(typed with { Fields = values }, token);
            var typedId = server.Created;
            Check(values.Values.Where(value => value.Length > 0).All(value => !server.LastWrite!.ToJsonString().Contains(value, StringComparison.Ordinal)),
                "Created fields must be encrypted on the wire for every supported type");
            await session.SyncAsync(token);
            var read = session.ReadEditDraft(typedId)!;
            Check(read.Type == type && values.All(field => read.Fields.GetValueOrDefault(field.Key) == field.Value),
                "Every supported organization type must round-trip all populated fields");
        }
        var original = session.ReadEditDraft(server.Editable)!;
        var clone = original with { Id = Guid.Empty, CloneSource = original.Id,
            Fields = new Dictionary<string, string>(original.Fields) { ["name"] = "Fixture cloned organization login" } };
        var originalWrappedKey = server.OriginalItemKey();
        await session.CreateItemAsync(clone, token);
        var sourceKey = BitwardenCrypto.Decrypt(originalWrappedKey, server.OrganizationKey);
        var cloneKey = BitwardenCrypto.Decrypt(server.LastWrite!["key"]!.GetValue<string>(), server.OrganizationKey);
        try { Check(!CryptographicOperations.FixedTimeEquals(sourceKey, cloneKey), "A clone must receive an independent encryption key"); }
        finally { CryptographicOperations.ZeroMemory(sourceKey); CryptographicOperations.ZeroMemory(cloneKey); }
        Check(server.LastWrite["passwordHistory"] is null && server.LastWrite["login"]!["fido2Credentials"] is null,
            "A clone must omit password history and existing passkeys");
        var cloned = server.Created;
        await session.SyncAsync(token);
        Check(session.ReadPassword(cloned) == "fixture changed password"
            && session.ReadEditDraft(cloned)!.CustomFields!.Single().Value == "fixture secret",
            "Organization clone must retain supported content, including hidden custom fields");
        await session.CreateItemAsync(clone with { OrganizationId = null, CollectionIds = [] }, token);
        var personal = server.Created;
        Check(server.LastPath!.EndsWith("/ciphers", StringComparison.Ordinal), "Personal creation must retain its compatible endpoint");
        await session.SyncAsync(token);
        Check(session.ReadPassword(personal) == "fixture changed password"
            && session.ReadItems().Items.Single(i => i.Id == personal).OrganizationId is null,
            "Authorized cloning into a personal vault must rewrap the new key for the user");
        var writes = server.Writes;
        await RejectAsync(() => session.CreateItemAsync(draft with { CollectionIds = [] }, token));
        await RejectAsync(() => session.CreateItemAsync(draft with { CollectionIds = [Guid.NewGuid()] }, token));
        await RejectAsync(() => session.CreateItemAsync(draft with { CollectionIds = [server.ReadOnlyCollection] }, token));
        await RejectAsync(() => session.CreateItemAsync(draft with { CollectionIds = [server.Collection, server.Collection] }, token));
        await RejectAsync(() => session.CreateItemAsync(draft with { OrganizationId = Guid.NewGuid() }, token));
        Check(writes == server.Writes, "Invalid or unauthorized destinations must be rejected before HTTP");
        server.OwnershipPolicy(true);
        await session.SyncAsync(token);
        Check(!session.AllowsPersonalOwnership, "Organization ownership policy must disable personal destinations");
        await RejectAsync(() => session.CreateItemAsync(draft with { OrganizationId = null, CollectionIds = [] }, token));
        await RejectAsync(() => session.CreateItemAsync(clone with { OrganizationId = null, CollectionIds = [] }, token));
        await RejectAsync(() => session.ImportBackupAsync("{}"u8.ToArray(), VaultImportFormat.BitwardenJson, null, token));
        server.SetRole(0);
        await session.SyncAsync(token);
        Check(session.AllowsPersonalOwnership, "Organization owners must retain the official policy exemption");
        server.SetRole(1);
        await session.SyncAsync(token);
        Check(session.AllowsPersonalOwnership, "Organization admins must retain the official policy exemption");
        server.SetRole(2); server.OwnershipPolicy(false);
        await session.SyncAsync(token);
    }
    private static void Reject(Action action)
    {
        try { action(); throw new Exception("Expected organization permission rejection"); }
        catch (VaultInputException) { }
    }
    private static async Task RejectAsync(Func<Task> action)
    {
        try { await action(); throw new Exception("Expected organization permission rejection"); }
        catch (VaultInputException) { }
    }

    private static async Task CheckSharedArchiveAsync()
    {
        using var server = new OrganizationServer();
        using var http = new HttpClient(server);
        using var member = server.Open(http);
        using var other = server.Open(http, secondMember: true);
        var token = CancellationToken.None;
        Guid[] ids = [server.ReadOnly, server.Hidden];
        var original = ids.Select(id => server.Cipher(id).ToJsonString()).ToArray();

        var viewOnly = member.ReadItems().Items.Single(item => item.Id == server.ReadOnly);
        Check(viewOnly.CanArchive && !viewOnly.Editable && !viewOnly.CanDelete,
            "Read-only shared ciphers can be archived without gaining write or delete permission");

        await member.ModifyItemAsync(server.ReadOnly, VaultMutation.Archive, token);
        await member.SyncAsync(token);
        await other.SyncAsync(token);
        Check(member.ReadItems().Items.Single(item => item.Id == server.ReadOnly).IsArchived
            && !other.ReadItems().Items.Single(item => item.Id == server.ReadOnly).IsArchived,
            "Archiving a shared cipher affects only the requesting member");

        await member.ModifyItemsAsync(ids, VaultMutation.Archive, token);
        await member.SyncAsync(token);
        Check(member.CountConfirmedArchiveAndRestore(ids, VaultMutation.Archive) == 2
            && member.ReadItems().Items.Single(item => item.Id == server.Hidden) is { IsArchived: true, CanReadSensitive: false },
            "Batch archive confirms synced state and cannot reveal restricted secrets");
        await other.ModifyItemAsync(server.Hidden, VaultMutation.Archive, token);
        await member.ModifyItemsAsync(ids, VaultMutation.Unarchive, token);
        await member.SyncAsync(token);
        await other.SyncAsync(token);
        Check(member.CountConfirmedArchiveAndRestore(ids, VaultMutation.Unarchive) == 2
            && other.ReadItems().Items.Single(item => item.Id == server.Hidden).IsArchived
            && ids.Select(id => server.Cipher(id).ToJsonString()).SequenceEqual(original),
            "Batch unarchive preserves another member's preference and the shared ciphertext");

        var writes = server.Writes;
        server.Cipher(server.ReadOnly)["deletedDate"] = DateTimeOffset.UtcNow.ToString("O");
        await member.SyncAsync(token);
        await RejectAsync(() => member.ModifyItemAsync(server.ReadOnly, VaultMutation.Archive, token));
        server.Revoke();
        await member.SyncAsync(token);
        await RejectAsync(() => member.ModifyItemsAsync(ids, VaultMutation.Archive, token));
        Check(server.Writes == writes, "Deleted items and revoked organization access block archive writes");
    }

    private static async Task CheckSharedIncrementalSyncAsync()
    {
        using var server = new OrganizationServer();
        using var http = new HttpClient(server);
        const string password = "Synthetic shared cache password!";
        var kdf = new KdfParameters(0, 6000, 0, 0, "org@example.invalid");
        using var session = await server.OpenWithPasswordAsync(http, password, kdf);
        var cancellation = CancellationToken.None;
        var edited = server.Cipher(server.Hidden);
        var baseline = session.ReadItemsForDisplay();
        var initialRevision = session.Revision;
        var initialSync = session.LastSynced;
        var batch = new VaultIncrementalChanges([server.Hidden], [], new Dictionary<Guid, Guid> { [server.Hidden] = server.Organization });
        var wrongOwner = batch with { CipherOrganizations = new Dictionary<Guid, Guid> { [server.Hidden] = Guid.NewGuid() } };
        var newId = Guid.NewGuid();
        var newShared = new VaultIncrementalChanges([newId], [], new Dictionary<Guid, Guid> { [newId] = server.Organization });
        Check(!await session.TrySyncIncrementalChangesAsync(newShared, cancellation)
            && !await session.TrySyncIncrementalChangesAsync(wrongOwner, cancellation)
            && !await session.TrySyncPersonalCiphersAsync([server.Hidden], cancellation)
            && server.DetailsReads == 0, "New shared records and mismatched or missing owner hints require full reconciliation.");

        edited["name"] = BitwardenCrypto.EncryptText("Shared remote rename"u8, server.OrganizationKey);
        edited["revisionDate"] = DateTimeOffset.UtcNow.AddSeconds(1);
        Check(await session.TrySyncIncrementalChangesAsync(batch, cancellation) && server.DetailsReads == 1
            && session.Revision == initialRevision + 1 && session.LastSynced == initialSync,
            "A known readable shared cipher can be updated through the account-scoped details endpoint.");
        var updated = session.ReadItemsForDisplay();
        Check(updated.Items.Single(item => item.Id == server.Hidden) is
                { Name: "Shared remote rename", CanReadSensitive: false, CanCopyPassword: false }
            && session.ReadPassword(server.Hidden) is null
            && ReferenceEquals(updated.Organizations, baseline.Organizations)
            && ReferenceEquals(updated.Collections, baseline.Collections)
            && ReferenceEquals(updated.Items.Single(item => item.Id == server.ReadOnly),
                baseline.Items.Single(item => item.Id == server.ReadOnly)),
            "Shared updates preserve access restrictions, the organization tree and unrelated rows.");
        edited["archivedDate"] = DateTimeOffset.UtcNow;
        Check(await session.TrySyncIncrementalChangesAsync(batch, cancellation)
            && session.ReadItemsForDisplay().Items.Single(item => item.Id == server.Hidden).IsArchived,
            "User-specific shared archive can apply even when the content revision does not change.");
        using (var output = new MemoryStream())
        {
            await session.EncodeCache().WriteAsync(output, cancellation);
            var bytes = output.ToArray();
            using var offline = await VaultSession.DecodeCacheAsync(new BitwardenClient(http), session.CacheAccount, password, bytes, cancellation);
            Check(!Encoding.UTF8.GetString(bytes).Contains("Shared remote rename", StringComparison.Ordinal)
                && offline?.ReadItems().Items.Single(item => item.Id == server.Hidden) is
                    { Name: "Shared remote rename", IsArchived: true, CanReadSensitive: false }
                && offline.ReadPassword(server.Hidden) is null,
                "The authenticated cache preserves updated shared items and their secret restrictions.");
        }

        var beforeConflict = session.Revision;
        edited["collectionIds"] = new JsonArray(server.ReadOnlyCollection.ToString());
        edited["revisionDate"] = DateTimeOffset.UtcNow.AddSeconds(2);
        Check(!await session.TrySyncIncrementalChangesAsync(batch, cancellation) && session.Revision == beforeConflict,
            "Changed collections require a complete authorized sync.");
        edited["collectionIds"] = new JsonArray(server.Collection.ToString());
        edited["viewPassword"] = true;
        Check(!await session.TrySyncIncrementalChangesAsync(batch, cancellation) && session.Revision == beforeConflict
            && session.ReadPassword(server.Hidden) is null, "Changed permissions cannot expand secret access in the incremental path.");
        edited["viewPassword"] = false;
        edited["partialData"] = new JsonObject();
        Check(!await session.TrySyncIncrementalChangesAsync(batch, cancellation) && session.Revision == beforeConflict,
            "A partial record requires full reconciliation.");
        edited.Remove("partialData");
        server.DenyDetails = true;
        Check(!await session.TrySyncIncrementalChangesAsync(batch, cancellation), "A withdrawn shared record requires full reconciliation.");
        server.Revoke();
        await session.SyncAsync(cancellation);
        Check(session.ReadItems().Items.All(item => item.OrganizationId != server.Organization),
            "After full reconciliation, revoked shared records disappear from the account.");
    }

    internal sealed class OrganizationServer : HttpMessageHandler
    {
        internal readonly byte[] UserKey;
        internal readonly byte[] OrganizationKey = RandomNumberGenerator.GetBytes(64);
        private readonly byte[] _otherKey = RandomNumberGenerator.GetBytes(64);
        internal readonly Guid Organization = Guid.NewGuid(), Collection = Guid.NewGuid(), ReadOnlyCollection = Guid.NewGuid();
        private readonly Guid _folder = Guid.NewGuid();
        internal readonly Guid Editable = Guid.NewGuid(), Legacy = Guid.NewGuid(), ReadOnly = Guid.NewGuid(), Hidden = Guid.NewGuid(), Limited = Guid.NewGuid();
        private readonly Guid _user = Guid.NewGuid(), _second = Guid.NewGuid(), _otherMember = Guid.NewGuid();
        private const string FirstMemberToken = "fixture-org-token";
        private const string SecondMemberToken = "fixture-second-member-token";
        private readonly Dictionary<(string Member, Guid Id), string> _archives = [];
        private readonly AccountProfile _account = new(Guid.NewGuid(), "org@example.invalid", AccountServer.SelfHosted, "https://organization.invalid");
        private readonly JsonArray _organizations = [], _collections = [], _ciphers = [], _importedFolders = [];
        private readonly string _wrappedPrivate;
        private readonly JsonObject? _modernKeys;
        internal Guid AlternateCollection { get; } = Guid.NewGuid();
        private bool _accountKeys;
        private bool _ownershipPolicy;
        private string _userEnvelope = "fixture-envelope";
        internal Func<CancellationToken, Task>? BeforeSync;
        internal int Writes;
        internal int DetailsReads;
        internal bool DenyDetails;
        internal bool PersistOrganizationImports { get; init; }
        internal JsonObject? LastWrite;
        internal JsonArray? LastCollections;
        internal string? LastPath;
        internal Guid Created;

        internal OrganizationServer(int userKeyBytes = 64, bool modern = false)
        {
            UserKey = modern ? BitwardenCoseCrypto.CreateAccountKey() : RandomNumberGenerator.GetBytes(userKeyBytes);
            using var rsa = RSA.Create();
            if (modern)
            {
                _otherKey = RandomNumberGenerator.GetBytes(32);
                _modernKeys = BitwardenV2AccountState.CreateRegistrationKeys(UserKey);
                _wrappedPrivate = _modernKeys["userKeyEncryptedAccountPrivateKey"]!.GetValue<string>();
                rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(_modernKeys["accountPublicKey"]!.GetValue<string>()), out _);
                _userEnvelope = "encrypted-fixture-envelope";
            }
            else
            {
                rsa.KeySize = 2048;
                var privateKey = rsa.ExportPkcs8PrivateKey();
                try { _wrappedPrivate = BitwardenCrypto.EncryptMessage(privateKey, UserKey); }
                finally { CryptographicOperations.ZeroMemory(privateKey); }
            }
            JsonObject Org(Guid id, string name, byte[] key, bool sha256 = true) => new()
            {
                ["id"] = id.ToString(), ["name"] = name, ["status"] = 2, ["enabled"] = true, ["type"] = 2, ["usePolicies"] = true,
                ["key"] = (sha256 ? "3." : "4.") + Convert.ToBase64String(rsa.Encrypt(key, sha256 ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1)),
            };
            _organizations.Add(Org(Organization, "Fixture team", OrganizationKey));
            var second = Org(_second, "Fixture legacy team", _otherKey, false);
            second["limitItemDeletion"] = true;
            _organizations.Add(second);
            var revoked = Guid.NewGuid();
            var revokedOrg = Org(revoked, "Revoked", OrganizationKey); revokedOrg["status"] = -1; _organizations.Add(revokedOrg);
            var duplicate = Guid.NewGuid();
            _organizations.Add(Org(duplicate, "Duplicate", OrganizationKey)); _organizations.Add(Org(duplicate, "Duplicate", OrganizationKey));
            AddCollection(Collection, Organization, "Engineering", OrganizationKey);
            AddCollection(ReadOnlyCollection, Organization, "Read only", OrganizationKey);
            _collections[1]!["readOnly"] = true;
            if (modern) AddCollection(AlternateCollection, Organization, "Operations", OrganizationKey);
            AddCollection(Guid.NewGuid(), _second, "Shared", _otherKey);
            var itemKey = RandomNumberGenerator.GetBytes(64);
            try
            {
                var cipher = Add(Editable, Organization, OrganizationKey, itemKey, "fixture org password");
                cipher["permissions"] = new JsonObject { ["delete"] = false, ["restore"] = false };
                cipher["login"]!["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject
                {
                    ["rpName"] = Encrypt("Fixture relying party", itemKey), ["userName"] = Encrypt("Fixture passkey user", itemKey),
                    ["keyValue"] = Encrypt("fixture private passkey", itemKey),
                });
            }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
            Add(Legacy, _second, _otherKey, null, "fixture legacy password")["permissions"] = new JsonObject { ["delete"] = true, ["restore"] = true };
            Add(ReadOnly, Organization, OrganizationKey, null, "fixture read-only password")["edit"] = false;
            Add(Hidden, Organization, OrganizationKey, null, "fixture hidden password")["viewPassword"] = false;
            Add(Limited, _second, _otherKey, null, "fixture limited password");
            Add(Guid.NewGuid(), revoked, OrganizationKey, null, "fixture revoked password");
            Add(Guid.NewGuid(), duplicate, OrganizationKey, null, "fixture duplicate password");
            Add(Guid.NewGuid(), Guid.NewGuid(), OrganizationKey, null, "fixture unknown password");
            if (!modern) Add(Guid.NewGuid(), Organization, UserKey, null, "fixture incorrectly wrapped password");
        }

        private void AddCollection(Guid id, Guid owner, string name, byte[] key) => _collections.Add((JsonNode)new JsonObject
        {
            ["id"] = id.ToString(), ["organizationId"] = owner.ToString(), ["name"] = Encrypt(name, key), ["readOnly"] = false,
        });

        private JsonObject Add(Guid id, Guid owner, byte[] organizationKey, byte[]? itemKey, string password)
        {
            var key = itemKey ?? organizationKey;
            var cipher = new JsonObject
            {
                ["id"] = id.ToString(), ["organizationId"] = owner.ToString(), ["collectionIds"] = new JsonArray(Collection.ToString()),
                ["type"] = 1, ["edit"] = true, ["viewPassword"] = true, ["reprompt"] = 0,
                ["name"] = Encrypt("Fixture organization item", key), ["notes"] = Encrypt("Fixture note", key),
                ["key"] = itemKey is null ? null : BitwardenCrypto.EncryptMessage(itemKey, organizationKey),
                ["revisionDate"] = DateTimeOffset.UtcNow,
                ["login"] = new JsonObject { ["username"] = Encrypt("fixture user", key), ["password"] = Encrypt(password, key),
                    ["totp"] = Encrypt("JBSWY3DPEHPK3PXP", key), ["fixtureFutureField"] = "preserve me" },
                ["passwordHistory"] = new JsonArray((JsonNode)new JsonObject { ["password"] = Encrypt("fixture old password", key) }),
                ["fields"] = new JsonArray((JsonNode)new JsonObject { ["type"] = 1, ["name"] = Encrypt("Hidden", key), ["value"] = Encrypt("fixture secret", key) }),
                ["attachments"] = new JsonArray((JsonNode)new JsonObject { ["id"] = "fixture-file", ["fileName"] = Encrypt("fixture.txt", key) }),
            };
            _ciphers.Add((JsonNode)cipher);
            return cipher;
        }

        private static string Encrypt(string value, byte[] key) => BitwardenCrypto.EncryptMessage(Encoding.UTF8.GetBytes(value), key);
        internal VaultSession Open(HttpClient http, bool secondMember = false)
        {
            var member = secondMember ? SecondMemberToken : FirstMemberToken;
            var user = secondMember ? _otherMember : _user;
            return new(new BitwardenClient(http), _account, member, null,
                new VaultSnapshot(user, Snapshot(member)), UserKey.ToArray(), _userEnvelope,
                v2Keys: _modernKeys is null ? null : V2AccountKeys.Parse(JsonElement.Parse(AccountKeysResponse())));
        }
        internal async Task<VaultSession> OpenWithPasswordAsync(HttpClient http, string password, KdfParameters kdf)
        {
            var secret = Encoding.UTF8.GetBytes(password);
            var master = await BitwardenCrypto.DeriveMasterKeyAsync(secret, kdf);
            try
            {
                _userEnvelope = BitwardenCrypto.EncryptMessage(UserKey, master);
                return new VaultSession(new BitwardenClient(http), _account, FirstMemberToken, "fixture-refresh-token",
                    new VaultSnapshot(_user, Snapshot()), UserKey.ToArray(), _userEnvelope, kdf);
            }
            finally { CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(master); }
        }
        internal void UseAccountKeys() => _accountKeys = true;
        internal void ExcludeInvalidCipherFromExport()
        {
            _ciphers[^1]!["partialData"] = new JsonObject();
        }

        internal void ManageCollection(bool manage, bool isDefault = false)
        {
            _collections[0]!["manage"] = manage;
            _collections[0]!["type"] = isDefault ? 1 : 0;
        }
        internal void Revoke() => _organizations[0]!["status"] = -1;
        internal void OwnershipPolicy(bool enabled) => _ownershipPolicy = enabled;
        internal void SetRole(int type) => _organizations[0]!["type"] = type;
        internal string OriginalItemKey() => _ciphers.Single(c => c!["id"]!.GetValue<string>() == Editable.ToString())!["key"]!.GetValue<string>();
        internal JsonObject Cipher(Guid id) => _ciphers.Single(c => c!["id"]!.GetValue<string>() == id.ToString())!.AsObject();
        private JsonElement Snapshot(string member = FirstMemberToken)
        {
            var user = member == SecondMemberToken ? _otherMember : _user;
            var ciphers = _ciphers.DeepClone().AsArray();
            foreach (var cipher in ciphers.OfType<JsonObject>())
                if (_archives.TryGetValue((member, Guid.Parse(cipher["id"]!.GetValue<string>())), out var archived))
                    cipher["archivedDate"] = archived;
            var profile = new JsonObject { ["id"] = user.ToString(), ["email"] = _account.Email,
                ["key"] = _userEnvelope, ["organizations"] = _organizations.DeepClone() };
            if (_modernKeys is not null) profile["accountKeys"] = _modernKeys.DeepClone();
            else if (_accountKeys) profile["accountKeys"] = new JsonObject { ["publicKeyEncryptionKeyPair"] = new JsonObject { ["wrappedPrivateKey"] = _wrappedPrivate } };
            else profile["privateKey"] = _wrappedPrivate;
            var folders = _importedFolders.DeepClone().AsArray();
            folders.Add(new JsonObject { ["id"] = _folder, ["name"] = BitwardenCrypto.EncryptText("Personal fixture folder"u8, UserKey) });
            using var document = JsonDocument.Parse(new JsonObject
            {
                ["profile"] = profile, ["userDecryption"] = _modernKeys is null ? null
                    : new JsonObject { ["userKeyId"] = BitwardenCoseCrypto.KeyId(UserKey) },
                ["ciphers"] = ciphers, ["collections"] = _collections.DeepClone(), ["folders"] = folders,
                ["policies"] = new JsonArray((JsonNode)new JsonObject { ["type"] = 5, ["enabled"] = _ownershipPolicy, ["organizationId"] = Organization.ToString() }),
            }.ToJsonString());
            return document.RootElement.Clone();
        }

        private void ApplyOrganizationImport(JsonObject payload)
        {
            var collections = ReadGroups("collections", _collections, Organization);
            var folders = ReadGroups("folders", _importedFolders);
            var links = payload["collectionRelationships"]!.AsArray().OfType<JsonObject>()
                .ToLookup(link => link["key"]!.GetValue<int>(), link => collections[link["value"]!.GetValue<int>()]);
            var folderLinks = payload["folderRelationships"]!.AsArray().OfType<JsonObject>()
                .ToDictionary(link => link["key"]!.GetValue<int>(), link => folders[link["value"]!.GetValue<int>()]);
            var index = 0;
            foreach (var request in payload["ciphers"]!.AsArray().OfType<JsonObject>())
            {
                var cipher = request.DeepClone().AsObject();
                cipher["id"] = Guid.NewGuid().ToString();
                cipher["revisionDate"] = DateTimeOffset.UtcNow.ToString("O");
                cipher["edit"] = true;
                cipher["viewPassword"] = true;
                cipher["collectionIds"] = new JsonArray(links[index].Select(id => (JsonNode?)JsonValue.Create(id.ToString())).ToArray());
                if (folderLinks.TryGetValue(index, out var folder)) cipher["folderId"] = folder;
                _ciphers.Add(cipher);
                index++;
            }

            Guid[] ReadGroups(string property, JsonArray target, Guid? owner = null)
            {
                return payload[property]!.AsArray().OfType<JsonObject>().Select(group =>
                {
                    if (Guid.TryParse(group["id"]?.ToString(), out var existing)) return existing;
                    var id = Guid.NewGuid();
                    var created = new JsonObject { ["id"] = id, ["name"] = group["name"]?.DeepClone() };
                    if (owner is { } organization)
                    {
                        created["organizationId"] = organization;
                        created["readOnly"] = false;
                        created["manage"] = true;
                    }
                    target.Add(created);
                    return id;
                }).ToArray();
            }
        }

        private string AccountKeysResponse() => new JsonObject { ["accountKeys"] = _modernKeys?.DeepClone() }.ToJsonString();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "organization.invalid") throw new Exception("Unexpected organization test destination");
            var path = request.RequestUri.AbsolutePath;
            var member = request.Headers.Authorization?.Parameter ?? FirstMemberToken;
            if (request.Method == HttpMethod.Get && path == "/api/accounts/keys" && _modernKeys is not null)
                return new(HttpStatusCode.OK) { Content = new StringContent(AccountKeysResponse(), Encoding.UTF8, "application/json") };
            if (request.Method == HttpMethod.Get && path.EndsWith("/sync", StringComparison.Ordinal))
            {
                if (BeforeSync is { } wait) await wait(cancellation);
                return new(HttpStatusCode.OK) { Content = new StringContent(Snapshot(member).GetRawText(), Encoding.UTF8, "application/json") };
            }
            if (request.Method == HttpMethod.Get && path.Split('/') is ["", "api", "ciphers", var item, "details"]
                && Guid.TryParse(item, out var detailId))
            {
                Check(request.Headers.Authorization?.Parameter == FirstMemberToken, "Shared details use the active account credential.");
                DetailsReads++;
                if (DenyDetails) return new(HttpStatusCode.NotFound);
                var details = Cipher(detailId).DeepClone();
                return new(HttpStatusCode.OK) { Content = new StringContent(details.ToJsonString(), Encoding.UTF8, "application/json") };
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/ciphers/import-organization", StringComparison.Ordinal))
            {
                Check(request.RequestUri.Query == $"?organizationId={Organization:D}", "The import selects the destination organization");
                Writes++;
                LastWrite = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                if (PersistOrganizationImports) ApplyOrganizationImport(LastWrite);
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/ciphers/import", StringComparison.Ordinal))
            {
                Writes++; LastWrite = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                foreach (var cipher in LastWrite["ciphers"]!.AsArray().OfType<JsonObject>())
                {
                    var created = cipher.DeepClone().AsObject();
                    created["id"] = Guid.NewGuid().ToString(); created["revisionDate"] = DateTimeOffset.UtcNow.ToString("O");
                    _ciphers.Add((JsonNode)created);
                }
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method == HttpMethod.Post && (path.EndsWith("/ciphers/create", StringComparison.Ordinal) || path.EndsWith("/ciphers", StringComparison.Ordinal)))
            {
                Writes++; LastPath = path;
                var envelope = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                LastCollections = envelope["collectionIds"]?.AsArray();
                LastWrite = envelope["cipher"]?.AsObject() ?? envelope;
                var created = LastWrite.DeepClone().AsObject();
                Created = Guid.NewGuid(); created["id"] = Created.ToString(); created["revisionDate"] = DateTimeOffset.UtcNow;
                created["collectionIds"] = LastCollections?.DeepClone(); created["edit"] = true; created["viewPassword"] = true;
                _ciphers.Add((JsonNode)created);
                return new(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            }
            var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (request.Method == HttpMethod.Put && segments is ["api", "ciphers", var source, "collections_v2"])
            {
                var assignment = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!;
                Cipher(Guid.Parse(source))["collectionIds"] = assignment["collectionIds"]!.DeepClone();
                Writes++;
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method == HttpMethod.Post && path == "/api/ciphers/bulk-collections")
            {
                var assignment = JsonElement.Parse(await request.Content!.ReadAsStringAsync(cancellation));
                var add = assignment.Array("collectionIds").Select(entry => entry.GetGuid()).ToArray();
                foreach (var itemId in assignment.Array("cipherIds"))
                {
                    var itemRow = Cipher(itemId.GetGuid());
                    var original = itemRow["collectionIds"]!.AsArray().Select(entry => Guid.Parse(entry!.ToString()));
                    var next = assignment.Field("removeCollections").ValueKind == JsonValueKind.True
                        ? original.Except(add) : original.Union(add);
                    itemRow["collectionIds"] = new JsonArray(next.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
                }
                Writes++;
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method == HttpMethod.Delete && segments.Length == 5 && segments[1] == "ciphers" && segments[3] == "attachment")
            {
                Writes++;
                var attachments = Cipher(Guid.Parse(segments[2]))["attachments"]!.AsArray();
                attachments.Remove(attachments.Single(value => value!["id"]!.GetValue<string>() == segments[4]));
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method != HttpMethod.Put || !path.Contains("/ciphers/", StringComparison.Ordinal))
                throw new Exception("Unexpected organization test request");
            Writes++;
            LastWrite = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellation))!.AsObject();
            if (segments[^1] is "archive" or "unarchive")
            {
                Guid[] ids;
                if (segments.Length == 3)
                {
                    Check(LastWrite is { Count: 1 } && LastWrite["ids"] is JsonArray,
                        "Batch archive and unarchive send only IDs");
                    ids = LastWrite!["ids"]!.AsArray().Select(item => Guid.Parse(item!.GetValue<string>())).ToArray();
                }
                else
                {
                    Check(segments.Length == 4 && LastWrite is null, "Individual archive sends the ID in the URL and no payload");
                    ids = [Guid.Parse(segments[2])];
                }
                foreach (var id in ids)
                {
                    if (segments[^1] == "archive") _archives[(member, id)] = DateTimeOffset.UtcNow.ToString("O");
                    else _archives.Remove((member, id));
                }
            }
            else if (segments is ["api", "ciphers", "move"])
            {
                Check(LastWrite is { Count: 2 } && LastWrite["folderId"]?.GetValue<string>() == _folder.ToString(),
                    "A legacy bulk move sends only the selected IDs and the personal folder ID");
                foreach (var itemId in LastWrite!["ids"]!.AsArray())
                    Cipher(Guid.Parse(itemId!.GetValue<string>()))["folderId"] = _folder.ToString();
            }
            else if (Guid.TryParse(path.Split('/').Last(), out var id))
            {
                var original = _ciphers.Single(c => c!["id"]!.GetValue<string>() == id.ToString())!.AsObject();
                foreach (var field in LastWrite!) if (field.Key != "lastKnownRevisionDate") original[field.Key] = field.Value?.DeepClone();
            }
            else if (Guid.TryParse(path.Split('/')[^2], out id))
            {
                var original = _ciphers.Single(c => c!["id"]!.GetValue<string>() == id.ToString())!.AsObject();
                if (path.EndsWith("/delete", StringComparison.Ordinal)) original["deletedDate"] = DateTimeOffset.UtcNow;
                if (path.EndsWith("/restore", StringComparison.Ordinal)) original["deletedDate"] = null;
                if (path.EndsWith("/partial", StringComparison.Ordinal) && LastWrite is not null)
                {
                    original["favorite"] = LastWrite["favorite"]?.DeepClone();
                    original["folderId"] = LastWrite["folderId"]?.DeepClone();
                }
            }
            return new(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { CryptographicOperations.ZeroMemory(UserKey); CryptographicOperations.ZeroMemory(OrganizationKey); CryptographicOperations.ZeroMemory(_otherKey); }
            base.Dispose(disposing);
        }
    }
}
