using System.Security.Cryptography;
using Arcwarden.Core;

internal static class OrganizationV2Checks
{
    internal static async Task RunAsync()
    {
        using var server = new OrganizationChecks.OrganizationServer(modern: true);
        using var http = new HttpClient(server, disposeHandler: false);
        using var session = server.Open(http);
        await session.SyncAsync(default);

        Check(session.AccountSecurityVersion == 2 && !session.CanWriteLegacyActions
            && session.ReadPassword(server.Editable) == "fixture org password", "The V2 account must open the RSA-wrapped organization key.");
        var original = session.ReadItems().Items.Single(item => item.Id == server.Editable);
        var legacy = session.ReadItems().Items.Single(item => item.Id == server.Legacy);
        Check(original.CanClone && original.CanEditAttachments && !original.CanDelete
            && !legacy.Editable && !legacy.CanDelete && session.ReadPassword(server.Legacy) == "fixture legacy password",
            "Organization permissions and authenticated field-key requirements must apply independently of account version.");

        var before = server.Cipher(server.Editable);
        var originalBinding = before["key"]!.ToString();
        var password = before["login"]!["password"]!.ToString();
        var draft = session.ReadEditDraft(server.Editable)!;
        await session.UpdateItemAsync(draft with
        {
            Fields = new Dictionary<string, string>(draft.Fields) { ["name"] = "Updated organization project" },
        }, default);
        Check(server.LastWrite!["key"]!.ToString() == originalBinding
            && server.LastWrite["data"] is null && server.LastWrite["login"]!["password"]!.ToString() == password,
            "Editing a shared record must retain its item key, unrelated ciphertext and field-based format.");
        await session.SyncAsync(default);

        var hiddenDraft = session.ReadEditDraft(server.Hidden)!;
        var hiddenCiphertext = server.Cipher(server.Hidden)["login"]!["password"]!.ToString();
        Check(hiddenDraft.SecretsHidden && session.ReadPassword(server.Hidden) is null, "Hidden credentials remain hidden.");
        await session.UpdateItemAsync(hiddenDraft with
        {
            Fields = new Dictionary<string, string>(hiddenDraft.Fields) { ["notes"] = "Public team note" },
        }, default);
        Check(server.LastWrite!["login"]!["password"]!.ToString() == hiddenCiphertext, "A restricted edit must preserve the hidden ciphertext.");
        await session.SyncAsync(default);

        await session.ModifyItemAsync(server.ReadOnly, VaultMutation.Favorite, default);
        var writes = server.Writes;
        await Reject(() => session.ModifyItemAsync(server.Editable, VaultMutation.Trash, default));
        await Reject(() => session.ModifyItemAsync(server.Legacy, VaultMutation.Trash, default));
        Check(server.Writes == writes, "Missing delete rights and unauthenticated legacy organization keys must never write.");

        var collection = session.ReadItems().Collections.Single(folder => folder.Id == server.AlternateCollection);
        var clone = session.ReadCloneDraft(session.ReadClonePreview(server.Editable)!)! with { CollectionIds = [collection.Id] };
        await session.CreateItemAsync(clone, default);
        var cloned = server.Created;
        var payload = server.LastWrite!;
        Check(payload["organizationId"]!.ToString() == server.Organization.ToString() && payload["data"] is null
            && payload["key"]!.ToString() != originalBinding, "A shared clone is field encrypted under a new item key.");
        var copiedKey = BitwardenCrypto.UnwrapSymmetricKey(payload["key"]!.GetValue<string>(), server.OrganizationKey);
        try
        {
            Check(BitwardenCrypto.DecryptText(payload["login"]!["password"]!.GetValue<string>(), copiedKey) == "fixture org password",
                "The copied password must decrypt with the organization item-key envelope.");
        }
        finally { CryptographicOperations.ZeroMemory(copiedKey); }
        await session.SyncAsync(default);

        await session.UpdateItemCollectionsAsync(server.Editable, session.ReadItems().Items.Single(item => item.Id == server.Editable).Modified,
            [collection.Id], default);
        var items = session.ReadItems().Items;
        Check(items.Single(item => item.Id == server.Editable).CollectionIds!.SequenceEqual([collection.Id])
            && session.AccountSecurityVersion == 2, "Collection changes must resync and verify the V2 account state.");
        var targets = items.Where(item => item.Id == server.Editable || item.Id == cloned).Select(item => (item.Id, item.Modified)).ToArray();
        await session.AssignItemsToCollectionsAsync(targets, server.Organization, [server.Collection], null, default);
        Check(session.ReadItems().Items.Where(item => item.Id == server.Editable || item.Id == cloned)
            .All(item => item.CollectionIds!.ToHashSet().SetEquals([server.Collection, collection.Id])),
            "Batch collection assignment must preserve existing membership and add the selected collection.");

        await session.ModifyItemAsync(cloned, VaultMutation.Trash, default);
        await session.SyncAsync(default);
        Check(session.ReadItems().Items.Single(item => item.Id == cloned).IsDeleted, "Organization trash should sync for a V2 account.");
        await session.ModifyItemAsync(cloned, VaultMutation.Restore, default);
        await session.SyncAsync(default);
        Check(!session.ReadItems().Items.Single(item => item.Id == cloned).IsDeleted, "Organization restore should sync for a V2 account.");

        await session.CreateItemAsync(VaultSession.NewDraft(2) with { Fields = new Dictionary<string, string>
            { ["name"] = "Personal V2 project", ["notes"] = "Fixture text" } }, default);
        Check(server.LastWrite!["data"] is not null && server.LastWrite["name"] is null,
            "Personal items must continue using the V2 blob format.");

        server.Revoke();
        await session.SyncAsync(default);
        Check(session.ReadItems().Items.All(item => item.OrganizationId != server.Organization), "Revoked organization records must disappear.");
        writes = server.Writes;
        await Reject(() => session.UpdateItemAsync(draft, default));
        Check(server.Writes == writes, "Stale access must not cause a server write.");

        await VerifyCollectionManagement();
        Console.WriteLine("PASS: signed V2 accounts preserve organization field encryption, scoped writes, signed sync and separate personal blobs.");
    }

    private static async Task VerifyCollectionManagement()
    {
        using var server = new CollectionCreationFixture(modern: true) { MembershipRole = 0, AllowAdminsAll = true };
        using var http = new HttpClient(server, disposeHandler: false);
        var profile = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted, CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        using var session = server.Open(new BitwardenClient(http), profile);
        await session.SyncAsync(default);
        Check(session.ReadItems().Organizations.Single().CanCreateCollections, "A V2 identity should see organization folder management.");
        var parent = session.ReadItems().Collections.Single();
        var root = await session.CreateOrganizationCollectionAsync(server.Organization, parent, "Modern member", default);
        await session.SyncAsync(default);
        var folder = session.ReadItems().Collections.Single(value => value.Id == root);
        Check(folder.Name == "Engineering/Modern member" && server.ReadName(server.LastRequest!["name"]) == folder.Name,
            "The nested folder name must be encrypted with the organization key.");
        await session.EditOrganizationCollectionAsync(folder, "Renamed", true, null, default);
        await session.SyncAsync(default);
        folder = session.ReadItems().Collections.Single(value => value.Id == root);
        Check(folder.Name == "Engineering/Renamed", "The edited path must round-trip.");
        var basis = await session.ReadCollectionAccessAsync(folder, default);
        var added = basis.Directory.Single(value => value.Id.Id == server.NewAccessMember);
        var grant = new CollectionGrant(added.Id, ReadOnly: true, HidePasswords: false, Manage: false);
        await session.SaveCollectionAccessAsync(basis, [.. basis.Grants, grant], default);
        Check((await session.ReadCollectionAccessAsync(folder, default)).Grants.Contains(grant), "A V2 account must save and read back organization grants.");
        await session.DeleteOrganizationCollectionAsync(folder, default);
        await session.SyncAsync(default);
        Check(session.ReadItems().Collections is [{ Name: "Engineering" }] && session.AccountSecurityVersion == 2,
            "Deleting the nested folder must preserve its parent and the V2 security state.");
    }

    private static async Task Reject(Func<Task> action)
    {
        try { await action(); }
        catch (VaultInputException) { return; }
        throw new InvalidOperationException("Expected the unauthorized organization write to be refused.");
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }
}
