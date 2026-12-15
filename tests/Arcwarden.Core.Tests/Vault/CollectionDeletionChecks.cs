using Arcwarden.Core;

internal static class CollectionDeletionChecks
{
    internal static async Task RunAsync()
    {
        using var server = new CollectionCreationFixture { LimitCreation = false };
        using var http = new HttpClient(server, disposeHandler: false);
        var account = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted,
            CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        var note = server.AddSharedNote();
        using var vault = server.Open(new BitwardenClient(http), account);
        VaultCollection Parent() => vault.ReadItems().Collections.Single(folder => folder.Id == server.Parent);
        Task Delete(VaultCollection target) => vault.DeleteOrganizationCollectionAsync(target, default);

        var original = Parent();
        Require(!original.CanDelete, "Restricted membership must hide deletion even with manage access.");
        await Reject(() => Delete(original));
        server.LimitDeletion = null;
        server.LegacyLimit = false;
        await vault.SyncAsync(default);
        Require(Parent().CanDelete, "A managed shared folder can be deleted under the explicitly unrestricted legacy policy.");
        await Reject(() => Delete(Parent() with { OrganizationId = Guid.NewGuid() }));

        server.ManageParent = false;
        await vault.SyncAsync(default);
        Require(!Parent().CanDelete, "Unrestricted deletion still requires management of the target.");
        await Reject(() => Delete(original));

        server.LimitDeletion = true;
        server.MembershipRole = 1;
        server.AllowAdminsAll = true;
        await vault.SyncAsync(default);
        Require(Parent().CanDelete, "The organization can grant global deletion to admins.");
        server.ParentIsDefault = true;
        await vault.SyncAsync(default);
        Require(!Parent().CanDelete, "Global rights cannot authorize deletion of a default shared folder.");
        await Reject(() => Delete(original));

        server.ParentIsDefault = false;
        server.MembershipRole = 4;
        server.DeleteAny = true;
        await vault.SyncAsync(default);
        Require(Parent().CanDelete, "Explicit custom-role permission can allow deletion across the organization.");
        server.MismatchedUser = true;
        await vault.SyncAsync(default);
        Require(!Parent().CanDelete, "A foreign user binding blocks explicit privileges.");
        await Reject(() => Delete(original));

        server.MismatchedUser = false;
        server.RenameParent("Renamed engineering");
        await vault.SyncAsync(default);
        await Reject(() => Delete(original));
        Require(server.Deletes == 0, "Every refused attempt must stop before sending DELETE.");

        var child = await vault.CreateOrganizationCollectionAsync(server.Organization, Parent(), "Desks", default);
        await vault.SyncAsync(default);
        server.DenyDeletionAtServer = true;
        try
        {
            await Delete(Parent());
            throw new InvalidOperationException("An explicit server rejection must never look like a successful deletion.");
        }
        catch (HttpRequestException error) when (error.StatusCode == System.Net.HttpStatusCode.NotFound) { }
        Require(server.Deletes == 1, "A definitive server denial must not retry DELETE.");
        await vault.SyncAsync(default);
        Require(Parent().Id == server.Parent, "The denied deletion retains the folder.");
        server.DenyDeletionAtServer = false;
        server.DropDeleteReply = true;
        try
        {
            await Delete(Parent());
            throw new InvalidOperationException("A dropped response must be reported as unconfirmed.");
        }
        catch (VaultCollectionDeletionUnconfirmedException) { }
        Require(server.Deletes == 2 && server.LastDeleted == server.Parent, "An ambiguous response must never retry DELETE.");
        await vault.SyncAsync(default);
        var snapshot = vault.ReadItems();
        Require(snapshot.Collections.All(folder => folder.Id != server.Parent) &&
            snapshot.Collections.Any(folder => folder.Id == child && folder.Name == "Renamed engineering/Desks"),
            "Sync removes the deleted parent and keeps the surviving nested collection.");
        Require(server.RetainsSharedNote(note), "The mock server retains the note and removes only its deleted membership.");
        Console.WriteLine("PASS: collection deletion policies, default collection protection, stale targeting, single write, and sync after an ambiguous response.");
    }

    private static async Task Reject(Func<Task> operation)
    {
        try { await operation(); throw new InvalidOperationException("Expected collection deletion to fail preflight."); }
        catch (VaultInputException) { }
    }

    private static void Require(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }
}
