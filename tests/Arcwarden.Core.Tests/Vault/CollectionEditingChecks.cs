using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class CollectionEditingChecks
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
        Task<string> Edit(string name, bool keepParent = true, VaultCollection? parent = null) =>
            vault.EditOrganizationCollectionAsync(Parent(), name, keepParent, parent, default);

        var original = Parent();
        var child = await vault.CreateOrganizationCollectionAsync(server.Organization, original, "Desks", default);
        var destinationId = await vault.CreateOrganizationCollectionAsync(server.Organization, null, "Teams", default);
        await vault.SyncAsync(default);
        var destination = vault.ReadItems().Collections.Single(folder => folder.Id == destinationId);
        Require(Parent().CanEdit, "A regular member with Manage may edit a shared folder.");
        await Reject(() => Edit(" ", parent: null));
        await Reject(() => Edit("Bad/label"));
        await Reject(() => Edit("Engineering"));
        await Reject(() => Edit("Self", false, Parent()));
        await Reject(() => Edit("Child", false, vault.ReadItems().Collections.Single(folder => folder.Id == child)));
        await Reject(() => Edit("Other organization", false, destination with { OrganizationId = Guid.NewGuid() }));
        server.OffboardedParent = true;
        await vault.SyncAsync(default);
        Require(!Parent().CanEdit, "Offboarded default-user names stay protected.");
        await Reject(() => Edit("Offboarded"));
        server.OffboardedParent = false;
        server.ParentIsDefault = true;
        await vault.SyncAsync(default);
        Require(!Parent().CanEdit, "Default-user collections cannot be renamed.");
        await Reject(() => Edit("My Items"));
        server.ParentIsDefault = false;
        server.ManageParent = false;
        await vault.SyncAsync(default);
        Require(!Parent().CanEdit, "A regular member needs permission to manage the target.");
        await Reject(() => Edit("No access"));
        server.EditAny = true;
        server.MembershipRole = 4;
        await vault.SyncAsync(default);
        Require(Parent().CanEdit, "The custom edit permission also permits renaming.");
        server.MismatchedUser = true;
        await vault.SyncAsync(default);
        await Reject(() => Edit("Wrong membership"));
        server.MismatchedUser = false;
        server.ManageParent = true;
        await vault.SyncAsync(default);
        server.OmitGroupsFromDetails = true;
        await Reject(() => Edit("Unknown grants"));
        server.OmitGroupsFromDetails = false;
        server.RenameParent("Concurrent update");
        await Reject(() => Edit("Stale title"));
        Require(server.Puts == 0, "Inadmissible or stale changes and incomplete permissions send no PUT.");

        await vault.SyncAsync(default);
        var name = await Edit("Product", false, destination);
        Require(name == "Teams/Product" && server.Puts == 1, "Changing the parent stores one full path.");
        var request = server.LastEdit!;
        Require(server.ReadName(request["name"]) == name && !request.ToJsonString().Contains(name, StringComparison.Ordinal)
            && request["externalId"]!.ToString() == server.ExternalId, "The write encrypts the name and retains the directory link.");
        Require(JsonNode.DeepEquals(request["users"], JsonNode.Parse(server.Users.ToJsonString())) &&
            JsonNode.DeepEquals(request["groups"], JsonNode.Parse(server.Groups.ToJsonString())),
            "The self-hosted request retains all existing users, groups, and their permission flags.");
        await vault.SyncAsync(default);
        var snapshot = vault.ReadItems();
        Require(Parent().Name == name && snapshot.Collections.Any(folder => folder.Id == child && folder.Name == "Engineering/Desks")
            && snapshot.Items.Any(item => item.Id == note && item.CollectionIds!.Contains(server.Parent)),
            "Only the requested path changes. Child paths and item membership are preserved.");

        server.DropEditReply = true;
        try
        {
            await Edit("Design");
            throw new InvalidOperationException("Expected the update result to be unconfirmed after a lost response.");
        }
        catch (VaultCollectionEditUnconfirmedException) { }
        Require(server.Puts == 2, "The request is not replayed after an ambiguous response.");
        await vault.SyncAsync(default);
        Require(Parent().Name == "Teams/Design", "Renaming keeps the existing path prefix and sync recovers a committed write.");

        using var cloud = new CollectionCreationFixture { SimulateCloud = true };
        using var cloudHttp = new HttpClient(cloud, disposeHandler: false);
        using var cloudVault = cloud.Open(new BitwardenClient(cloudHttp), account with { Server = AccountServer.UnitedStates });
        await cloudVault.EditOrganizationCollectionAsync(cloudVault.ReadItems().Collections.Single(), "Cloud fixture", true, null, default);
        Require(cloud.LastEdit!.Count == 2 && cloud.LastEdit.ContainsKey("externalId") && cloud.LastEdit.ContainsKey("name"),
            "Cloud renaming sends only metadata and lets the server retain assigned access.");
        Console.WriteLine("PASS: shared-folder metadata, permission preservation, encrypted reparenting, stale revisions and ambiguous replies.");
    }

    private static async Task Reject(Func<Task> action)
    {
        try { await action(); throw new InvalidOperationException("Invalid edit was accepted."); }
        catch (VaultInputException) { }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
