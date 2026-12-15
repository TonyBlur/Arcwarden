using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class CollectionCreationChecks
{
    internal static async Task RunAsync()
    {
        using var server = new CollectionCreationFixture();
        using var http = new HttpClient(server, disposeHandler: false);
        var account = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted,
            CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        using var vault = server.Open(new BitwardenClient(http), account);
        var scope = server.Organization;
        bool Visible() => vault.ReadItems().Organizations.SingleOrDefault()?.CanCreateCollections == true;
        Task<Guid> Create(string name, VaultCollection? parent = null) =>
            vault.CreateOrganizationCollectionAsync(scope, parent, name, default);
        var parent = vault.ReadItems().Collections.Single();
        Require(!Visible(), "Restricted regular member must not see the create action.");
        await Reject(() => Create("Denied"));

        server.LimitCreation = false;
        await vault.SyncAsync(default);
        Require(Visible(), "An unrestricted member can create a shared folder.");
        var id = await Create("Fixture root");
        VerifyWrite("Fixture root");
        await vault.SyncAsync(default);
        Require(vault.ReadItems().Collections.Any(item => item.Id == id && item.CanManage), "The created folder syncs with manage access.");

        server.LimitCreation = true;
        server.MembershipRole = 4;
        server.ExplicitPermission = true;
        await vault.SyncAsync(default);
        Require(Visible(), "An explicit custom role can create collections.");
        id = await Create("新目录", parent);
        VerifyWrite("Engineering/新目录");
        await vault.SyncAsync(default);
        Require(vault.ReadItems().Collections.Any(item => item.Id == id && item.Name == "Engineering/新目录"),
            "Nested encrypted name syncs unchanged.");

        server.RenameParent("Renamed engineering");
        await vault.SyncAsync(default);
        await Reject(() => Create("Stale", parent));
        server.ParentIsDefault = true;
        await vault.SyncAsync(default);
        await Reject(() => Create("Default child", vault.ReadItems().Collections.Single(item => item.Id == parent.Id)));
        await Reject(() => Create("Invalid/path"));
        await Reject(() => Create(new string('中', 334)));
        await Reject(() => vault.CreateOrganizationCollectionAsync(Guid.NewGuid(), null, "Wrong team", default));
        Require(server.Posts == 2, "Invalid names and stale or unauthorized targets send no POST.");

        server.ExplicitPermission = false;
        server.LimitCreation = null;
        server.LegacyLimit = false;
        server.MembershipRole = 2;
        await vault.SyncAsync(default);
        Require(Visible(), "An explicitly unrestricted legacy server remains compatible.");
        server.MismatchedUser = true;
        await vault.SyncAsync(default);
        Require(!Visible(), "A foreign user binding cannot authorize creating collections.");
        await Reject(() => Create("Wrong member"));
        server.MismatchedUser = false;
        server.MembershipRole = 1;
        server.LimitCreation = true;
        await vault.SyncAsync(default);
        Require(Visible(), "Admins can create under the organization limit.");

        server.DropReply = true;
        try { await Create("Lost reply"); throw new InvalidOperationException("Missing unconfirmed result."); }
        catch (VaultCreationUnconfirmedException) { }
        Require(server.Posts == 3, "A lost response must not retry creation.");
        server.DropReply = false;
        await vault.SyncAsync(default);
        Require(vault.ReadItems().Collections.Count(folder => folder.Name == "Lost reply") == 1, "Sync recovers the committed collection.");

        server.WrongOwnerInReply = true;
        try { await Create("Wrong owner response"); throw new InvalidOperationException("A foreign response was accepted."); }
        catch (VaultCreationUnconfirmedException) { }
        server.Disabled = true;
        await vault.SyncAsync(default);
        Require(!Visible(), "Disabled memberships lose the create action.");
        await Reject(() => Create("Revoked"));
        Require(server.Posts == 4, "Revoked memberships send no creation request.");

        Console.WriteLine("PASS: shared-folder creation, encrypted names, explicit creator access, member policies, nesting, stale destinations and unconfirmed responses.");

        void VerifyWrite(string expected)
        {
            var body = server.LastRequest!;
            var users = body["users"]!.AsArray();
            Require(server.ReadName(body["name"]) == expected && !body.ToJsonString().Contains(expected, StringComparison.Ordinal),
                "The server receives only the organization-encrypted name.");
            Require(body["groups"]!.AsArray().Count == 0 && users.Count == 1 &&
                Guid.Parse(users[0]!["id"]!.ToString()) == server.Member && users[0]!["manage"]!.GetValue<bool>(),
                "Creation grants management to the requesting membership only.");
        }
    }

    private static void Require(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private static async Task Reject(Func<Task> call)
    {
        try { await call(); throw new InvalidOperationException("Expected a preflight rejection."); }
        catch (VaultInputException) { }
    }
}
