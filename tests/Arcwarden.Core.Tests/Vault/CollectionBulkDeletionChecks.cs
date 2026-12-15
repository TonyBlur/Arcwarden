using System.Net;
using Arcwarden.Core;

internal static class CollectionBulkDeletionChecks
{
    internal static async Task RunAsync()
    {
        using var server = new CollectionCreationFixture { LimitDeletion = false };
        var child = server.AddCollection("Engineering/Child");
        var second = server.AddCollection("Marketing");
        var restricted = server.AddCollection("Restricted", manage: false);
        var unselected = server.AddCollection("Archive");
        var note = server.AddSharedNote();
        using var http = new HttpClient(server, disposeHandler: false);
        var account = new AccountProfile(Guid.NewGuid(), CollectionCreationFixture.Email, AccountServer.SelfHosted,
            CollectionCreationFixture.Server.AbsoluteUri.TrimEnd('/'));
        using var vault = server.Open(new BitwardenClient(http), account);
        VaultCollection Folder(Guid id) => vault.ReadItems().Collections.Single(folder => folder.Id == id);
        Task Delete(params VaultCollection[] targets) => vault.DeleteOrganizationCollectionsAsync(targets, default);
        var firstFolder = Folder(server.Parent);
        var secondFolder = Folder(second);

        await Reject(() => Delete());
        await Reject(() => Delete(firstFolder, firstFolder));
        await Reject(() => Delete(firstFolder, secondFolder with { OrganizationId = Guid.NewGuid() }));
        await Reject(() => Delete(firstFolder, Folder(restricted)));
        server.ParentIsDefault = true;
        await vault.SyncAsync(default);
        await Reject(() => Delete(firstFolder, secondFolder));
        server.ParentIsDefault = false;
        server.RenameParent("Renamed");
        await vault.SyncAsync(default);
        await Reject(() => Delete(firstFolder, secondFolder));
        Require(server.BatchDeletes == 0 && server.Deletes == 0, "A rejected selection must send zero deletion requests.");

        server.FailBatchAfter = 1;
        try
        {
            await Delete(Folder(server.Parent), secondFolder);
            throw new InvalidOperationException("Expected an unconfirmed result after partial server deletion.");
        }
        catch (VaultCollectionDeletionUnconfirmedException error) when (error.IsBatch
            && error.InnerException is HttpRequestException { StatusCode: HttpStatusCode.Forbidden }) { }
        Require(server.BatchDeletes == 1 && server.Deletes == 0 && server.LastBatch.SequenceEqual(new[] { server.Parent, second }),
            "The client sends exactly one batch, with no single-item fallback.");
        await vault.SyncAsync(default);
        Require(vault.ReadItems().Collections.All(folder => folder.Id != server.Parent)
            && Folder(second).Id == second && Folder(child).Name == "Engineering/Child" && server.RetainsSharedNote(note),
            "Sync exposes a surviving target, retains the unselected child, and removes only the deleted collection association.");

        server.FailBatchAfter = null;
        await Delete(Folder(second), Folder(child));
        Require(server.BatchDeletes == 2 && server.Deletes == 0 && server.LastBatch.SequenceEqual(new[] { second, child }),
            "A later batch sends only its explicitly selected folders.");
        await vault.SyncAsync(default);
        Require(vault.ReadItems().Collections.Select(folder => folder.Id).ToHashSet().SetEquals([unselected, restricted]),
            "The final snapshot contains exactly the unselected folders.");
        Console.WriteLine("PASS: organization-scoped bulk deletion, refused stale and unauthorized targets, exact ID scope and partial-response sync.");
    }

    private static async Task Reject(Func<Task> action)
    {
        try { await action(); throw new InvalidOperationException("Expected bulk deletion to fail preflight."); }
        catch (VaultInputException) { }
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
