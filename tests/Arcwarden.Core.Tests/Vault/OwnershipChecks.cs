using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class OwnershipChecks
{
    public static async Task RunAsync()
    {
        var token = CancellationToken.None;
        foreach (var mode in new (bool Wrapped, bool LegacyFile, int KeyBytes)[] { (true, false, 64), (false, true, 64), (true, true, 64), (false, true, 32), (true, true, 32) })
        {
            using var server = new OwnershipServer(mode.Wrapped, mode.LegacyFile, mode.KeyBytes);
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            var oldFile = server.Files["old-file"].ToArray();
            using (var original = new MemoryStream())
            {
                await session.DownloadAttachmentAsync(source.Id, "old-file", original, token);
                Check(original.ToArray().AsSpan().SequenceEqual(OwnershipServer.PlainFile), "Original legacy attachment must use the user key even after item-key upgrade");
            }
            await session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            var moved = session.ReadItems().Items.Single(i => i.Id == source.Id);
            Check(moved.OrganizationId == server.Organization && moved.CollectionIds!.Single() == server.CollectionA,
                "Transfer must retain the project ID and assign its organization and collections");
            Check(session.ReadPassword(source.Id) == "synthetic transfer password"
                && session.ReadPasswordHistory(source.Id).Single().Password == "synthetic previous password"
                && session.ReadEditDraft(source.Id)!.CustomFields!.Single().Value == "synthetic hidden value"
                && session.ReadEditDraft(source.Id)!.Passkeys!.Single().RelyingParty == "Synthetic RP",
                "Transfer must preserve credentials, history, hidden fields and passkeys");
            var destinationKey = BitwardenCrypto.Decrypt(server.Source["key"]!.GetValue<string>(), server.OrganizationKey);
            try
            {
                Check(!CryptographicOperations.FixedTimeEquals(destinationKey, server.UserKey)
                    && (server.SourceKey is null || !CryptographicOperations.FixedTimeEquals(destinationKey, server.SourceKey)),
                    "Transfer must use an independent project key, never the user key");
                Check(BitwardenCrypto.DecryptText(server.Source["login"]!["futureEncryptedField"]!.GetValue<string>(), destinationKey) == "synthetic future field"
                    && server.Source["login"]!["futurePlainField"]!.GetValue<string>() == "preserved metadata", "Transfer must rewrap future encrypted fields and preserve plain metadata");
            }
            finally { CryptographicOperations.ZeroMemory(destinationKey); }
            var attachment = session.ReadAttachments(source.Id).Single();
            Check(attachment.Name == "synthetic.txt", "Attachment name must survive transfer");
            using var clear = new MemoryStream();
            await session.DownloadAttachmentAsync(source.Id, attachment.Id, clear, token);
            Check(clear.ToArray().AsSpan().SequenceEqual(OwnershipServer.PlainFile), "Transferred attachment bytes must decrypt exactly");
            if (mode.LegacyFile)
                Check(attachment.Id != "old-file" && !server.Files.ContainsKey("old-file")
                    && server.Events.IndexOf("upload") < server.Events.IndexOf("delete:old-file"),
                    "Legacy files must be uploaded successfully before deleting their original slot");
            else Check(server.Files["old-file"].AsSpan().SequenceEqual(oldFile), "Modern attachment ciphertext need not be downloaded or replaced");
            Check(server.ShareBody is not null && !server.ShareBody.Contains("synthetic transfer password", StringComparison.Ordinal),
                "Transfer payload must not contain plaintext credentials");
        }

        foreach (var example in new[] { (6, "bankAccount", "accountNumber", "Synthetic account number"),
            (7, "driversLicense", "licenseNumber", "Synthetic license number"), (8, "passport", "passportNumber", "Synthetic passport number") })
        {
            using var server = new OwnershipServer(); using var http = new HttpClient(server); using var session = server.Open(http);
            server.Source["type"] = example.Item1; server.Source.Remove("login");
            server.Source[example.Item2] = new JsonObject { [example.Item3] = server.EncryptSource(example.Item4),
                ["futureSecretDate"] = server.EncryptSource("2032-02-29") };
            await session.SyncAsync(token);
            var source = session.ReadItems().Items.Single(item => item.Id == server.Personal);
            await session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            Check(session.ReadEditDraft(source.Id)!.Fields[example.Item3] == example.Item4,
                "New-type secret fields must survive organization transfer");
            var key = BitwardenCrypto.Decrypt(server.Source["key"]!.GetValue<string>(), server.OrganizationKey);
            try { Check(BitwardenCrypto.DecryptText(server.Source[example.Item2]!["futureSecretDate"]!.GetValue<string>(), key) == "2032-02-29",
                "New-type future encrypted fields must be rewrapped during organization transfer"); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        foreach (var legacyEndpoint in new[] { false, true })
        {
            using var server = new OwnershipServer { LegacyCollectionsEndpoint = legacyEndpoint };
            using var http = new HttpClient(server); using var session = server.Open(http);
            var item = session.ReadItems().Items.Single(i => i.Id == server.Shared);
            await session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.CollectionA, server.CollectionB], token);
            Check(session.ReadItems().Items.Single(i => i.Id == item.Id).CollectionIds!.Count == 2,
                "Both current and legacy collection endpoints must round-trip assignments");
            Check(server.Events.Contains(legacyEndpoint ? "collections-legacy" : "collections-v2"), "Expected collection endpoint was not used");
            item = session.ReadItems().Items.Single(i => i.Id == item.Id);
            var writes = server.Mutations;
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.ReadOnlyCollection], token));
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.HiddenCollection], token));
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.DefaultCollection], token));
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.CollectionA, server.CollectionA], token));
            Check(server.Mutations == writes, "Invalid collection changes must be rejected before mutation");
            await session.UpdateItemCollectionsAsync(item.Id, item.Modified, [], token);
            Check(!session.ReadItems().Items.Any(i => i.Id == item.Id) && session.ReadPassword(item.Id) is null,
                "Removing the final assignment must evict a project when the server withdraws access");
        }

        using (var server = new OwnershipServer { FailFinalSync = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            await RejectAsync<VaultOperationCommittedException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], token));
            Check(session.ReadPassword(source.Id) is null && !session.ReadItems().Items.Any(i => i.Id == source.Id),
                "A post-commit sync failure must never leave the old personal copy accessible");
            using var export = new MemoryStream();
            await session.ExportVaultAsync(VaultExportFormat.Json, null, export, token);
            Check(!Encoding.UTF8.GetString(export.ToArray()).Contains(source.Id.ToString(), StringComparison.Ordinal),
                "The stale copy must also be absent from exports");
        }

        using (var server = new OwnershipServer { FailShareResponseAfterCommit = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            await RejectAsync<HttpRequestException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], token));
            Check(server.Source["organizationId"]?.ToString() == server.Organization.ToString() && session.ReadPassword(source.Id) is null,
                "An ambiguous response after server commit must evict the personal copy");
            await session.SyncAsync(token);
            Check(session.ReadItems().Items.Single(i => i.Id == source.Id).OrganizationId == server.Organization,
                "A later sync must recover the authoritative organization-owned copy");
        }

        using (var server = new OwnershipServer())
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            foreach (var ids in new Guid[][] { [], [server.ReadOnlyCollection], [Guid.NewGuid()], [server.CollectionA, server.CollectionA] })
                await RejectAsync<VaultInputException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                    server.Organization, ids, token));
            server.BeforeSync = () => server.OrganizationEnabled = false;
            await RejectAsync<VaultInputException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], token));
            Check(server.Mutations == 0, "Invalid destinations and revoked membership must be rejected before any attachment or ownership write");
        }

        foreach (var duringUpload in new[] { false, true })
        {
            using var server = new OwnershipServer(wrapped: true, legacyFile: true);
            using var http = new HttpClient(server); using var session = server.Open(http);
            using var cancellation = new CancellationTokenSource();
            if (duringUpload) server.OnUpload = cancellation.Cancel;
            else server.OnDownload = cancellation.Cancel;
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            await RejectAsync<OperationCanceledException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], cancellation.Token));
            Check(server.Source["organizationId"] is null && server.Files.ContainsKey("old-file")
                && !server.Events.Contains("delete:old-file"), $"Cancellation must retain the original attachment and personal owner; upload phase={duringUpload}; events={string.Join(',', server.Events)}");
            if (!duringUpload) Check(server.Mutations == 0, "Cancellation before allocation must not mutate data");
        }

        foreach (var failure in new[] { "upload", "delete", "corrupt", "lock", "stale", "share" })
        {
            using var server = new OwnershipServer(wrapped: true, legacyFile: true);
            using var http = new HttpClient(server); using var session = server.Open(http);
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            switch (failure)
            {
                case "upload": server.FailUpload = true; break;
                case "delete": server.FailDeleteOld = true; break;
                case "corrupt": server.Files["old-file"][20] ^= 0x20; break;
                case "lock": server.OnDownload = session.Lock; break;
                case "stale": server.BeforeSync = () => server.Source["name"] = server.EncryptSource("Changed by another client"); break;
                case "share": server.FailShare = true; break;
            }
            Task Move() => session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            if (failure == "corrupt") await RejectAsync<CryptographicException>(Move);
            else if (failure is "lock" or "stale") await RejectAsync<VaultInputException>(Move);
            else await RejectAsync<HttpRequestException>(Move);
            Check(server.Source["organizationId"] is null, "A failed transfer must not claim an organization owner");
            if (failure is "upload" or "corrupt" or "lock" or "stale")
                Check(server.Files.ContainsKey("old-file") && !server.Events.Contains("delete:old-file"), "Original attachment must remain on pre-transfer failure");
            if (failure == "upload") Check(server.Source["attachments"]!.AsArray().Count == 1, "Failed upload reservation must be cleaned up");
            if (failure == "delete") Check(server.Files.Count == 2, "Both valid files must remain if old-slot deletion fails");
            if (failure is "corrupt" or "lock" or "stale") Check(server.Mutations == 0, "Authentication, lock and stale-state failures must not mutate data");
            if (failure == "share") Check(session.ReadPassword(source.Id) is null, "Ambiguous share failure must evict the stale local source");
        }
        await CheckBulkTransfersAsync(token);
        await CheckSharedCollectionAssignmentAsync(token);
        await CheckV2TransfersAsync(token);
        Console.WriteLine("PASS: bulk collection assignment, preflight, partial outcomes, and local eviction.");
        Console.WriteLine("PASS: collection assignment and access loss; modern and legacy transfers with 32/64-byte user keys; history, passkeys and future fields; attachment authentication, migration ordering, rollback, stale edits, lock, upload/delete/share failures and post-commit sync failure.");
    }

    private static async Task CheckSharedCollectionAssignmentAsync(CancellationToken token)
    {
        using (var server = new OwnershipServer())
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var targets = Targets(session, server.Personal, server.Shared);
            server.BeforeBulkCollections = () => server.SharedSource["collectionIds"]!.AsArray().Add(server.ReadOnlyCollection.ToString());
            await session.AssignItemsToCollectionsAsync(targets, server.Organization, [server.CollectionB], server.CollectionA, token);
            var items = session.ReadItems().Items;
            Check(items.Single(item => item.Id == server.Personal).CollectionIds!.SequenceEqual([server.CollectionB])
                && items.Single(item => item.Id == server.Shared).CollectionIds!.ToHashSet().SetEquals([server.CollectionB, server.ReadOnlyCollection]),
                "Mixed assignment must transfer only the personal project, preserve unrelated shared collections and remove only the scoped collection");
            Check(server.ShareRequests == 1 && server.BulkCollectionRequests == 2 && server.SyncRequests == 2
                && server.Events.Where(item => item.StartsWith("bulk-", StringComparison.Ordinal)).SequenceEqual(["bulk-add", "bulk-remove"]),
                "Shared assignment must add before removing and use one preflight and final sync");
            Check(session.ReadPassword(server.Shared) == "synthetic transfer password"
                && session.ReadPassword(server.Personal) == "synthetic transfer password",
                "Shared assignment must leave source content intact and preserve the personal project's encrypted content after transfer");
        }

        foreach (var failure in new[] { "foreign-organization", "read-only", "hidden", "foreign-default", "missing-scope", "archive", "deleted", "lock" })
        {
            using var server = new OwnershipServer();
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var targets = Targets(session, server.Personal, server.Shared);
            var organization = failure == "foreign-organization" ? Guid.NewGuid() : server.Organization;
            var collection = failure switch
            {
                "read-only" => server.ReadOnlyCollection, "hidden" => server.HiddenCollection,
                "foreign-default" => server.DefaultCollection, _ => server.CollectionB,
            };
            server.BeforeSync = failure switch
            {
                "archive" => () => server.SharedSource["archivedDate"] = "2026-11-20T01:12:00Z",
                "deleted" => () => server.SharedSource["deletedDate"] = "2026-11-20T01:12:00Z",
                "missing-scope" => () => server.SharedSource["collectionIds"] = new JsonArray(server.CollectionB.ToString()),
                "lock" => session.Lock, _ => null,
            };
            await RejectAsync<VaultInputException>(() => session.AssignItemsToCollectionsAsync(targets, organization,
                [collection], failure == "missing-scope" ? server.CollectionA : null, token));
            Check(server.Mutations == 0, $"Preflight failure must stop before any personal or shared mutation: {failure}");
        }

        foreach (var failRemoval in new[] { false, true })
        {
            using var server = new OwnershipServer();
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var personal = session.ReadItems().Items.Single(item => item.Id == server.Personal);
            await session.MoveItemToOrganizationAsync(personal.Id, personal.Modified, server.Organization, [server.CollectionA], token);
            server.FailBulkRemoval = failRemoval;
            var targets = Targets(session, server.Personal, server.Shared);
            Task Assign() => session.AssignItemsToCollectionsAsync(targets, server.Organization, [server.CollectionB], server.CollectionA, token);
            if (failRemoval)
            {
                await RejectAsync<VaultCollectionAssignmentIncompleteException>(Assign);
                Check(session.ReadItems().Items.Count == 0 && session.ReadPassword(server.Shared) is null,
                    "A lost batch response must evict all attempted copies until their access is confirmed");
                await session.SyncAsync(token);
            }
            else await Assign();
            Check(server.BulkCollectionRequests == 2 && server.ShareRequests == 1,
                "Once all targets are shared, only the two bulk operations should run");
            var expected = failRemoval ? new[] { server.CollectionA, server.CollectionB } : [server.CollectionB];
            Check(session.ReadItems().Items is { Count: 2 } items && items.All(item => item.CollectionIds!.ToHashSet().SetEquals(expected)),
                "Synchronization must reconcile the actual server result after either success or a partial write");
        }

        using (var server = new OwnershipServer())
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var first = session.ReadItems().Items.Single(item => item.Id == server.Personal);
            await session.MoveItemToOrganizationAsync(first.Id, first.Modified, server.Organization, [server.CollectionA], token);
            await session.AssignItemsToCollectionsAsync(Targets(session, server.Personal, server.Shared), server.Organization, [],
                server.CollectionA, token);
            Check(session.ReadItems().Items.Count == 0 && session.ReadPassword(server.Personal) is null
                && server.BulkCollectionRequests == 1 && server.Events.Contains("bulk-remove"),
                "Removing the last collection must evict both projects when authenticated sync no longer returns them");
        }

        using (var server = new OwnershipServer())
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var item = session.ReadItems().Items.Single(item => item.Id == server.Shared);
            server.BeforeSync = () => server.SharedSource["collectionIds"]!.AsArray().Add(server.ReadOnlyCollection.ToString());
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.CollectionB], token));
            Check(server.Mutations == 0, "Replacing one project's assignments must reject a stale collection list even without a new revision stamp");
        }

        using (var server = new OwnershipServer())
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var item = session.ReadItems().Items.Single(value => value.Id == server.Personal);
            await session.MoveItemToOrganizationAsync(item.Id, item.Modified, server.Organization, [server.CollectionA], token);
            server.RejectBulkCollections = true;
            await RejectAsync<HttpRequestException>(() => session.AssignItemsToCollectionsAsync(
                Targets(session, server.Personal, server.Shared), server.Organization, [server.CollectionB], server.CollectionA, token));
            Check(session.ReadItems().Items is { Count: 2 } items && items.All(value => value.CollectionIds!.SequenceEqual([server.CollectionA]))
                && server.BulkCollectionRequests == 1,
                "An explicit rejection must keep existing local access and stop the removal request");
        }

        Console.WriteLine("PASS: bulk same-organization and mixed assignment, delta preservation, permission and freshness checks, last-collection removal and partial-write reconciliation.");

    }

    private static (Guid, DateTimeOffset?)[] Targets(VaultSession session, params Guid[] ids) =>
        session.ReadItems().Items.Where(item => ids.Contains(item.Id)).OrderBy(item => item.OrganizationId is not null)
            .Select(item => (item.Id, item.Modified)).ToArray();

    private static async Task CheckBulkTransfersAsync(CancellationToken token)
    {
        using (var server = new OwnershipServer { SecondPersonalSource = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var targets = PersonalTargets(session);
            await session.MoveItemsToOrganizationAsync(targets, server.Organization, [server.CollectionA, server.CollectionB], token);
            Check(server.ShareRequests == 2 && server.SyncRequests == 2,
                "Modern transfers must share once per target and use one preflight and one reconciliation sync");
            var items = session.ReadItems().Items;
            Check(items.Where(item => targets.Any(target => target.Id == item.Id)).Count(item =>
                item.OrganizationId == server.Organization && item.CollectionIds!.SequenceEqual([server.CollectionA, server.CollectionB])) == 2,
                "All selected personal items must have the chosen owner and collections");
            Check(targets.All(item => session.ReadPassword(item.Id) == "synthetic transfer password"),
                "Both items must decrypt with the destination ownership");
            using var content = new MemoryStream();
            await session.DownloadAttachmentAsync(server.Personal, "old-file", content, token);
            Check(content.ToArray().AsSpan().SequenceEqual(OwnershipServer.PlainFile),
                "The shared modern attachment must remain readable");
            var firstKey = BitwardenCrypto.Decrypt(server.Source["key"]!.ToString(), server.OrganizationKey);
            var secondKey = BitwardenCrypto.Decrypt(server.SecondSource["key"]!.ToString(), server.OrganizationKey);
            try
            {
                Check(!CryptographicOperations.FixedTimeEquals(firstKey, secondKey),
                    "Each destination item must use an independent key");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(firstKey);
                CryptographicOperations.ZeroMemory(secondKey);
            }
        }

        foreach (var rejected in new[] { "revision", "permission", "prompt", "duplicate", "mixed", "collection" })
        {
            using var server = new OwnershipServer { SecondPersonalSource = true };
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var targets = PersonalTargets(session);
            var collection = server.CollectionA;
            switch (rejected)
            {
                case "revision":
                    server.BeforeSync = () => server.SecondSource["revisionDate"] = "2026-11-07T13:00:00Z";
                    break;
                case "permission":
                    server.BeforeSync = () => server.SecondSource["edit"] = false;
                    break;
                case "prompt":
                    server.BeforeSync = () => server.SecondSource["reprompt"] = 1;
                    break;
                case "duplicate":
                    targets[1] = targets[0];
                    break;
                case "mixed":
                    targets[1] = (server.Shared, targets[1].Revision);
                    break;
                case "collection":
                    collection = server.ReadOnlyCollection;
                    break;
            }
            await RejectAsync<VaultInputException>(() => session.MoveItemsToOrganizationAsync(targets, server.Organization, [collection], token));
            Check(server.Mutations == 0, $"Rejected batch preflight must leave both items untouched ({rejected})");
        }

        foreach (var unconfirmed in new[] { false, true })
        {
            using var server = new OwnershipServer { SecondPersonalSource = true, SecondShareFailure = unconfirmed
                ? HttpStatusCode.InternalServerError : HttpStatusCode.Forbidden };
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var targets = PersonalTargets(session);
            var failure = await RejectAsync<VaultOwnershipMoveIncompleteException>(() =>
                session.MoveItemsToOrganizationAsync(targets, server.Organization, [server.CollectionA], token));
            Check(failure.Moved == 1 && failure.Total == 2 && failure.Unconfirmed == unconfirmed && server.ShareRequests == 2,
                "The result must report the confirmed count and distinguish a definite rejection from a lost reply");
            Check(targets.All(target => session.ReadPassword(target.Id) is null),
                "The old personal copies of submitted items must be evicted until server reconciliation");
            await session.SyncAsync(token);
            Check(session.ReadItems().Items.Single(item => item.Id == server.Personal).OrganizationId == server.Organization
                && (session.ReadItems().Items.Single(item => item.Id == server.SecondPersonal).OrganizationId == server.Organization) == unconfirmed,
                "The synchronized owners must match the actual server state after the partial response");
        }

        using (var server = new OwnershipServer { SecondPersonalSource = true, FailFinalSync = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var targets = PersonalTargets(session);
            await RejectAsync<VaultOperationCommittedException>(() =>
                session.MoveItemsToOrganizationAsync(targets, server.Organization, [server.CollectionA], token));
            Check(server.ShareRequests == 2 && targets.All(target => session.ReadPassword(target.Id) is null),
                "A failed final sync must never make the old personal records available after confirmation");
        }

        using (var server = new OwnershipServer { SecondPersonalSource = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var targets = PersonalTargets(session);
            server.AfterFirstShare = session.Lock;
            var failure = await RejectAsync<VaultOwnershipMoveIncompleteException>(() =>
                session.MoveItemsToOrganizationAsync(targets, server.Organization, [server.CollectionA], token));
            Check(failure.Moved == 1 && server.ShareRequests == 1 && server.SecondSource["organizationId"] is null,
                "A lock between server writes must stop the remaining transfers");
        }
    }

    private static (Guid Id, DateTimeOffset? Revision)[] PersonalTargets(VaultSession session) => session.ReadItems().Items
        .Where(item => item.OrganizationId is null).Select(item => (item.Id, item.Modified)).ToArray();

    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static async Task<T> RejectAsync<T>(Func<Task> operation) where T : Exception
    {
        try { await operation(); } catch (T error) { return error; }
        throw new Exception("Expected ownership operation to fail: " + typeof(T).Name);
    }

    internal sealed class OwnershipServer : HttpMessageHandler
    {
        internal static readonly byte[] PlainFile = Encoding.UTF8.GetBytes("Synthetic attachment content\nNo real credentials or personal data.");
        internal readonly Guid Personal = Guid.NewGuid(), SecondPersonal = Guid.NewGuid(), Shared = Guid.NewGuid(), Organization = Guid.NewGuid();
        internal readonly Guid CollectionA = Guid.NewGuid(), CollectionB = Guid.NewGuid(), ReadOnlyCollection = Guid.NewGuid(),
            HiddenCollection = Guid.NewGuid(), DefaultCollection = Guid.NewGuid();
        internal readonly byte[] UserKey, OrganizationKey = RandomNumberGenerator.GetBytes(64);
        internal readonly byte[]? SourceKey;
        internal readonly JsonObject Source, SecondSource, SharedSource;
        internal bool SecondPersonalSource;
        internal int SyncRequests, ShareRequests, BulkCollectionRequests;
        internal Action? BeforeBulkCollections;
        internal bool FailBulkRemoval;
        internal bool RejectBulkCollections;
        internal HttpStatusCode? SecondShareFailure;
        internal Action? AfterFirstShare;
        internal readonly Dictionary<string, byte[]> Files = [];
        internal readonly List<string> Events = [];
        internal int Mutations;
        internal bool LegacyCollectionsEndpoint, FailFinalSync, FailUpload, FailDeleteOld, FailShare, FailShareResponseAfterCommit;
        internal bool OrganizationEnabled = true;
        internal Action? OnDownload, OnUpload, OnAllocation, BeforeSync;
        internal string? ShareBody;
        internal string? ReturnedAttachmentId;
        private readonly Guid _user = Guid.NewGuid();
        private readonly AccountProfile _account = new(Guid.NewGuid(), "ownership@example.invalid", AccountServer.SelfHosted, "https://ownership.invalid");
        private readonly string _privateKey, _organizationKey;
        private readonly JsonObject? _modernKeys;
        private readonly string _userEnvelope = "synthetic envelope";
        private bool _ownershipWritten, _sharedVisible = true;
        private int _slots;

        internal OwnershipServer(bool wrapped = true, bool legacyFile = false, int keyBytes = 64, bool modern = false)
        {
            UserKey = modern ? BitwardenCoseCrypto.CreateAccountKey() : RandomNumberGenerator.GetBytes(keyBytes);
            SourceKey = wrapped || modern ? RandomNumberGenerator.GetBytes(64) : null;
            using var rsa = RSA.Create(2048);
            if (modern)
            {
                _modernKeys = BitwardenV2AccountState.CreateRegistrationKeys(UserKey);
                _privateKey = _modernKeys["userKeyEncryptedAccountPrivateKey"]!.GetValue<string>();
                rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(_modernKeys["accountPublicKey"]!.GetValue<string>()), out _);
                var master = Rfc2898DeriveBytes.Pbkdf2("Synthetic V2 transfer"u8,
                    Encoding.UTF8.GetBytes(_account.Email), 6000, HashAlgorithmName.SHA256, 32);
                try { _userEnvelope = BitwardenCrypto.WrapUserKey(UserKey, master); }
                finally { CryptographicOperations.ZeroMemory(master); }
            }
            else
            {
                var pkcs8 = rsa.ExportPkcs8PrivateKey();
                try { _privateKey = Message(pkcs8, UserKey); }
                finally { CryptographicOperations.ZeroMemory(pkcs8); }
            }
            _organizationKey = "3." + Convert.ToBase64String(rsa.Encrypt(OrganizationKey, RSAEncryptionPadding.OaepSHA256));
            Source = modern ? BlobItem(Personal, "Synthetic source", SourceKey!) : Item(Personal, SourceKey ?? UserKey);
            Source["key"] = SourceKey is null ? null : BitwardenCrypto.WrapSymmetricKey(SourceKey, UserKey);
            if (modern)
            {
                var secondKey = RandomNumberGenerator.GetBytes(64);
                try
                {
                    SecondSource = BlobItem(SecondPersonal, "Synthetic source 2", secondKey);
                    SecondSource["key"] = BitwardenCrypto.WrapSymmetricKey(secondKey, UserKey);
                }
                finally { CryptographicOperations.ZeroMemory(secondKey); }
            }
            else
            {
                SecondSource = Item(SecondPersonal, UserKey);
                SecondSource["name"] = Text("Synthetic source 2", UserKey);
            }
            SharedSource = Item(Shared, OrganizationKey);
            SharedSource["organizationId"] = Organization.ToString();
            SharedSource["collectionIds"] = new JsonArray(CollectionA.ToString());
            var fileKey = legacyFile ? null : RandomNumberGenerator.GetBytes(64);
            try
            {
                Files["old-file"] = FileBytes(PlainFile, fileKey ?? UserKey);
                Source["attachments"] = new JsonArray((JsonNode)new JsonObject
                {
                    ["id"] = "old-file", ["fileName"] = EncryptSource("synthetic.txt"),
                    ["key"] = fileKey is null ? null : Message(fileKey, SourceKey ?? UserKey), ["size"] = Files["old-file"].Length.ToString(),
                });
            }
            finally { if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey); }
        }

        internal string EncryptSource(string value) => Text(value, SourceKey ?? UserKey);
        private static string Text(string value, byte[] key) => Message(Encoding.UTF8.GetBytes(value), key);
        private static string Message(byte[] value, byte[] key)
        {
            if (key.Length == 64) return BitwardenCrypto.EncryptMessage(value, key);
            using var aes = Aes.Create(); aes.Key = key; aes.GenerateIV();
            return "0." + Convert.ToBase64String(aes.IV) + "|" + Convert.ToBase64String(aes.EncryptCbc(value, aes.IV));
        }
        private static byte[] FileBytes(byte[] value, byte[] key)
        {
            var message = Message(value, key); var parts = message[2..].Split('|');
            using var file = new MemoryStream(); file.WriteByte((byte)(key.Length == 64 ? 2 : 0));
            file.Write(Convert.FromBase64String(parts[0]));
            if (key.Length == 64) file.Write(Convert.FromBase64String(parts[2]));
            file.Write(Convert.FromBase64String(parts[1])); return file.ToArray();
        }
        private static JsonObject Item(Guid id, byte[] key) => new()
        {
            ["id"] = id.ToString(), ["name"] = Text("Synthetic source", key), ["type"] = 1, ["edit"] = true, ["viewPassword"] = true,
            ["revisionDate"] = "2026-11-07T12:00:00Z", ["reprompt"] = 0,
            ["login"] = new JsonObject { ["username"] = Text("synthetic user", key), ["password"] = Text("synthetic transfer password", key),
                ["futureEncryptedField"] = Text("synthetic future field", key), ["futurePlainField"] = "preserved metadata",
                ["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject { ["rpName"] = Text("Synthetic RP", key), ["userName"] = Text("Synthetic passkey user", key), ["keyValue"] = Text("synthetic passkey private material", key) }) },
            ["fields"] = new JsonArray((JsonNode)new JsonObject { ["name"] = Text("Hidden", key), ["value"] = Text("synthetic hidden value", key), ["type"] = 1 }),
            ["passwordHistory"] = new JsonArray((JsonNode)new JsonObject { ["password"] = Text("synthetic previous password", key) }),
        };

        private static JsonObject BlobItem(Guid id, string name, byte[] key)
        {
            var content = new JsonObject
            {
                ["name"] = name,
                ["notes"] = "Synthetic encrypted transfer note",
                ["typeData"] = new JsonObject
                {
                    ["type"] = "login", ["username"] = "synthetic user", ["password"] = "synthetic transfer password",
                    ["totp"] = "JBSWY3DPEHPK3PXP", ["passwordRevisionDate"] = "2026-11-07T11:50:00Z",
                    ["uris"] = new JsonArray((JsonNode)new JsonObject { ["uri"] = "https://transfer.example.invalid/", ["match"] = 2 }),
                    ["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject
                    {
                        ["credentialId"] = "synthetic credential", ["keyType"] = "public-key",
                        ["keyAlgorithm"] = "ECDSA", ["keyCurve"] = "P-256", ["keyValue"] = "synthetic passkey private material",
                        ["rpId"] = "transfer.example.invalid", ["rpName"] = "Synthetic RP", ["userName"] = "Synthetic passkey user",
                        ["counter"] = 1, ["discoverable"] = true, ["creationDate"] = "2026-11-07T11:00:00Z",
                    }),
                },
                ["fields"] = new JsonArray((JsonNode)new JsonObject { ["name"] = "Hidden", ["value"] = "synthetic hidden value", ["type"] = 1 }),
                ["passwordHistory"] = new JsonArray((JsonNode)new JsonObject { ["password"] = "synthetic previous password", ["lastUsedDate"] = "2026-11-07T10:00:00Z" }),
            };
            return new JsonObject
            {
                ["id"] = id.ToString(), ["type"] = 1, ["edit"] = true, ["viewPassword"] = true,
                ["revisionDate"] = "2026-11-07T12:00:00Z", ["reprompt"] = 0,
                ["data"] = BitwardenCipherBlob.Seal(content, key),
            };
        }

        internal void AddUnknownBlobField()
        {
            using var blob = BitwardenCipherBlob.Open(Source["data"]!.GetValue<string>(), SourceKey!, "login");
            var content = blob.CloneContent();
            content["unknownField"] = "synthetic unknown top-level content";
            Source["data"] = BitwardenCipherBlob.Seal(content, SourceKey!);
        }

        internal VaultSession Open(HttpClient http) => new(new BitwardenClient(http), _account, "synthetic ownership token", null,
            new VaultSnapshot(_user, Snapshot()), UserKey.ToArray(), _userEnvelope,
            unlockKdf: _modernKeys is null ? null : new KdfParameters(0, 6000, 0, 0, _account.Email),
            v2Keys: _modernKeys is null ? null : V2AccountKeys.Parse(JsonElement.Parse(AccountKeys().ToJsonString())));

        private JsonObject AccountKeys() => new() { ["accountKeys"] = _modernKeys?.DeepClone() };

        private JsonElement Snapshot()
        {
            var collections = new JsonArray();
            foreach (var id in new[] { CollectionA, CollectionB, ReadOnlyCollection, HiddenCollection, DefaultCollection })
                collections.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["organizationId"] = Organization.ToString(),
                    ["name"] = Text("Collection " + id.ToString("N")[..4], OrganizationKey), ["readOnly"] = id == ReadOnlyCollection,
                    ["hidePasswords"] = id == HiddenCollection, ["type"] = id == DefaultCollection ? 1 : 0 });
            var ciphers = new JsonArray();
            if (Source["organizationId"] is null || Source["collectionIds"]!.AsArray().Count > 0)
                ciphers.Add(Source.DeepClone());
            if (SecondPersonalSource) ciphers.Add(SecondSource.DeepClone());
            if (_sharedVisible) ciphers.Add(SharedSource.DeepClone());
            using var document = JsonDocument.Parse(new JsonObject
            {
                ["profile"] = new JsonObject { ["id"] = _user.ToString(), ["email"] = _account.Email, ["key"] = _userEnvelope,
                    ["privateKey"] = _modernKeys is null ? _privateKey : null, ["accountKeys"] = _modernKeys?.DeepClone(),
                    ["organizations"] = new JsonArray((JsonNode)new JsonObject { ["id"] = Organization.ToString(),
                        ["name"] = "Synthetic team", ["key"] = _organizationKey, ["status"] = 2, ["enabled"] = OrganizationEnabled }) },
                ["userDecryption"] = _modernKeys is null ? null : new JsonObject { ["userKeyId"] = BitwardenCoseCrypto.KeyId(UserKey) },
                ["ciphers"] = ciphers, ["collections"] = collections, ["folders"] = new JsonArray(),
            }.ToJsonString()); return document.RootElement.Clone();
        }
        private static HttpResponseMessage Json(JsonNode body) => new(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
        private static HttpResponseMessage Empty() => new(HttpStatusCode.NoContent);
        private static HttpResponseMessage Failure() => new(HttpStatusCode.InternalServerError) { Content = new StringContent("{}") };
        private void Advance() => Source["revisionDate"] = DateTimeOffset.UtcNow.ToString("O");

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "ownership.invalid") throw new Exception("Unexpected ownership test destination");
            var path = request.RequestUri.AbsolutePath;
            if (path == "/api/accounts/keys" && _modernKeys is not null) return Json(AccountKeys());
            if (path == "/api/sync")
            {
                SyncRequests++;
                var action = BeforeSync; BeforeSync = null; action?.Invoke();
                if (FailFinalSync && _ownershipWritten) return Failure();
                return new(HttpStatusCode.OK) { Content = new StringContent(Snapshot().GetRawText(), Encoding.UTF8, "application/json") };
            }
            if (path.StartsWith("/files/", StringComparison.Ordinal))
            {
                OnDownload?.Invoke(); return new(HttpStatusCode.OK) { Content = new ByteArrayContent(Files[path[7..]]) };
            }
            if (path == "/api/ciphers/bulk-collections" && request.Method == HttpMethod.Post)
            {
                Mutations++;
                BulkCollectionRequests++;
                var hook = BeforeBulkCollections;
                BeforeBulkCollections = null;
                hook?.Invoke();
                var raw = await request.Content!.ReadAsStringAsync(cancellation);
                var payload = JsonNode.Parse(raw)!.AsObject();
                Check(payload.Count == 4 && payload["organizationId"]!.ToString() == Organization.ToString()
                    && !raw.Contains("synthetic", StringComparison.OrdinalIgnoreCase),
                    "Bulk assignment must send only target IDs and the operation, with no encrypted item rewrite or vault fields");
                var removal = payload["removeCollections"]!.GetValue<bool>();
                Events.Add(removal ? "bulk-remove" : "bulk-add");
                if (RejectBulkCollections) return new(HttpStatusCode.Forbidden);
                if (removal && FailBulkRemoval) return Failure();
                var collections = payload["collectionIds"]!.AsArray().Select(node => node!.ToString()).ToArray();
                var objects = new[] { Source, SecondSource, SharedSource }.ToDictionary(item => item["id"]!.ToString());
                foreach (var cipherId in payload["cipherIds"]!.AsArray().Select(node => node!.ToString()))
                {
                    var item = objects[cipherId];
                    Check(item["organizationId"]!.ToString() == Organization.ToString(), "Expected a shared project in a bulk mutation");
                    var current = item["collectionIds"]!.AsArray().Select(node => node!.ToString());
                    item["collectionIds"] = new JsonArray((removal ? current.Except(collections) : current.Union(collections))
                        .Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
                }
                _sharedVisible = SharedSource["collectionIds"]!.AsArray().Count > 0;
                _ownershipWritten = true;
                return Empty();
            }
            var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4 || parts[1] != "ciphers") throw new Exception("Unexpected ownership API request");
            if (parts[3].StartsWith("collections", StringComparison.Ordinal))
            {
                if (LegacyCollectionsEndpoint && parts[3] == "collections_v2") return new(HttpStatusCode.NotFound);
                Mutations++; Events.Add(parts[3] == "collections_v2" ? "collections-v2" : "collections-legacy");
                var payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                SharedSource["collectionIds"] = payload["collectionIds"]!.DeepClone();
                _sharedVisible = SharedSource["collectionIds"]!.AsArray().Count > 0; _ownershipWritten = true;
                return Empty();
            }
            if (parts[3] == "share")
            {
                Mutations++;
                ShareRequests++;
                ShareBody = await request.Content!.ReadAsStringAsync(cancellation);
                if (FailShare) return Failure();
                var second = Guid.Parse(parts[2]) == SecondPersonal;
                if (second && SecondShareFailure is HttpStatusCode.Forbidden) return new(HttpStatusCode.Forbidden);
                var source = second ? SecondSource : Source;
                var envelope = JsonNode.Parse(ShareBody)!.AsObject();
                var cipher = envelope["cipher"]!.AsObject();
                Check(DateTimeOffset.Parse(cipher["lastKnownRevisionDate"]!.ToString()) == DateTimeOffset.Parse(source["revisionDate"]!.ToString()),
                    "Transfer must send the latest post-migration revision");
                // The field-based share replaces the previous whole-item payload.
                if (cipher["data"] is null) source.Remove("data");
                foreach (var pair in cipher) if (pair.Key != "attachments2") source[pair.Key] = pair.Value?.DeepClone();
                if (cipher["attachments2"] is JsonObject metadata)
                    foreach (var record in source["attachments"]!.AsArray().OfType<JsonObject>())
                    {
                        var update = metadata[record["id"]!.ToString()]!.AsObject();
                        record["fileName"] = update["fileName"]!.DeepClone(); record["key"] = update["key"]!.DeepClone();
                    }
                source["collectionIds"] = envelope["collectionIds"]!.DeepClone();
                source["revisionDate"] = DateTimeOffset.UtcNow.ToString("O");
                _ownershipWritten = true;
                if (!second) AfterFirstShare?.Invoke();
                return FailShareResponseAfterCommit || second && SecondShareFailure is HttpStatusCode.InternalServerError
                    ? Failure() : Empty();
            }
            if (parts[3] != "attachment" || parts.Length != 5) throw new Exception("Unexpected attachment route");
            var attachment = parts[4]; var records = Source["attachments"]!.AsArray();
            if (request.Method == HttpMethod.Get) return Json(new JsonObject { ["id"] = attachment, ["url"] = "https://ownership.invalid/files/" + attachment });
            Mutations++;
            if (request.Method == HttpMethod.Post && attachment == "v2")
            {
                Events.Add("allocate");
                var allocation = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                var id = "upgraded-" + ++_slots; allocation["id"] = id; records.Add((JsonNode)allocation); Advance();
                OnAllocation?.Invoke();
                return Json(new JsonObject { ["attachmentId"] = ReturnedAttachmentId ?? id, ["fileUploadType"] = 0 });
            }
            if (request.Method == HttpMethod.Post)
            {
                if (FailUpload) return Failure();
                var data = await request.Content!.ReadAsByteArrayAsync(cancellation);
                var boundary = request.Content.Headers.ContentType!.Parameters.Single(p => p.Name == "boundary").Value!.Trim('"');
                var start = data.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
                var end = data.AsSpan().LastIndexOf(Encoding.ASCII.GetBytes("\r\n--" + boundary));
                Check(start >= 4 && end > start, "Synthetic multipart upload framing is invalid");
                Files[attachment] = data.AsSpan(start, end - start).ToArray(); Events.Add("upload"); OnUpload?.Invoke(); return Empty();
            }
            if (request.Method == HttpMethod.Delete)
            {
                if (attachment == "old-file" && FailDeleteOld) return Failure();
                if (attachment == "old-file") Check(Events.Contains("upload"), "Original file was deleted before uploading its replacement");
                Events.Add("delete:" + attachment);
                records.Remove(records.Single(r => r!["id"]!.ToString() == attachment)); Files.Remove(attachment); Advance(); return Empty();
            }
            throw new Exception("Unexpected ownership request method");
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) { CryptographicOperations.ZeroMemory(UserKey); CryptographicOperations.ZeroMemory(OrganizationKey); if (SourceKey is not null) CryptographicOperations.ZeroMemory(SourceKey); }
            base.Dispose(disposing);
        }
    }
}
