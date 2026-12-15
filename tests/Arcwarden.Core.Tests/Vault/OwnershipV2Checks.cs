using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class OwnershipChecks
{
    private static async Task CheckV2TransfersAsync(CancellationToken token)
    {
        using (var server = new OwnershipServer(modern: true))
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(item => item.Id == server.Personal);
            var before = server.Files["old-file"].ToArray();
            await session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            var moved = session.ReadItems().Items.Single(item => item.Id == source.Id);
            Check(moved.OrganizationId == server.Organization && moved.CollectionIds!.SequenceEqual([server.CollectionA])
                && moved.HasTotp && session.AccountSecurityVersion == 2, "Move the same V2 item ID into the chosen organization.");
            var draft = session.ReadEditDraft(moved.Id)!;
            Check(draft.Websites!.Single().Address == "https://transfer.example.invalid/"
                && draft.CustomFields!.Single().Value == "synthetic hidden value"
                && draft.Passkeys!.Single().RelyingParty == "Synthetic RP"
                && session.ReadPassword(moved.Id) == "synthetic transfer password"
                && session.ReadPasswordHistory(moved.Id).Single().Password == "synthetic previous password",
                "Credentials, URI, protected fields, password history and passkey must survive the V2 transfer.");
            var wire = JsonNode.Parse(server.ShareBody!)!["cipher"]!;
            Check(wire["data"] is null && wire["encryptedByKeyId"] is null
                && wire["login"]!["passwordRevisionDate"]!.ToString() == "2026-11-07T11:50:00Z"
                && !wire.ToJsonString().Contains("synthetic passkey private material", StringComparison.Ordinal),
                "The organization payload uses encrypted fields and preserves the server-readable password revision date.");
            var destinationKey = BitwardenCrypto.UnwrapSymmetricKey(wire["key"]!.ToString(), server.OrganizationKey);
            try
            {
                Check(!CryptographicOperations.FixedTimeEquals(destinationKey, server.SourceKey!)
                    && BitwardenCrypto.DecryptText(wire["login"]!["fido2Credentials"]![0]!["keyValue"]!.ToString(), destinationKey)
                    == "synthetic passkey private material", "Passkey material must be encrypted under the new shared item key.");
            }
            finally { CryptographicOperations.ZeroMemory(destinationKey); }
            Check(server.Files.Count == 1 && server.Files["old-file"].AsSpan().SequenceEqual(before)
                && session.ReadAttachments(moved.Id).Single().Name == "synthetic.txt",
                "A keyed attachment should keep the same encrypted file and only rewrap its metadata.");
            using var file = new MemoryStream();
            await session.DownloadAttachmentAsync(moved.Id, "old-file", file, token);
            Check(file.ToArray().AsSpan().SequenceEqual(OwnershipServer.PlainFile), "The moved file bytes must still decrypt.");
        }

        using (var server = new OwnershipServer(modern: true) { SecondPersonalSource = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var targets = Targets(session, server.Personal, server.SecondPersonal);
            await session.MoveItemsToOrganizationAsync(targets, server.Organization, [server.CollectionB], token);
            Check(server.ShareRequests == 2 && session.ReadItems().Items
                .Where(item => item.Id == server.Personal || item.Id == server.SecondPersonal)
                .Count(item => item.OrganizationId == server.Organization && item.CollectionIds!.SequenceEqual([server.CollectionB])) == 2,
                "A multi-item V2 transfer must retain both item IDs and the intended collection.");
        }

        using (var server = new OwnershipServer(modern: true))
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            await session.AssignItemsToCollectionsAsync(Targets(session, server.Personal, server.Shared), server.Organization,
                [server.CollectionB], null, token);
            var items = session.ReadItems().Items;
            Check(server.ShareRequests == 1 && server.BulkCollectionRequests == 1
                && items.Single(item => item.Id == server.Personal).CollectionIds!.SequenceEqual([server.CollectionB])
                && items.Single(item => item.Id == server.Shared).CollectionIds!.ToHashSet().SetEquals([server.CollectionA, server.CollectionB]),
                "Mixed V2 selection must share the personal item and retain the shared item's existing collection.");
        }

        foreach (var unsupported in new[] { "unknown-format", "unkeyed-file", "revoked" })
        {
            using var server = new OwnershipServer(modern: true);
            if (unsupported == "unknown-format") server.AddUnknownBlobField();
            if (unsupported == "unkeyed-file") server.Source["attachments"]![0]!["key"] = null;
            if (unsupported == "revoked") server.BeforeSync = () => server.OrganizationEnabled = false;
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var source = session.ReadItems().Items.Single(item => item.Id == server.Personal);
            await RejectAsync<VaultInputException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization,
                [server.CollectionA], token));
            Check(server.Mutations == 0 && server.Source["organizationId"] is null,
                $"Do not mutate the source when transfer is blocked by {unsupported}.");
        }

        using (var server = new OwnershipServer(modern: true) { SecondPersonalSource = true, SecondShareFailure = HttpStatusCode.InternalServerError })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var targets = Targets(session, server.Personal, server.SecondPersonal);
            var partial = await RejectAsync<VaultOwnershipMoveIncompleteException>(() =>
                session.MoveItemsToOrganizationAsync(targets, server.Organization, [server.CollectionA], token));
            Check(partial.Moved == 1 && partial.Unconfirmed && server.ShareRequests == 2
                && session.ReadPassword(server.Personal) is null && session.ReadPassword(server.SecondPersonal) is null,
                "An incomplete V2 transfer must evict the prior personal ciphertexts and never retry automatically.");
            await session.SyncAsync(token);
            Check(session.ReadItems().Items.Count(item => item.OrganizationId == server.Organization) == 3,
                "Signed sync must restore the two transferred V2 items and existing shared item.");
        }
        Console.WriteLine("PASS: signed V2 ownership transfers preserve protected fields and keyed attachments, check destination access, and recover from partial outcomes.");
    }
}
