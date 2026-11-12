using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifyItemSendsAsync(VaultSession session, V2Server server, Guid id)
    {
        var cancellation = CancellationToken.None;
        var sends = server.Sends;
        using var official = Fixture("v2-sdk-item-send");
        var seed = JsonNode.Parse(official.RootElement.Object("send").GetRawText())!.AsObject();
        var seedId = Guid.Parse(seed["id"]!.GetValue<string>());
        var seedItem = Guid.Parse(seed["data"]!["metadata"]!["itemId"]!.GetValue<string>());
        var seedData = seed["data"]!.DeepClone();
        sends.Records.Add(seedId, seed);
        var entry = (await session.ListItemSendsAsync(seedItem, cancellation)).Single();
        var seedLink = await session.SendLinkAsync(seedId, cancellation);
        Assert(entry is { Type: 2, SharedItemId: var source, Recipients: "recipient@example.invalid" }
            && source == seedItem && seedLink.EndsWith("/" + official.RootElement.Text("secret"), StringComparison.Ordinal),
            "Owner APIs can list and link a type-2 Send produced by the official SDK");
        var seedDraft = await session.ReadSendDraftAsync(seedId, cancellation);
        Assert(seedDraft.Audience == SendAudience.Email && seedDraft.PrivateNote == "Private SDK item note",
            "Editing an SDK Item Send loads its email verification and private note");
        var edited = seedDraft with { DeletesAt = DateTimeOffset.UtcNow.AddDays(7), PrivateNote = "Updated share note", MaxViews = 4, HideEmail = true };
        await ExpectSendInput(() => session.UpdateSendAsync(edited, new SendAccessUpdate(SendAudience.Anyone), cancellation));
        await ExpectSendInput(() => session.UpdateSendAsync(edited, new SendAccessUpdate(SendAudience.Password, NewPassword: "synthetic"), cancellation));
        await ExpectSendInput(() => session.RemoveSendPasswordAsync(seedId, cancellation));
        Assert(sends.LastWrite is null && seed["authType"]?.GetValue<int>() == 0,
            "An Item Send cannot switch away from email verification");
        await session.UpdateSendAsync(edited, new SendAccessUpdate(SendAudience.Email, "next@example.invalid"), cancellation);
        Assert(JsonNode.DeepEquals(seedData, sends.LastWrite!["data"]) && JsonNode.DeepEquals(seedData, seed["data"])
            && await session.SendLinkAsync(seedId, cancellation) == seedLink,
            "The exact encrypted SDK snapshot and share URL survive an owner edit");
        var reread = await session.ReadSendDraftAsync(seedId, cancellation);
        Assert(reread is { Recipients: "next@example.invalid", MaxViews: 4, PrivateNote: "Updated share note", HideEmail: true },
            "Owner edits update recipient, view, private note and privacy settings");
        await session.DeleteSendAsync(seedId, cancellation);
        Assert((await session.ListItemSendsAsync(seedItem, cancellation)).Length == 0, "Revoking a type-2 Send removes the link");

        var item = session.ReadItems().Items.Single(item => item.Id == id);
        Assert(!item.CanShare, "The item share command is hidden without a premium entitlement");
        await ExpectInput(() => session.ShareItemAsync(id, item.Modified, "one@example.invalid", TimeSpan.FromDays(7), false, cancellation));
        server.SendPremium = true;
        server.PolicyFixtures.Add(new JsonObject
        {
            ["type"] = 21, ["enabled"] = true, ["data"] = new JsonObject { ["whoCanAccess"] = 1 },
        });
        await session.SyncAsync(cancellation);
        Assert(!session.ReadItems().Items.Single(item => item.Id == id).CanShare, "A password-only Send policy excludes Item Sends");
        await ExpectInput(() => session.ShareItemAsync(id, item.Modified, "one@example.invalid", TimeSpan.FromDays(7), false, cancellation));

        server.PolicyFixtures.Clear();
        server.PolicyFixtures.Add(new JsonObject
        {
            ["type"] = 21, ["enabled"] = true, ["data"] = new JsonObject { ["deletionHours"] = 24 },
        });
        var protectedItem = server.Cipher(id).DeepClone().AsObject();
        var protectedId = Guid.NewGuid();
        protectedItem["id"] = protectedId.ToString();
        protectedItem["reprompt"] = 1;
        server.MigrationItems.Add(protectedItem);
        await session.SyncAsync(cancellation);
        var available = session.ReadItems().Items;
        Assert(available.Single(item => item.Id == id).CanShare && session.ItemSharePolicyHours == 24
            && available.Where(item => item.Type == 5 || item.IsDeleted || item.IsArchived).All(item => !item.CanShare),
            "Sharing requires an eligible item and uses the organization's link lifetime");
        await ExpectInput(() => session.ShareItemAsync(protectedId, item.Modified, "one@example.invalid", TimeSpan.FromDays(7), false, cancellation));
        using var unlock = Fixture("v2-master-unlock");
        using (var grant = await session.AuthorizeItemsAsync([protectedId], unlock.RootElement.Text("password")!, cancellation))
        {
            Assert(grant is not null, "The master password grants scoped permission to share a protected item");
            var protectedShare = await session.ShareItemAsync(protectedId, item.Modified, "one@example.invalid",
                TimeSpan.FromDays(7), false, cancellation);
            Assert(protectedShare.Entry.SharedItemId == protectedId, "The authorized share links to the correct protected item");
            await session.DeleteSendAsync(protectedShare.Entry.Id, cancellation);
        }
        await ExpectInput(() => session.ShareItemAsync(protectedId, item.Modified, "one@example.invalid", TimeSpan.FromDays(7), false, cancellation));
        await ExpectInput(() => session.ShareItemAsync(id, item.Modified?.AddSeconds(1), "one@example.invalid", TimeSpan.FromDays(7), false, cancellation));
        await ExpectSendInput(() => session.ShareItemAsync(id, item.Modified, "broken email", TimeSpan.FromDays(7), false, cancellation));
        Assert(sends.Records.Count == 0, "Invalid eligibility and input checks issue no create request");

        var (syncEntered, resumeSync) = server.PauseNextSync();
        var syncing = session.SyncAsync(cancellation);
        await syncEntered.WaitAsync(TimeSpan.FromSeconds(5), cancellation);
        var queued = session.ShareItemAsync(id, item.Modified, "one@example.invalid", TimeSpan.FromDays(7), false, cancellation);
        var blockedPolicy = new JsonObject { ["type"] = 6, ["enabled"] = true };
        server.PolicyFixtures.Add(blockedPolicy);
        resumeSync();
        await syncing;
        await ExpectInput(() => queued);
        Assert(sends.Records.Count == 0, "A queued share rechecks organization policy after the preceding sync");
        server.PolicyFixtures.Remove(blockedPolicy);
        await session.SyncAsync(cancellation);

        var created = await session.ShareItemAsync(id, item.Modified, "one@example.invalid, two@example.invalid",
            TimeSpan.FromDays(7), true, cancellation);
        var record = sends.Records[created.Entry.Id];
        Assert(created.Entry.SharedItemId == id && created.Entry.Recipients == "one@example.invalid,two@example.invalid"
            && record["authType"]!.GetValue<int>() == 0 && record["maxAccessCount"]!.GetValue<int>() == 1
            && created.Entry.ExpiresAt == created.Entry.DeletesAt
            && created.Entry.ExpiresAt < DateTimeOffset.UtcNow.AddHours(24).AddSeconds(1)
            && !record.ToJsonString().Contains("updated fixture password", StringComparison.Ordinal),
            "The one-time Item Send is encrypted and adheres to the enforced policy lifetime");
        Assert((await session.ListItemSendsAsync(id, cancellation)).Single().Id == created.Entry.Id
            && (await session.ListItemSendsAsync(protectedId, cancellation)).Length == 0
            && await session.SendLinkAsync(created.Entry.Id, cancellation) == created.Link,
            "Active share links are scoped to the original item and can be copied");
        CheckSharedSnapshot(record, created.Link, "Edited V2 login", "updated fixture password", "https://updated.invalid");

        if (Environment.GetEnvironmentVariable("BYTEWARDEN_V2_ITEM_SEND_FIXTURE") is { Length: > 0 } output)
            await File.WriteAllTextAsync(output, new JsonObject { ["send"] = record.DeepClone(), ["link"] = created.Link }.ToJsonString(), cancellation);

        var unlockKey = session.ExportUnlockKey()!;
        try
        {
            sends.AfterCreate = () =>
            {
                session.Lock();
                Assert(session.Unlock(unlockKey), "The synthetic account can reopen after an in-flight lock");
            };
            await ExpectProblem(() => session.ShareItemAsync(id, item.Modified, "one@example.invalid",
                TimeSpan.FromDays(7), false, cancellation), BitwardenProblem.SessionExpired);
        }
        finally
        {
            sends.AfterCreate = null;
            CryptographicOperations.ZeroMemory(unlockKey);
        }
        Assert(sends.Records.Count == 1, "An unreturned item link is revoked if the account locks before the response");

        sends.AfterCreate = () =>
        {
            var unconfirmed = sends.Records.Single(pair => pair.Key != created.Entry.Id).Value;
            unconfirmed["authType"] = 2;
            unconfirmed.Remove("emails");
        };
        try
        {
            await ExpectProblem(() => session.ShareItemAsync(id, item.Modified, "one@example.invalid",
                TimeSpan.FromDays(7), false, cancellation), BitwardenProblem.InvalidServerResponse);
        }
        finally { sends.AfterCreate = null; }
        Assert(sends.Records.Count == 1, "The app revokes a newly created link if the server drops email verification");
        await session.DeleteSendAsync(created.Entry.Id, cancellation);
        server.PolicyFixtures.Clear();
        server.MigrationItems.Remove(protectedItem);
        await session.SyncAsync(cancellation);
        Console.WriteLine("PASS: V2 Item Send SDK fixture, scoped links, metadata edits, policy, encryption and lock cleanup.");
    }

    private static async Task ExpectSendInput(Func<Task> operation)
    {
        try { await operation(); }
        catch (SendInputException) { return; }
        throw new InvalidOperationException("Invalid Send access settings were accepted");
    }

    public static async Task VerifyLegacyItemSendsAsync()
    {
        var cancellation = CancellationToken.None;
        var sends = new V2SendServer();
        using var handler = new LegacyItemSendHandler(sends);
        using var http = new HttpClient(handler);
        var client = new BitwardenClient(http);
        var account = new AccountProfile(Guid.NewGuid(), "legacy-item@example.invalid", AccountServer.SelfHosted, "https://legacy-item.invalid");
        var key = RandomNumberGenerator.GetBytes(64);
        var id = Guid.NewGuid();
        string Encrypt(string value) => BitwardenCrypto.EncryptMessage(System.Text.Encoding.UTF8.GetBytes(value), key);
        var ciphers = new JsonArray((JsonNode)new JsonObject
        {
            ["id"] = id, ["type"] = 1, ["name"] = Encrypt("Legacy fixture login"),
            ["login"] = new JsonObject { ["password"] = Encrypt("legacy fixture password"),
                ["uris"] = new JsonArray((JsonNode)new JsonObject { ["uri"] = Encrypt("https://legacy-url.invalid") }) },
        });
        using var snapshot = JsonDocument.Parse(new JsonObject
        {
            ["profile"] = new JsonObject { ["premiumFromOrganization"] = true },
            ["ciphers"] = ciphers,
        }.ToJsonString());
        try
        {
            using var session = new VaultSession(client, account, "synthetic-access-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot.RootElement), key, "synthetic");
            var item = session.ReadItems().Items.Single();
            Assert(item.CanShare, "A paid organization also enables item sharing");
            var result = await session.ShareItemAsync(id, item.Modified, "legacy-recipient@example.invalid",
                TimeSpan.FromDays(7), false, cancellation);
            var record = sends.Records[result.Entry.Id];
            Assert(record["key"]!.GetValue<string>().StartsWith("2.", StringComparison.Ordinal),
                "A legacy account wraps the recipient key in the legacy owner envelope");
            CheckSharedSnapshot(record, result.Link, "Legacy fixture login", "legacy fixture password", "https://legacy-url.invalid");
            await session.DeleteSendAsync(result.Entry.Id, cancellation);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: legacy account Item Send, organization premium and legacy URI snapshot.");
    }

    private sealed class LegacyItemSendHandler(V2SendServer sends) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
            => request.RequestUri?.Host == "legacy-item.invalid" ? sends.ReplyAsync(request, cancellation)
                : throw new InvalidOperationException("Unexpected Item Send destination");
    }

    private static void CheckSharedSnapshot(JsonObject record, string link, string name, string password, string website)
    {
        var fragment = Base64Url.DecodeFromChars(link.AsSpan(link.LastIndexOf('/') + 1));
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, fragment, 64, "bitwarden-send"u8.ToArray(), "send"u8.ToArray());
        try
        {
            using var data = BitwardenCipherBlob.Open(record["data"]!["data"]!.GetValue<string>(), key, "login");
            Assert(data.Content.Text("name") == name && data.TypeData.Text("password") == password
                && data.TypeData.Array("uris").FirstOrDefault().Text("uri") == website
                && !data.TypeData.Array("fido2Credentials").Any() && !data.Content.Array("passwordHistory").Any()
                && data.Content.Field("attachments").ValueKind == JsonValueKind.Undefined,
                "The recipient snapshot preserves current content and excludes passkeys, history and attachments");
        }
        finally { CryptographicOperations.ZeroMemory(fragment); CryptographicOperations.ZeroMemory(key); }
    }
}
