using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class ItemAuthorizationChecks
{
    public static async Task RunAsync()
    {
        using var server = new ItemServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var ids = new[] { server.Protected };
        var token = CancellationToken.None;
        var metadata = session.ReadItems().Items.Single(item => item.Id == server.Protected);
        Check(metadata.RequiresMasterPassword && metadata.Editable && metadata.CanCopyPassword && metadata.HasTotp,
            "Protected items must expose their available actions without disclosing secrets");
        Check(session.ReadItemDetails(server.Protected) is null && session.ReadEditDraft(server.Protected) is null
            && session.ReadPassword(server.Protected) is null && session.ReadTotp(server.Protected, DateTimeOffset.UtcNow) is null
            && session.ReadPasswordHistory(server.Protected).Count == 0
            && session.ReadClonePreview(server.Protected) is null, "All secret readers must deny unapproved re-prompt access");
        Check(session.ReadClonePreview(server.Unprotected) is { HasPasskeys: false }, "Plain logins can clone without a passkey warning");
        Reject(() => session.ReadAttachments(server.Protected));
        Reject(() => session.AcquireItemAccess(ids));
        await RejectAsync(() => session.ModifyItemAsync(server.Protected, VaultMutation.Favorite, token));
        await RejectAsync(() => session.MoveItemsToFolderAsync([server.Protected, server.Unprotected], null, token));
        Check(server.Writes == 0, "Denied edits and folder moves must not reach the server");

        Check(await session.AuthorizeItemsAsync(ids, "wrong fixture password", token) is null,
            "Wrong password must not authorize an item");
        var scope = await session.AuthorizeItemsAsync(ids, ItemServer.Password, token)
            ?? throw new Exception("Correct password was rejected");
        Check(session.ReadPassword(server.Protected) == "fixture item password" && session.ReadPassword(server.Other) is null,
            "Authorization must apply only to selected items");
        var detail = session.ReadItemDetails(server.Protected)!;
        Check(detail.Fields["password"] == "••••••••" && detail.Fields["notes"] == "fixture private note",
            "Detail view must keep secrets masked after verification");
        Check(session.ReadItemSecret(server.Protected, metadata.Modified, "password") == "fixture item password"
            && session.ReadItemSecret(server.Protected, metadata.Modified, "", 0) == "fixture hidden value"
            && session.ReadPasswordHistory(server.Protected).Single().Password == "fixture old password"
            && session.ReadAttachments(server.Protected).Single().Name == "fixture.txt"
            && session.ReadTotp(server.Protected, DateTimeOffset.UtcNow) is not null, "Authorized readers must work across all secret types");

        var clonePreview = session.ReadClonePreview(server.Protected);
        Check(clonePreview is { HasPasskeys: true }
            && session.ReadCloneDraft(clonePreview) is { Passkeys: null, RequireMasterPassword: true } clone
            && clone.Id == Guid.Empty && clone.CloneSource == server.Protected
            && clone.Fields["password"] == "fixture item password",
            "An authorized legacy clone is newly editable, omits passkeys, and keeps the source re-prompt requirement");

        using (var sibling = server.Open(http))
            Check(sibling.ReadPassword(server.Protected) is null, "Authorization must not cross sessions");
        var nested = session.AcquireItemAccess(ids);
        scope.Dispose();
        Check(session.ReadPassword(server.Protected) is not null, "Closing a parent scope must preserve an active attachment/history scope");
        nested.Dispose(); nested.Dispose();
        Check(session.ReadPassword(server.Protected) is null && session.ReadCloneDraft(clonePreview!) is null,
            "The final scope revokes access to a previously confirmed clone preview");

        using (var inactiveScope = await session.AuthorizeItemsAsync(ids, ItemServer.Password, token))
        {
            Check(inactiveScope is not null && session.ReadPassword(server.Protected) is not null, "Initial account grants its re-prompt");
            session.DeactivateView();
            Check(session.HasUnlockedSession && !session.IsUnlocked && session.ExportUnlockKey() is null
                && session.ReadPassword(server.Protected) is null && session.ReadItemDetails(server.Unprotected) is null,
                "An inactive account retains a sealed session without permitting key export or vault reads");
            Check(!await session.UnlockWithMasterPasswordAsync(ItemServer.Password, token),
                "A background account cannot be opened by a stale password operation");
            await RejectAsync(() => session.ModifyItemAsync(server.Protected, VaultMutation.Favorite, token));
            session.ActivateView();
            Check(session.IsUnlocked && session.ReadPassword(server.Protected) is null
                && session.ReadItemDetails(server.Unprotected) is not null && server.Writes == 0,
                "Returning restores the session without restoring prior item grants or allowing background writes");
        }

        using (var switchedAway = server.Open(http))
        {
            switchedAway.DeactivateView();
            switchedAway.Lock();
            switchedAway.ActivateView();
            Check(!switchedAway.HasUnlockedSession && !switchedAway.IsUnlocked,
                "Locking a background account destroys its parked key");
        }

        using (var multiple = await session.AuthorizeItemsAsync([server.Protected, server.Other], ItemServer.Password, token))
        {
            Check(multiple is not null && session.ReadPassword(server.Other) is not null, "A confirmed batch can authorize its selected items");
            await session.ModifyItemsAsync([server.Protected, server.Other], VaultMutation.Archive, token);
        }
        Check(session.ReadPassword(server.Protected) is null && session.ReadPassword(server.Other) is null,
            "Batch scopes must be released together");

        using (var edit = await session.AuthorizeItemsAsync(ids, ItemServer.Password, token))
        {
            var draft = session.ReadEditDraft(server.Protected)!;
            Check(draft.RequireMasterPassword == true, "Editor must preserve the re-prompt setting");
            await session.UpdateItemAsync(draft with { RequireMasterPassword = false }, token);
            Check(server.LastWrite!["reprompt"]!.GetValue<int>() == 0, "Disabling re-prompt must update the server field");
            await session.SyncAsync(token);
        }
        Check(session.ReadPassword(server.Protected) is not null, "The saved setting must round-trip after sync");
        var plain = session.ReadEditDraft(server.Unprotected)!;
        await session.UpdateItemAsync(plain with { RequireMasterPassword = true }, token);
        await session.SyncAsync(token);
        Check(session.ReadPassword(server.Unprotected) is null, "Newly enabled re-prompt must take effect immediately");

        await RejectAsync(() => session.AuthorizeItemsAsync([server.Denied], ItemServer.Password, token));
        await RejectAsync(() => session.AuthorizeItemsAsync([server.Organization], ItemServer.Password, token));
        await RejectAsync(() => session.AuthorizeItemsAsync([server.Malformed], ItemServer.Password, token));
        await RejectAsync(() => session.AuthorizeItemsAsync([server.Duplicate], ItemServer.Password, token));
        Check(session.ReadPassword(server.Malformed) is null && session.ReadItemDetails(server.Duplicate) is null,
            "Malformed modes, duplicate identifiers and permission denials must fail closed");

        var oldScope = await session.AuthorizeItemsAsync([server.Other], ItemServer.Password, token);
        session.Lock();
        Check(session.ReadPassword(server.Other) is null, "Lock must revoke every authorization");
        Check(session.Unlock(server.Key), "Fixture session must unlock");
        var newScope = await session.AuthorizeItemsAsync([server.Other], ItemServer.Password, token);
        oldScope!.Dispose();
        Check(session.ReadPassword(server.Other) is not null, "A stale scope must not revoke a newer unlock epoch's scope");
        newScope!.Dispose();
        Check(session.ReadPassword(server.Other) is null, "New epoch scope must revoke on close");

        using (var cancelled = new CancellationTokenSource())
        {
            cancelled.Cancel();
            try { await session.AuthorizeItemsAsync([server.Other], ItemServer.Password, cancelled.Token); throw new Exception("Cancellation ignored"); }
            catch (OperationCanceledException) { }
        }
        var pending = session.AuthorizeItemsAsync([server.Other], ItemServer.Password, token);
        session.Lock(); session.Unlock(server.Key);
        try { (await pending)?.Dispose(); } catch (VaultInputException) { }
        Check(session.ReadPassword(server.Other) is null, "A lock during verification must not authorize a new unlock session");

        server.AddLargeVault(20_000);
        await session.SyncAsync(token);
        var watch = Stopwatch.StartNew();
        for (var i = 0; i < 20_000; i++)
            Check(session.RequiresItemAuthorization([server.Other]), "Indexed item lookup returned a wrong result");
        watch.Stop();
        Console.WriteLine($"PASS: item re-prompt guards, wrong/correct passwords, scoped and batch access, every secret reader, settings round-trip, permissions, cancellation and lock epochs. 20,000 lookups in a 20,000+ item encrypted snapshot: {watch.ElapsedMilliseconds} ms.");
    }

    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static void Reject(Action action)
    {
        try { action(); } catch (VaultInputException) { return; }
        throw new Exception("Unauthorized item access was accepted");
    }
    private static async Task RejectAsync(Func<Task> action)
    {
        try { await action(); } catch (VaultInputException) { return; }
        throw new Exception("Unauthorized item operation was accepted");
    }

    private sealed class ItemServer : HttpMessageHandler
    {
        internal const string Password = "fixture item authorization password";
        internal readonly byte[] Key = RandomNumberGenerator.GetBytes(64);
        internal readonly Guid Protected = Guid.NewGuid(), Other = Guid.NewGuid(), Unprotected = Guid.NewGuid(),
            Denied = Guid.NewGuid(), Organization = Guid.NewGuid(), Malformed = Guid.NewGuid(), Duplicate = Guid.NewGuid();
        internal int Writes;
        internal JsonObject? LastWrite;
        private readonly Guid _user = Guid.NewGuid();
        private readonly AccountProfile _account = new(Guid.NewGuid(), "items@example.invalid", AccountServer.SelfHosted, "https://items.invalid");
        private readonly KdfParameters _kdf = new(0, 5000, 0, 0, "items@example.invalid");
        private readonly string _wrapped;
        private readonly JsonArray _items = [];

        internal ItemServer()
        {
            var master = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Password), Encoding.UTF8.GetBytes(_kdf.Salt),
                _kdf.Iterations, HashAlgorithmName.SHA256, 32);
            var stretched = new byte[64];
            try
            {
                HKDF.Expand(HashAlgorithmName.SHA256, master, stretched.AsSpan(0, 32), "enc"u8);
                HKDF.Expand(HashAlgorithmName.SHA256, master, stretched.AsSpan(32), "mac"u8);
                _wrapped = BitwardenCrypto.EncryptMessage(Key, stretched);
            }
            finally { CryptographicOperations.ZeroMemory(master); CryptographicOperations.ZeroMemory(stretched); }
            Add(Protected, 1)["login"]!["fido2Credentials"] = new JsonArray(new JsonObject
            {
                ["rpName"] = BitwardenCrypto.EncryptText("Synthetic relying party"u8, Key),
                ["userName"] = BitwardenCrypto.EncryptText("synthetic passkey user"u8, Key),
            });
            Add(Other, 1); Add(Unprotected, 0);
            Add(Denied, 1)["viewPassword"] = false;
            Add(Organization, 1)["organizationId"] = Guid.NewGuid().ToString();
            Add(Malformed, 1)["reprompt"] = "1";
            Add(Duplicate, 1); Add(Duplicate, 1);
        }

        internal VaultSession Open(HttpClient http) => new(new BitwardenClient(http), _account, "fixture-item-token", null,
            new VaultSnapshot(_user, Snapshot()), Key.ToArray(), _wrapped, _kdf);

        internal void AddLargeVault(int count)
        {
            for (var i = 0; i < count; i++)
                _items.Add((JsonNode)new JsonObject { ["id"] = Guid.NewGuid().ToString(), ["reprompt"] = 0 });
        }

        private JsonObject Add(Guid id, int reprompt)
        {
            string Encrypt(string text) => BitwardenCrypto.EncryptMessage(Encoding.UTF8.GetBytes(text), Key);
            var item = new JsonObject
            {
                ["id"] = id.ToString(), ["type"] = 1, ["reprompt"] = reprompt,
                ["name"] = Encrypt("Fixture authorization item"), ["notes"] = Encrypt("fixture private note"),
                ["revisionDate"] = DateTimeOffset.UtcNow, ["edit"] = true, ["viewPassword"] = true,
                ["login"] = new JsonObject { ["username"] = Encrypt("fixture user"), ["password"] = Encrypt("fixture item password"),
                    ["totp"] = Encrypt("JBSWY3DPEHPK3PXP") },
                ["fields"] = new JsonArray((JsonNode)new JsonObject { ["name"] = Encrypt("Hidden"), ["value"] = Encrypt("fixture hidden value"), ["type"] = 1 }),
                ["passwordHistory"] = new JsonArray((JsonNode)new JsonObject { ["password"] = Encrypt("fixture old password") }),
                ["attachments"] = new JsonArray((JsonNode)new JsonObject { ["id"] = "fixture-file", ["fileName"] = Encrypt("fixture.txt") }),
            };
            _items.Add((JsonNode)item);
            return item;
        }

        private JsonElement Snapshot()
        {
            var body = new JsonObject
            {
                ["profile"] = new JsonObject { ["id"] = _user.ToString(), ["email"] = _account.Email, ["key"] = _wrapped },
                ["ciphers"] = _items.DeepClone(), ["folders"] = new JsonArray(),
            };
            using var document = JsonDocument.Parse(body.ToJsonString());
            return document.RootElement.Clone();
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "items.invalid") throw new Exception("Unexpected test destination");
            var path = request.RequestUri.AbsolutePath;
            if (request.Method == HttpMethod.Get && path.EndsWith("/sync", StringComparison.Ordinal))
                return Reply(Snapshot().GetRawText());
            if (request.Method != HttpMethod.Put || !path.Contains("/ciphers/", StringComparison.Ordinal))
                throw new Exception("Unexpected item test request");
            LastWrite = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            Writes++;
            if (Guid.TryParse(path.Split('/').Last(), out var id))
            {
                var item = _items.OfType<JsonObject>().Single(value => value["id"]!.GetValue<string>() == id.ToString());
                foreach (var pair in LastWrite) item[pair.Key] = pair.Value?.DeepClone();
                item["revisionDate"] = DateTimeOffset.UtcNow;
            }
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }

        private static HttpResponseMessage Reply(string json) => new(HttpStatusCode.OK)
        { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(Key);
            base.Dispose(disposing);
        }
    }
}
