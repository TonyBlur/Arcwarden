using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class OrganizationChecks
{
    public static async Task RunAsync()
    {
        using var server = new OrganizationServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var token = CancellationToken.None;
        var vault = session.ReadItems();
        Check(vault.Organizations.Count == 2 && vault.Collections.Count == 2
            && vault.Organizations.Any(o => o.Name == "Fixture team"), "Both RSA wrapping schemes and collection names must decrypt");
        Check(vault.Unavailable == 4, "Unknown, revoked, duplicate and incorrectly wrapped organizations must remain unavailable");
        var item = vault.Items.Single(i => i.Id == server.Editable);
        Check(item.OrganizationId == server.Organization && item.OrganizationName == "Fixture team"
            && item.CollectionIds!.Single() == server.Collection && item.Editable && !item.CanDelete && !item.CanRestore
            && item.CanEditAttachments && !item.CanClone, "Ownership, collections and independent operation permissions must be preserved");
        Check(!item.CanArchive, "Organization projects must not expose personal-vault archiving");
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
        Check(write["organizationId"]!.GetValue<string>() == server.Organization.ToString()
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
        await RejectAsync(() => session.ModifyItemAsync(server.Editable, VaultMutation.Archive, token));
        await RejectAsync(() => session.ModifyItemsAsync([server.Editable, server.Legacy], VaultMutation.Trash, token));
        Check(server.Writes == writes, "An unauthorized individual or mixed batch deletion must never reach HTTP");
        await session.ModifyItemAsync(server.ReadOnly, VaultMutation.Favorite, token);
        Check(session.ReadEditDraft(server.ReadOnly) is null && !vault.Items.Single(i => i.Id == server.ReadOnly).CanEditAttachments,
            "Read-only items may be favorited but cannot be edited or receive attachments");
        await RejectAsync(() => session.UpdateItemAsync(session.ReadEditDraft(server.Legacy)! with { Id = server.ReadOnly }, token));

        var hidden = vault.Items.Single(i => i.Id == server.Hidden);
        Check(hidden.CanRead && !hidden.CanReadSensitive && !hidden.CanCopyPassword && !hidden.HasTotp && !hidden.Editable,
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
        await RejectAsync(() => session.CreateItemAsync(draft with { Id = Guid.Empty, CloneSource = server.Editable }, token));
        Check(!vault.Items.Single(i => i.Id == server.Limited).CanDelete, "Legacy deletion fallback must respect organization restrictions");
        var deletable = vault.Items.Single(i => i.Id == server.Legacy);
        Check(deletable.CanDelete && deletable.CanRestore, "Explicit server permissions must authorize deletion and restoration");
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
        Console.WriteLine("PASS: organization RSA-SHA256/SHA1 keys, item keys, collections, encrypted edits, read-only and hidden-password access, independent delete permissions, batch rejection, lock/unlock and membership revocation.");
    }

    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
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

    private sealed class OrganizationServer : HttpMessageHandler
    {
        internal readonly byte[] UserKey = RandomNumberGenerator.GetBytes(64);
        internal readonly byte[] OrganizationKey = RandomNumberGenerator.GetBytes(64);
        private readonly byte[] _otherKey = RandomNumberGenerator.GetBytes(64);
        internal readonly Guid Organization = Guid.NewGuid(), Collection = Guid.NewGuid();
        internal readonly Guid Editable = Guid.NewGuid(), Legacy = Guid.NewGuid(), ReadOnly = Guid.NewGuid(), Hidden = Guid.NewGuid(), Limited = Guid.NewGuid();
        private readonly Guid _user = Guid.NewGuid(), _second = Guid.NewGuid();
        private readonly AccountProfile _account = new(Guid.NewGuid(), "org@example.invalid", AccountServer.SelfHosted, "https://organization.invalid");
        private readonly JsonArray _organizations = [], _collections = [], _ciphers = [];
        private readonly string _wrappedPrivate;
        private bool _accountKeys;
        internal int Writes;
        internal JsonObject? LastWrite;

        internal OrganizationServer()
        {
            using var rsa = RSA.Create(2048);
            var privateKey = rsa.ExportPkcs8PrivateKey();
            try { _wrappedPrivate = BitwardenCrypto.EncryptMessage(privateKey, UserKey); }
            finally { CryptographicOperations.ZeroMemory(privateKey); }
            JsonObject Org(Guid id, string name, byte[] key, bool sha256 = true) => new()
            {
                ["id"] = id.ToString(), ["name"] = name, ["status"] = 2, ["enabled"] = true,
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
            AddCollection(Guid.NewGuid(), _second, "Shared", _otherKey);
            var itemKey = RandomNumberGenerator.GetBytes(64);
            try
            {
                var cipher = Add(Editable, Organization, OrganizationKey, itemKey, "fixture org password");
                cipher["permissions"] = new JsonObject { ["delete"] = false, ["restore"] = false };
            }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
            Add(Legacy, _second, _otherKey, null, "fixture legacy password")["permissions"] = new JsonObject { ["delete"] = true, ["restore"] = true };
            Add(ReadOnly, Organization, OrganizationKey, null, "fixture read-only password")["edit"] = false;
            Add(Hidden, Organization, OrganizationKey, null, "fixture hidden password")["viewPassword"] = false;
            Add(Limited, _second, _otherKey, null, "fixture limited password");
            Add(Guid.NewGuid(), revoked, OrganizationKey, null, "fixture revoked password");
            Add(Guid.NewGuid(), duplicate, OrganizationKey, null, "fixture duplicate password");
            Add(Guid.NewGuid(), Guid.NewGuid(), OrganizationKey, null, "fixture unknown password");
            Add(Guid.NewGuid(), Organization, UserKey, null, "fixture incorrectly wrapped password");
        }

        private void AddCollection(Guid id, Guid owner, string name, byte[] key) => _collections.Add((JsonNode)new JsonObject
        {
            ["id"] = id.ToString(), ["organizationId"] = owner.ToString(), ["name"] = Encrypt(name, key),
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
        internal VaultSession Open(HttpClient http) => new(new BitwardenClient(http), _account, "fixture-org-token", null,
            new VaultSnapshot(_user, Snapshot()), UserKey.ToArray(), "fixture-envelope");
        internal void UseAccountKeys() => _accountKeys = true;
        internal void Revoke() => _organizations[0]!["status"] = -1;
        private JsonElement Snapshot()
        {
            var profile = new JsonObject { ["id"] = _user.ToString(), ["email"] = _account.Email,
                ["key"] = "fixture-envelope", ["organizations"] = _organizations.DeepClone() };
            if (_accountKeys) profile["accountKeys"] = new JsonObject { ["publicKeyEncryptionKeyPair"] = new JsonObject { ["wrappedPrivateKey"] = _wrappedPrivate } };
            else profile["privateKey"] = _wrappedPrivate;
            using var document = JsonDocument.Parse(new JsonObject
            {
                ["profile"] = profile, ["ciphers"] = _ciphers.DeepClone(), ["collections"] = _collections.DeepClone(), ["folders"] = new JsonArray(),
            }.ToJsonString());
            return document.RootElement.Clone();
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "organization.invalid") throw new Exception("Unexpected organization test destination");
            var path = request.RequestUri.AbsolutePath;
            if (request.Method == HttpMethod.Get && path.EndsWith("/sync", StringComparison.Ordinal))
                return new(HttpStatusCode.OK) { Content = new StringContent(Snapshot().GetRawText(), Encoding.UTF8, "application/json") };
            if (request.Method != HttpMethod.Put || !path.Contains("/ciphers/", StringComparison.Ordinal))
                throw new Exception("Unexpected organization test request");
            Writes++;
            LastWrite = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellation))!.AsObject();
            if (Guid.TryParse(path.Split('/').Last(), out var id))
            {
                var original = _ciphers.Single(c => c!["id"]!.GetValue<string>() == id.ToString())!.AsObject();
                foreach (var field in LastWrite!) if (field.Key != "lastKnownRevisionDate") original[field.Key] = field.Value?.DeepClone();
            }
            else if (Guid.TryParse(path.Split('/')[^2], out id))
            {
                var original = _ciphers.Single(c => c!["id"]!.GetValue<string>() == id.ToString())!.AsObject();
                if (path.EndsWith("/delete", StringComparison.Ordinal)) original["deletedDate"] = DateTimeOffset.UtcNow;
                if (path.EndsWith("/restore", StringComparison.Ordinal)) original["deletedDate"] = null;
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
