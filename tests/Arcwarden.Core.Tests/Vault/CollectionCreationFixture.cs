using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal sealed class CollectionCreationFixture : HttpMessageHandler
{
    internal static readonly Uri Server = new("https://shared-folder-test.invalid");
    internal const string Email = "collection-creator@example.invalid";
    internal Guid Organization { get; } = Guid.NewGuid();
    internal Guid Member { get; } = Guid.NewGuid();
    internal Guid User { get; } = Guid.NewGuid();
    internal Guid Parent { get; } = Guid.NewGuid();
    internal int Posts { get; private set; }
    internal JsonObject? LastRequest { get; private set; }
    internal bool DropReply { get; set; }
    internal bool WrongOwnerInReply { get; set; }
    internal bool Disabled { get; set; }
    internal int MembershipRole { get; set; } = 2;
    internal bool? LimitCreation { get; set; } = true;
    internal bool? LegacyLimit { get; set; }
    internal bool ExplicitPermission { get; set; }
    internal bool MismatchedUser { get; set; }
    internal bool ParentIsDefault { get; set; }
    internal bool ManageParent { get; set; } = true;
    internal bool? LimitDeletion { get; set; } = true;
    internal bool DeleteAny { get; set; }
    internal bool EditAny { get; set; }
    internal bool SimulateCloud { get; set; }
    internal bool OmitGroupsFromDetails { get; set; }
    internal bool DropEditReply { get; set; }
    internal Guid? DropAccessReplyFor { get; set; }
    internal Action<Guid>? AccessWritten { get; set; }
    private readonly Dictionary<Guid, (JsonArray Users, JsonArray Groups)> _folderAccess = [];
    internal JsonArray CollectionUsers(Guid folder) => _folderAccess[folder].Users;
    internal JsonArray CollectionGroups(Guid folder) => _folderAccess[folder].Groups;
    internal bool OffboardedParent { get; set; }
    internal int Puts { get; private set; }
    internal JsonObject? LastEdit { get; private set; }
    internal string ExternalId { get; } = "fixture-directory-link";
    internal Guid NewAccessMember { get; } = Guid.NewGuid();
    internal bool OmitNewAccessMember { get; set; }
    private Guid _accessUser;
    private Guid _accessGroup;
    internal JsonArray Users { get; } = Selection(readOnly: false, hidePasswords: false, manage: true);
    internal JsonArray Groups { get; } = Selection(readOnly: true, hidePasswords: true, manage: false);

    private static JsonArray Selection(bool readOnly, bool hidePasswords, bool manage) => new(new JsonObject
    {
        ["id"] = Guid.NewGuid(), ["readOnly"] = readOnly, ["hidePasswords"] = hidePasswords, ["manage"] = manage,
    });
    internal bool AllowAdminsAll { get; set; }
    internal bool DropDeleteReply { get; set; }
    internal bool DenyDeletionAtServer { get; set; }
    internal int Deletes { get; private set; }
    internal Guid? LastDeleted { get; private set; }
    internal int BatchDeletes { get; private set; }
    internal Guid[] LastBatch { get; private set; } = [];
    internal int? FailBatchAfter { get; set; }

    internal Guid AddCollection(string name, bool manage = true)
    {
        var id = Guid.NewGuid();
        var folder = Collection(id, BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(name), _organizationKey));
        folder["manage"] = manage;
        _collections.Add((JsonNode)folder);
        _folderAccess.Add(id, ((JsonArray)Users.DeepClone(), (JsonArray)Groups.DeepClone()));
        return id;
    }
    private readonly JsonArray _ciphers = new();

    internal int CollectionUpdates { get; private set; }

    internal Guid AddSharedNote(bool unassigned = false, string name = "Fixture note")
    {
        var id = Guid.NewGuid();
        _ciphers.Add((JsonNode)new JsonObject
        {
            ["id"] = id, ["organizationId"] = Organization, ["type"] = 2,
            ["name"] = BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(name), _organizationKey),
            ["edit"] = true, ["viewPassword"] = true,
            ["collectionIds"] = unassigned ? new JsonArray() : new JsonArray(JsonValue.Create(Parent)),
            ["secureNote"] = new JsonObject { ["type"] = 0 },
        });
        return id;
    }

    internal bool RetainsSharedNote(Guid id) => _ciphers.OfType<JsonObject>()
        .Any(cipher => cipher["id"]!.GetValue<Guid>() == id && cipher["collectionIds"]!.AsArray().Count == 0);
    private readonly byte[] _userKey;
    private readonly JsonObject? _modernKeys;
    private readonly byte[] _organizationKey = RandomNumberGenerator.GetBytes(64);
    private readonly string _privateKey;
    private readonly string _wrappedOrganizationKey;
    private readonly JsonArray _collections = new();
    private readonly string _wrappedUserKey;
    private readonly KdfParameters _kdf = new(0, 6000, 0, 0, Email);

    internal CollectionCreationFixture(bool modern = false)
    {
        _accessUser = Users[0]!["id"]!.GetValue<Guid>();
        _accessGroup = Groups[0]!["id"]!.GetValue<Guid>();
        _userKey = modern ? BitwardenCoseCrypto.CreateAccountKey() : RandomNumberGenerator.GetBytes(64);
        using var rsa = RSA.Create();
        if (modern)
        {
            _modernKeys = BitwardenV2AccountState.CreateRegistrationKeys(_userKey);
            _privateKey = _modernKeys["userKeyEncryptedAccountPrivateKey"]!.GetValue<string>();
            rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(_modernKeys["accountPublicKey"]!.GetValue<string>()), out _);
        }
        else
        {
            rsa.KeySize = 2048;
            var pkcs8 = rsa.ExportPkcs8PrivateKey();
            try { _privateKey = BitwardenCrypto.EncryptMessage(pkcs8, _userKey); }
            finally { CryptographicOperations.ZeroMemory(pkcs8); }
        }
        _wrappedOrganizationKey = "3." + Convert.ToBase64String(rsa.Encrypt(_organizationKey, RSAEncryptionPadding.OaepSHA256));
        var master = Rfc2898DeriveBytes.Pbkdf2("Synthetic collection unlock"u8, Encoding.UTF8.GetBytes(Email),
            _kdf.Iterations, HashAlgorithmName.SHA256, 32);
        try { _wrappedUserKey = BitwardenCrypto.WrapUserKey(_userKey, master); }
        finally { CryptographicOperations.ZeroMemory(master); }
        _collections.Add((JsonNode)Collection(Parent, BitwardenCrypto.EncryptText("Engineering"u8, _organizationKey)));
    }

    internal VaultSession Open(BitwardenClient client, AccountProfile account) =>
        new(client, account, "fixture-token", null, new VaultSnapshot(User, JsonElement.Parse(Snapshot())),
            _userKey.ToArray(), _wrappedUserKey, _kdf,
            v2Keys: _modernKeys is null ? null : V2AccountKeys.Parse(JsonElement.Parse(ModernAccountKeys())));

    internal string? ReadName(JsonNode? cipher) => BitwardenCrypto.DecryptText(cipher?.ToString(), _organizationKey);

    internal void RenameParent(string name) => _collections[0]!["name"] =
        BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(name), _organizationKey);

    private JsonObject Collection(Guid id, string encryptedName) => new()
    {
        ["id"] = id, ["organizationId"] = Organization, ["name"] = encryptedName,
        ["manage"] = true, ["readOnly"] = false, ["hidePasswords"] = false,
    };

    private string ModernAccountKeys() => new JsonObject { ["accountKeys"] = _modernKeys?.DeepClone() }.ToJsonString();

    private string Snapshot()
    {
        var organization = new JsonObject
        {
            ["id"] = Organization, ["name"] = "Fixture organization", ["organizationUserId"] = Member,
            ["userId"] = MismatchedUser ? Guid.Empty : User, ["key"] = _wrappedOrganizationKey,
            ["status"] = 2, ["enabled"] = !Disabled, ["type"] = MembershipRole,
            ["permissions"] = new JsonObject
            {
                ["createNewCollections"] = ExplicitPermission, ["deleteAnyCollection"] = DeleteAny, ["editAnyCollection"] = EditAny,
            },
            ["allowAdminAccessToAllCollectionItems"] = AllowAdminsAll,
        };
        if (LimitCreation is { } current) organization["limitCollectionCreation"] = current;
        if (LegacyLimit is { } legacy) organization["limitCollectionCreationDeletion"] = legacy;
        var collections = _collections.DeepClone().AsArray();
        if (LimitDeletion is { } deletion) organization["limitCollectionDeletion"] = deletion;
        var parent = collections.OfType<JsonObject>().SingleOrDefault(folder => folder["id"]!.GetValue<Guid>() == Parent);
        if (parent is not null)
        {
            parent["type"] = ParentIsDefault ? 1 : 0;
            parent["manage"] = ManageParent;
            parent["defaultUserCollectionEmail"] = OffboardedParent ? "retired-fixture@example.invalid" : null;
        }
        return new JsonObject
        {
            ["profile"] = new JsonObject
            {
                ["id"] = User, ["email"] = Email, ["privateKey"] = _privateKey,
                ["organizations"] = new JsonArray(organization),
            },
            ["userDecryption"] = _modernKeys is null ? null : new JsonObject { ["userKeyId"] = BitwardenCoseCrypto.KeyId(_userKey) },
            ["ciphers"] = _ciphers.DeepClone(), ["folders"] = new JsonArray(), ["collections"] = collections,
        }.ToJsonString();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
    {
        var host = SimulateCloud ? "api.bitwarden.com" : Server.Host;
        if (request.RequestUri?.Host != host) throw new InvalidOperationException("Unexpected fixture host.");
        var prefix = SimulateCloud ? "" : "/api";
        if (request.Method == HttpMethod.Get && request.RequestUri.AbsolutePath == prefix + "/accounts/keys" && _modernKeys is not null)
            return Json(ModernAccountKeys());
        if (request.Method == HttpMethod.Get && request.RequestUri.AbsolutePath == prefix + "/sync")
            return Json(Snapshot());

        var cipherPrefix = prefix + "/ciphers/";
        const string collectionSuffix = "/collections_v2";
        if (request.Method == HttpMethod.Put && request.RequestUri.AbsolutePath.StartsWith(cipherPrefix, StringComparison.Ordinal)
            && request.RequestUri.AbsolutePath.EndsWith(collectionSuffix, StringComparison.Ordinal)
            && Guid.TryParse(request.RequestUri.AbsolutePath[cipherPrefix.Length..^collectionSuffix.Length], out var cipherId))
        {
            var cipher = _ciphers.OfType<JsonObject>().SingleOrDefault(item => item["id"]!.GetValue<Guid>() == cipherId);
            if (cipher is null) return new(HttpStatusCode.NotFound);
            var payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!;
            var ids = payload["collectionIds"]!.AsArray().Select(value => Guid.Parse(value!.ToString())).ToArray();
            if (ids.Length != 1 || ids[0] != Parent) return new(HttpStatusCode.BadRequest);
            cipher["collectionIds"] = new JsonArray(JsonValue.Create(Parent));
            CollectionUpdates++;
            return new(HttpStatusCode.NoContent);
        }

        var route = $"{prefix}/organizations/{Organization:D}/collections";
        var organizationRoute = $"{prefix}/organizations/{Organization:D}";
        if (request.Method == HttpMethod.Get && request.RequestUri.AbsolutePath == organizationRoute + "/users/mini-details")
        {
            var data = new JsonArray(new JsonObject { ["id"] = _accessUser, ["name"] = "Existing manager", ["status"] = 2, ["type"] = 2 });
            if (!OmitNewAccessMember) data.Add((JsonNode)new JsonObject
                { ["id"] = NewAccessMember, ["name"] = "New member", ["status"] = 2, ["type"] = 2 });
            data.Add((JsonNode)new JsonObject { ["id"] = Guid.NewGuid(), ["name"] = "Revoked member", ["status"] = -1, ["type"] = 2 });
            return Json(new JsonObject { ["data"] = data }.ToJsonString());
        }
        if (request.Method == HttpMethod.Get && request.RequestUri.AbsolutePath == organizationRoute + "/groups")
            return Json(new JsonObject { ["data"] = new JsonArray(new JsonObject
                { ["id"] = _accessGroup, ["name"] = "Fixture group" }) }.ToJsonString());
        var collectionPrefix = route + "/";
        if (request.RequestUri.AbsolutePath.StartsWith(collectionPrefix, StringComparison.Ordinal))
        {
            var suffix = request.RequestUri.AbsolutePath[collectionPrefix.Length..];
            var detailsPath = suffix.EndsWith("/details", StringComparison.Ordinal);
            var isRead = request.Method == HttpMethod.Get && detailsPath;
            var isWrite = request.Method == HttpMethod.Put && !detailsPath;
            if ((isRead || isWrite) && Guid.TryParse(detailsPath ? suffix[..^8] : suffix, out var collectionId))
            {
                var folder = _collections.OfType<JsonObject>().SingleOrDefault(row => row["id"]!.GetValue<Guid>() == collectionId);
                if (folder is null) return new(HttpStatusCode.NotFound);
                var (users, groups) = collectionId == Parent ? (Users, Groups) : _folderAccess[collectionId];
                if (isRead)
                {
                    var details = folder.DeepClone();
                    details["externalId"] = ExternalId;
                    details["type"] = collectionId == Parent && ParentIsDefault ? 1 : 0;
                    details["defaultUserCollectionEmail"] = collectionId == Parent && OffboardedParent ? "retired-fixture@example.invalid" : null;
                    details["users"] = users.DeepClone();
                    if (!OmitGroupsFromDetails) details["groups"] = groups.DeepClone();
                    return Json(details.ToJsonString());
                }

                Puts++;
                LastEdit = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                if (LastEdit["externalId"]?.ToString() != ExternalId ||
                    (!SimulateCloud && (LastEdit["groups"] is not JsonArray || LastEdit["users"] is not JsonArray)))
                    return new(HttpStatusCode.BadRequest);
                folder["name"] = LastEdit["name"]!.DeepClone();
                ReplaceGrants(users, LastEdit["users"]);
                ReplaceGrants(groups, LastEdit["groups"]);
                AccessWritten?.Invoke(collectionId);
                if (DropAccessReplyFor == collectionId || collectionId == Parent && DropEditReply)
                    throw new HttpRequestException("Synthetic lost edit response.");
                return Json(folder.ToJsonString());
            }
        }
        if (request.Method == HttpMethod.Delete && request.RequestUri.AbsolutePath == route)
        {
            BatchDeletes++;
            var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation));
            LastBatch = body!["ids"]!.AsArray().Select(value => Guid.Parse(value!.ToString())).ToArray();
            for (var index = 0; index < LastBatch.Length; index++)
            {
                if (FailBatchAfter == index) return new(HttpStatusCode.Forbidden);
                if (!RemoveCollection(LastBatch[index])) return new(HttpStatusCode.NotFound);
            }
            if (DropDeleteReply) throw new HttpRequestException("Synthetic lost batch response.");
            return new(HttpStatusCode.NoContent);
        }
        if (request.Method == HttpMethod.Delete && request.RequestUri.AbsolutePath.StartsWith(route + "/", StringComparison.Ordinal)
            && Guid.TryParse(request.RequestUri.AbsolutePath[(route.Length + 1)..], out var id))
        {
            Deletes++;
            LastDeleted = id;
            if (DenyDeletionAtServer || !RemoveCollection(id)) return new(HttpStatusCode.NotFound);
            if (DropDeleteReply) throw new HttpRequestException("Synthetic lost delete response.");
            return new(HttpStatusCode.NoContent);
        }

        if (request.Method != HttpMethod.Post || request.RequestUri.AbsolutePath != route)
            return new(HttpStatusCode.NotFound);
        Posts++;
        LastRequest = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
        var collection = Collection(Guid.NewGuid(), LastRequest["name"]!.ToString());
        _collections.Add((JsonNode)collection);
        _folderAccess.Add(collection["id"]!.GetValue<Guid>(),
            ((JsonArray)LastRequest["users"]!.DeepClone(), (JsonArray)LastRequest["groups"]!.DeepClone()));
        if (DropReply) throw new HttpRequestException("Synthetic lost response.");
        var response = collection.DeepClone();
        if (WrongOwnerInReply) response["organizationId"] = Guid.Empty;
        return Json(response.ToJsonString());
    }

    private bool RemoveCollection(Guid id)
    {
        var target = _collections.OfType<JsonObject>().SingleOrDefault(folder => folder["id"]!.GetValue<Guid>() == id);
        if (target is null) return false;
        _collections.Remove(target);
        foreach (var cipher in _ciphers.OfType<JsonObject>())
        {
            var memberships = cipher["collectionIds"]!.AsArray();
            if (memberships.FirstOrDefault(value => value?.GetValue<Guid>() == id) is { } membership)
                memberships.Remove(membership);
        }
        return true;
    }

    private static void ReplaceGrants(JsonArray destination, JsonNode? replacement)
    {
        if (replacement is not JsonArray grants) return;
        destination.Clear();
        foreach (var grant in grants) destination.Add(grant?.DeepClone());
    }

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK)
        { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CryptographicOperations.ZeroMemory(_userKey);
            CryptographicOperations.ZeroMemory(_organizationKey);
        }
        base.Dispose(disposing);
    }
}
