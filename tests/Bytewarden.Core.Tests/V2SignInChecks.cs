using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class V2SignInChecks
{
    public static async Task RunAsync()
    {
        using var unlock = Fixture("v2-master-unlock");
        using var state = Fixture("v2-account-state");
        using var blob = Fixture("v2-cipher-blobs");
        using var server = new V2Server(unlock.RootElement, state.RootElement, blob.RootElement);
        using var http = new HttpClient(server);
        var client = new BitwardenClient(http);
        var account = new AccountProfile(Guid.NewGuid(), V2Server.Email, AccountServer.SelfHosted, "https://v2-sign-in.invalid");
        var password = unlock.RootElement.Text("password")!;
        using var session = await client.SignInAsync(account, password, Guid.NewGuid(), null, CancellationToken.None);
        Assert(session.AccountSecurityVersion == 2 && !session.CanWriteLegacyActions && !session.IsOffline, "Authenticated V2 account");
        Assert(server.KeyRequests == 1 && session.ReadItems().Items.Count == 10, "Signed account state and SDK cipher sync");
                var listed = session.ReadItems();
        var item = listed.Items.Single(item => item.Name == "V2 fixture login");
        Assert(item.CanLoadWebsiteIcon
            && listed.Items.Single(item => item.Name == "Verified legacy URL").CanLoadWebsiteIcon
            && !listed.Items.Single(item => item.Name == "Mismatched legacy URL").CanLoadWebsiteIcon,
            "Only authenticated URI bindings permit a V2 icon request");
        Assert(session.ReadPassword(item.Id) == "synthetic-not-a-secret" && item.Editable && !item.CanModify && session.CanCreatePersonalBlobItems,
            "V2 account exposes read access");
        await ExpectProblem(() => session.ModifyItemAsync(item.Id, VaultMutation.Favorite, CancellationToken.None),
            BitwardenProblem.UnsupportedEncryption);
        Assert(await session.VerifyMasterPasswordAsync(password, CancellationToken.None)
            && !await session.VerifyMasterPasswordAsync(password + "wrong", CancellationToken.None), "V2 password re-prompt");
        var raw = session.ExportUnlockKey()!;
        var wrong = raw.ToArray();
        wrong[^2] ^= 1;
        session.Lock();
        Assert(!session.Unlock(wrong) && session.Unlock(raw) && session.ReadItems().Items.Count == 10,
            "Memory protection preserves the encoded key and rejects another key");
        CryptographicOperations.ZeroMemory(raw);
        CryptographicOperations.ZeroMemory(wrong);

        var image = session.EncodeCache().Bytes;
        Assert(!Encoding.UTF8.GetString(image).Contains("synthetic-not-a-secret", StringComparison.Ordinal),
            "Offline image carries no plaintext vault password");
        var remembered = account with { MinimumSecurityVersion = session.AccountSecurityVersion };
        using var restored = await VaultSession.DecodeCacheAsync(client, remembered, password, image, CancellationToken.None);
        Assert(restored is { IsOffline: true, AccountSecurityVersion: 2 } && restored.ReadPassword(item.Id) == "synthetic-not-a-secret",
            "Offline restart re-verifies signed V2 account state");
        await restored!.SyncAsync(CancellationToken.None);
        Assert(!restored.IsOffline && server.KeyRequests == 2, "Reconnecting re-reads account keys");

        await VerifyWritesAsync(restored, server, item, Convert.FromBase64String(blob.RootElement.Text("userKey")!));
        server.UseOldSignedState = true;
        await ExpectProblem(() => restored.SyncAsync(CancellationToken.None), BitwardenProblem.SessionExpired);
        Assert(!restored.IsUnlocked, "Replayed signed version closes the unlocked session");
        try
        {
            using var replayed = await client.SignInAsync(remembered, password, Guid.NewGuid(), null, CancellationToken.None);
            throw new InvalidOperationException("Saved floor must block signed replay on fresh login");
        }
        catch (CryptographicException) { }
        server.UseOldSignedState = false;
        server.MismatchKeyId = true;
        await ExpectProblem(() => client.SignInAsync(remembered, password, Guid.NewGuid(), null, CancellationToken.None),
            BitwardenProblem.InvalidServerResponse);
        Console.WriteLine("PASS: V2 sign-in, separate KDFs, signed account state, protected quick unlock, encrypted offline restore, reconnect, and rollback rejection.");
    }

    private static async Task VerifyWritesAsync(VaultSession session, V2Server server, VaultItem login, byte[] userKey)
    {
        var token = CancellationToken.None;
        var ids = new List<Guid>();
        for (var type = 1; type <= 8; type++)
        {
            var draft = VaultSession.NewDraft(type);
            var fields = new Dictionary<string, string>(draft.Fields) { ["name"] = $"Created V2 type {type}" };
            if (type == 1)
            {
                fields["username"] = "created user";
                fields["password"] = "created fixture password";
            }
            var id = await session.CreateItemWithIdAsync(draft with { Fields = fields }, token);
            ids.Add(id);
            Assert(server.Payloads[id]["name"] is null && server.Payloads[id]["data"] is JsonValue
                && server.Payloads[id]["encryptedByKeyId"]?.GetValue<string>() == V2Server.KeyId,
                "Only opaque blob content and authenticated key metadata are sent");
        }

        var original = session.ReadEditDraft(login.Id)!;
        var fieldsToSave = new Dictionary<string, string>(original.Fields)
        {
            ["name"] = "Edited V2 login",
            ["password"] = "updated fixture password",
        };
        await session.UpdateItemAsync(original with { Fields = fieldsToSave, Websites = [new("https://updated.invalid", 0, 0)] }, token);
        var payload = server.Payloads[login.Id];
        Assert(payload["lastKnownRevisionDate"]?.GetValue<string>() == original.Revision && payload["name"] is null
            && payload["attachments2"]?["v2-test-file"]?["fileName"]?.GetValue<string>() == server.AttachmentName,
            "Edits keep the revision guard and the encrypted attachment metadata");
        var itemKey = BitwardenCrypto.UnwrapSymmetricKey(payload["key"]!.GetValue<string>(), userKey);
        try
        {
            using var edited = BitwardenCipherBlob.Open(payload["data"]!.GetValue<string>(), itemKey, "login");
            Assert(edited.TypeData.Field("futureBoolean").ValueKind == JsonValueKind.True
                && edited.TypeData.Array("fido2Credentials").Single().Text("rpName") == "Fixture Relying Party",
                "Edits preserve unknown properties and passkey data");
        }
        finally { CryptographicOperations.ZeroMemory(itemKey); }

        await session.SyncAsync(token);
        var items = session.ReadItems().Items;
        Assert(ids.All(id => items.Any(item => item.Id == id)), "All eight created types appear after sync");
        var updated = items.Single(item => item.Id == login.Id);
        Assert(updated.Name == "Edited V2 login" && updated.Website == "https://updated.invalid"
            && session.ReadPassword(login.Id) == "updated fixture password"
            && session.ReadPasswordHistory(login.Id).First().Password == "synthetic-not-a-secret"
            && session.ReadAttachments(login.Id).Single().Name == "synthetic-attachment.txt",
            "Edited blob, history and attachments are readable after sync");
        try
        {
            await session.UpdateItemAsync(original with { Fields = fieldsToSave }, token);
            throw new InvalidOperationException("Stale blob draft should be rejected");
        }
        catch (VaultInputException) { }

        var latest = session.ReadEditDraft(login.Id)!;
        var clone = latest with { Id = Guid.Empty, CloneSource = latest.Id,
            Fields = new Dictionary<string, string>(latest.Fields) { ["name"] = "Cloned V2 login" } };
        var cloneId = await session.CreateItemWithIdAsync(clone, token);
        var sourceKey = BitwardenCrypto.UnwrapSymmetricKey(payload["key"]!.GetValue<string>(), userKey);
        var cloneKey = BitwardenCrypto.UnwrapSymmetricKey(server.Payloads[cloneId]["key"]!.GetValue<string>(), userKey);
        try { Assert(!CryptographicOperations.FixedTimeEquals(sourceKey, cloneKey), "Clone gets its own item key"); }
        finally
        {
            CryptographicOperations.ZeroMemory(sourceKey);
            CryptographicOperations.ZeroMemory(cloneKey);
        }
        await session.SyncAsync(token);
        Assert(session.ReadItemDetails(cloneId)!.Passkeys.Count == 0, "Clone never duplicates passkey private material");

        var (entered, release) = server.PauseNextSync();
        var sync = session.SyncAsync(token);
        await entered.WaitAsync(TimeSpan.FromSeconds(5), token);
        Task queued;
        try
        {
            queued = session.UpdateItemAsync(session.ReadEditDraft(login.Id)!, token);
            session.Lock();
            Assert(session.Unlock(userKey), "The fixture can unlock again while a write is queued");
        }
        finally { release(); }
        await sync;
        try
        {
            await queued;
            throw new InvalidOperationException("Queued save from before lock must be rejected");
        }
        catch (VaultInputException) { }

        if (Environment.GetEnvironmentVariable("BYTEWARDEN_V2_WRITE_FIXTURE") is { Length: > 0 } output)
            File.WriteAllText(output, server.WrittenCiphers().ToJsonString());
    }


    private static JsonDocument Fixture(string name)
    {
        using var stream = typeof(V2SignInChecks).Assembly.GetManifestResourceStream(
            $"Bytewarden.Core.Tests.Fixtures.{name}.json")!;
        return JsonDocument.Parse(stream);
    }

    private static async Task ExpectProblem(Func<Task> action, BitwardenProblem expected)
    {
        try { await action(); }
        catch (BitwardenException error) when (error.Problem == expected) { return; }
        throw new InvalidOperationException($"Expected rejection {expected}.");
    }

    private static void Assert(bool valid, string reason)
    {
        if (!valid) throw new InvalidOperationException(reason);
    }

    private sealed class V2Server(JsonElement unlock, JsonElement fixture, JsonElement blobs) : HttpMessageHandler
    {
        public const string Email = "account-fixture@example.invalid";
        public const string KeyId = "00112233445566778899aabbccddeeff";
        private static readonly Guid User = Guid.NewGuid();
        public bool UseOldSignedState { get; set; }
        public bool MismatchKeyId { get; set; }
        public int KeyRequests { get; private set; }
        public Dictionary<Guid, JsonObject> Payloads { get; } = [];
        public string? AttachmentName { get; private set; }
        private string? _attachmentKey;
        private string? _withUnknownField;

        private (TaskCompletionSource Entered, TaskCompletionSource Release)? _pause;

        public (Task Entered, Action Release) PauseNextSync()
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _pause = (entered, release);
            return (entered.Task, () => release.TrySetResult());
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "v2-sign-in.invalid") throw new InvalidOperationException("Unexpected fixture host");
            var path = request.RequestUri.AbsolutePath;
            if (request.Method == HttpMethod.Post && path.EndsWith("/accounts/prelogin/password"))
                return Json(new JsonObject
                {
                    ["kdfSettings"] = new JsonObject { ["kdfType"] = 0, ["iterations"] = unlock.Number("authIterations") },
                    ["salt"] = unlock.Text("loginSalt"),
                });
            if (request.Method == HttpMethod.Post && path.EndsWith("/connect/token"))
            {
                var form = await request.Content!.ReadAsStringAsync(cancellation);
                Assert(form.Split('&').Select(Uri.UnescapeDataString)
                    .Contains("password=" + unlock.Text("authenticationHash")), "Authentication uses its own KDF");
                return Json(new JsonObject
                {
                    ["access_token"] = "synthetic-access-token",
                    ["refresh_token"] = "synthetic-refresh-token",
                    ["userDecryptionOptions"] = new JsonObject { ["masterPasswordUnlock"] = UnlockOptions() },
                });
            }
            if (request.Method == HttpMethod.Get && path.EndsWith("/sync"))
            {
                if (_pause is { } pause)
                {
                    _pause = null;
                    pause.Entered.TrySetResult();
                    await pause.Release.Task.WaitAsync(cancellation);
                }
                return Json(new JsonObject
                {
                    ["profile"] = new JsonObject { ["id"] = User, ["email"] = Email },
                    ["userDecryption"] = new JsonObject { ["masterPasswordUnlock"] = UnlockOptions(),
                        ["userKeyId"] = MismatchKeyId ? "abcdef0123456789abcdef0123456789" : KeyId },
                    ["ciphers"] = Ciphers(),
                });
            }
            if (request.Method == HttpMethod.Get && path.EndsWith("/accounts/keys"))
            {
                KeyRequests++;
                var account = fixture.GetProperty("accounts")[1];
                var state = account.Object("state");
                return Json(new V2AccountKeys(state.Text("signing_key")!, state.Text("private_key")!, state.Text("signed_public_key")!,
                    UseOldSignedState ? account.Text("priorVersion")! : state.Text("security_state")!,
                    UseOldSignedState ? 1UL : 2UL).ToJson());
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/ciphers"))
            {
                var payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                var id = Guid.NewGuid();
                Payloads.Add(id, payload);
                return Json(new JsonObject { ["id"] = id, ["key"] = payload["key"]?.DeepClone(), ["type"] = payload["type"]?.DeepClone() });
            }
            if (request.Method == HttpMethod.Put && path.Contains("/ciphers/", StringComparison.Ordinal)
                && Guid.TryParse(path.Split('/').Last(), out var item))
            {
                Payloads[item] = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                return new(HttpStatusCode.NoContent);
            }

            throw new InvalidOperationException("Unexpected fixture request");
        }

        private JsonArray Ciphers()
        {
            var items = new JsonArray(blobs.Array("items").Select(item => JsonNode.Parse(item.Object("cipher").GetRawText())).ToArray());
            var key = Convert.FromBase64String(blobs.Text("userKey")!);
            AddAttachmentFixture(items[0]!.AsObject(), key);
            string Encrypt(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), key);
            const string uri = "https://fixture-website.invalid";
            var checksum = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(uri)));
            foreach (var valid in new[] { true, false })
            {
                items.Add(new JsonObject
                {
                    ["id"] = valid ? "dff7229c-449b-4c93-80c2-922e54785a28" : "dff7229c-449b-4c93-80c2-922e54785a29",
                    ["type"] = 1,
                    ["name"] = Encrypt(valid ? "Verified legacy URL" : "Mismatched legacy URL"),
                    ["login"] = new JsonObject { ["uris"] = new JsonArray(new JsonObject
                    {
                        ["uri"] = Encrypt(uri), ["uriChecksum"] = Encrypt(valid ? checksum : "invalid checksum"),
                    }) },
                });
            }
            ApplyWrites(items);
            return items;
        }

        public JsonArray WrittenCiphers()
        {
            var items = new JsonArray();
            foreach (var value in Ciphers().OfType<JsonObject>())
                if (Guid.TryParse(value["id"]?.GetValue<string>(), out var id) && Payloads.ContainsKey(id))
                    items.Add(value.DeepClone());
            return items;
        }

        private void AddAttachmentFixture(JsonObject cipher, byte[] userKey)
        {
            var key = BitwardenCrypto.UnwrapSymmetricKey(cipher["key"]!.GetValue<string>(), userKey);
            try
            {
                if (AttachmentName is null)
                {
                    AttachmentName = BitwardenCrypto.EncryptText("synthetic-attachment.txt"u8, key);
                    _attachmentKey = BitwardenCrypto.WrapSymmetricKey(new byte[64], key);
                    using var blob = BitwardenCipherBlob.Open(cipher["data"]!.GetValue<string>(), key, "login");
                    var content = blob.CloneContent();
                    content["typeData"]!["futureBoolean"] = true;
                    _withUnknownField = BitwardenCipherBlob.Seal(content, key);
                }
                cipher["data"] = _withUnknownField;
                cipher["attachments"] = new JsonArray(new JsonObject
                {
                    ["id"] = "v2-test-file", ["fileName"] = AttachmentName, ["key"] = _attachmentKey, ["size"] = "32",
                });
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        private void ApplyWrites(JsonArray items)
        {
            foreach (var (id, payload) in Payloads)
            {
                var item = items.OfType<JsonObject>().FirstOrDefault(item => item["id"]?.GetValue<string>() == id.ToString());
                if (item is null)
                {
                    item = new JsonObject { ["id"] = id.ToString(), ["creationDate"] = "2026-11-11T00:00:00Z",
                        ["edit"] = true, ["viewPassword"] = true, ["organizationUseTotp"] = false,
                        ["favorite"] = false, ["reprompt"] = 0, ["collectionIds"] = new JsonArray() };
                    items.Add(item);
                }
                foreach (var property in new[] { "type", "data", "key", "folderId", "favorite", "reprompt" })
                    if (payload.TryGetPropertyValue(property, out var value)) item[property] = value?.DeepClone();
                item["revisionDate"] = "2026-11-11T00:01:00Z";
            }
        }


        private JsonObject UnlockOptions() => new()
        {
            ["kdf"] = new JsonObject { ["kdfType"] = 0, ["iterations"] = unlock.Number("unlockIterations") },
            ["salt"] = unlock.Text("unlockSalt"),
            ["masterKeyEncryptedUserKey"] = unlock.Text("wrapped"),
            ["containedKeyId"] = KeyId,
        };

        private static HttpResponseMessage Json(JsonObject body) => new(HttpStatusCode.OK)
        { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
    }
}
