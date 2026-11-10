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
        Assert(session.AccountSecurityVersion == 2 && session.IsReadOnly && !session.IsOffline, "Authenticated V2 account");
        Assert(server.KeyRequests == 1 && session.ReadItems().Items.Count == 10, "Signed account state and SDK cipher sync");
                var listed = session.ReadItems();
        var item = listed.Items.Single(item => item.Name == "V2 fixture login");
        Assert(item.CanLoadWebsiteIcon
            && listed.Items.Single(item => item.Name == "Verified legacy URL").CanLoadWebsiteIcon
            && !listed.Items.Single(item => item.Name == "Mismatched legacy URL").CanLoadWebsiteIcon,
            "Only authenticated URI bindings permit a V2 icon request");
        Assert(session.ReadPassword(item.Id) == "synthetic-not-a-secret" && !item.Editable && !item.CanModify,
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
        private const string KeyId = "00112233445566778899aabbccddeeff";
        private static readonly Guid User = Guid.NewGuid();
        public bool UseOldSignedState { get; set; }
        public bool MismatchKeyId { get; set; }
        public int KeyRequests { get; private set; }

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
                return Json(new JsonObject
                {
                    ["profile"] = new JsonObject { ["id"] = User, ["email"] = Email },
                    ["userDecryption"] = new JsonObject { ["masterPasswordUnlock"] = UnlockOptions(),
                        ["userKeyId"] = MismatchKeyId ? "abcdef0123456789abcdef0123456789" : KeyId },
                    ["ciphers"] = Ciphers(),
                });
            if (request.Method == HttpMethod.Get && path.EndsWith("/accounts/keys"))
            {
                KeyRequests++;
                var account = fixture.GetProperty("accounts")[1];
                var state = account.Object("state");
                return Json(new V2AccountKeys(state.Text("signing_key")!, state.Text("private_key")!, state.Text("signed_public_key")!,
                    UseOldSignedState ? account.Text("priorVersion")! : state.Text("security_state")!,
                    UseOldSignedState ? 1UL : 2UL).ToJson());
            }
            throw new InvalidOperationException("Unexpected fixture request");
        }

        private JsonArray Ciphers()
        {
            var items = new JsonArray(blobs.Array("items").Select(item => JsonNode.Parse(item.Object("cipher").GetRawText())).ToArray());
            var key = Convert.FromBase64String(blobs.Text("userKey")!);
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
            return items;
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
