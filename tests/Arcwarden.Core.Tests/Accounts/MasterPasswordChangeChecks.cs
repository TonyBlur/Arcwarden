using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class MasterPasswordChangeChecks
{
    private const string Old = "correct synthetic passphrase";
    private const string New = "different synthetic password 42!";

    internal static async Task RunAsync()
    {
        foreach (var modern in new[] { false, true })
        {
            using var server = await Server.CreateAsync(modern);
            using var http = new HttpClient(server);
            var client = new BitwardenClient(http);
            var account = new AccountProfile(Guid.NewGuid(), Server.Email, AccountServer.SelfHosted, "https://master-change.invalid");
            using var session = await SignIn(Old);
            var version = session.AccountSecurityVersion;
            Check(session.CanChangeMasterPassword, "The authenticated account can change its password.");
            Check(await Change(Old + " wrong") == MasterPasswordChangeResult.IncorrectCurrentPassword
                && server.Submissions == 0, "Wrong previous password must fail before mutation.");
            Check(await session.ChangeMasterPasswordAsync(Old, "short", "", CancellationToken.None) == MasterPasswordChangeResult.PolicyRejected
                && await session.ChangeMasterPasswordAsync(Old, New, New, CancellationToken.None) == MasterPasswordChangeResult.PolicyRejected
                && server.Submissions == 0, "Invalid new password and exposed hint must fail before mutation.");
            server.Reject = true;
            Check(await Change(Old) == MasterPasswordChangeResult.Rejected && session.IsUnlocked,
                "Explicit server rejection preserves the active session.");
            server.Reject = false;
            server.LoseResponse = modern;
            Check(await Change(Old) == (modern ? MasterPasswordChangeResult.Unconfirmed : MasterPasswordChangeResult.Changed)
                && !session.IsUnlocked && session.ExportUnlockKey() is null && server.Submissions == 2,
                "Success and a lost acknowledgment both destroy the old session, without retry.");
            try
            {
                using var unexpected = await SignIn(Old);
                throw new InvalidOperationException("The old password was accepted.");
            }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SignInRejected) { }
            using var reopened = await SignIn(New);
            Check(reopened.ReadItems().Items.Single().Name == "Original encrypted login"
                && reopened.ReadPassword(server.Item) == "unchanged fixture secret" && reopened.AccountSecurityVersion == version,
                "The new password must decrypt unchanged vault records and authenticate the original account state.");

            Task<VaultSession> SignIn(string password) => client.SignInAsync(account, password, server.Device, null, CancellationToken.None);
            Task<MasterPasswordChangeResult> Change(string password) =>
                session.ChangeMasterPasswordAsync(password, New, "Safe synthetic hint", CancellationToken.None);
        }
        Console.WriteLine("PASS: legacy and signed V2 master password changes, exact key preservation, old password rejection, and recovery after a lost reply.");
    }

    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private sealed class Server(bool modern, KdfParameters kdf, byte[] key, string hash, string envelope) : HttpMessageHandler
    {
        internal const string Email = "master-change@example.invalid";
        internal Guid Device { get; } = Guid.NewGuid();
        internal Guid Item { get; } = Guid.NewGuid();
        private readonly Guid _user = Guid.NewGuid();
        internal int Submissions { get; private set; }
        internal bool Reject { get; set; }
        internal bool LoseResponse { get; set; }
        private readonly JsonObject? _accountKeys = modern ? BitwardenV2AccountState.CreateRegistrationKeys(key) : null;
        private readonly string _title = BitwardenCrypto.EncryptText("Original encrypted login"u8, key);
        private readonly string _password = BitwardenCrypto.EncryptText("unchanged fixture secret"u8, key);
        private string _hash = hash;
        private string _envelope = envelope;

        internal static async Task<Server> CreateAsync(bool modern)
        {
            var kdf = modern ? new KdfParameters(1, 2, 16, 1, Email) : new KdfParameters(0, 5000, 0, 0, Email);
            var key = modern ? BitwardenCoseCrypto.CreateAccountKey() : RandomNumberGenerator.GetBytes(64);
            var password = Encoding.UTF8.GetBytes(Old);
            var master = await BitwardenCrypto.DeriveMasterKeyAsync(password, kdf);
            try { return new(modern, kdf, key, Hash(master, password), BitwardenCrypto.WrapUserKey(key, master)); }
            finally
            {
                CryptographicOperations.ZeroMemory(master);
                CryptographicOperations.ZeroMemory(password);
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.RequestUri?.Host == "master-change.invalid", "The request must stay on the account host.");
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/accounts/prelogin/password", StringComparison.Ordinal))
                return Json(new() { ["kdfSettings"] = Kdf(), ["salt"] = kdf.Salt });
            if (path.EndsWith("/connect/token", StringComparison.Ordinal))
            {
                var form = (await request.Content!.ReadAsStringAsync(cancellation)).Split('&').Select(Uri.UnescapeDataString);
                if (!form.Contains("password=" + _hash)) return Json(new() { ["error"] = "invalid_grant" }, HttpStatusCode.BadRequest);
                return Json(new()
                {
                    ["access_token"] = "fixture-access", ["key"] = _envelope,
                    ["userDecryptionOptions"] = modern ? new JsonObject { ["masterPasswordUnlock"] = Unlock() } : null,
                });
            }

            Check(request.Headers.Authorization?.Parameter == "fixture-access", "The API request must use the authenticated session.");
            if (path == "/api/accounts/keys" && _accountKeys is not null)
                return Json(new() { ["accountKeys"] = _accountKeys.DeepClone() });
            if (path == "/api/sync")
                return Json(new()
                {
                    ["profile"] = new JsonObject { ["id"] = _user, ["email"] = Email, ["key"] = _envelope },
                    ["userDecryption"] = modern ? new JsonObject
                    {
                        ["masterPasswordUnlock"] = Unlock(), ["userKeyId"] = BitwardenCoseCrypto.KeyId(key),
                    } : null,
                    ["ciphers"] = new JsonArray(new JsonObject
                    {
                        ["id"] = Item, ["type"] = 1, ["name"] = _title, ["login"] = new JsonObject { ["password"] = _password },
                    }),
                });

            Check(path == "/api/accounts/password" && request.Method == HttpMethod.Post && request.Headers.CacheControl?.NoStore == true,
                "Only the password endpoint may mutate this fixture.");
            Submissions++;
            var wire = await request.Content!.ReadAsStringAsync(cancellation);
            var payload = JsonNode.Parse(wire)!;
            Check(payload["masterPasswordHash"]!.GetValue<string>() == _hash
                && payload["masterPasswordHint"]!.GetValue<string>() == "Safe synthetic hint"
                && !wire.Contains(Old, StringComparison.Ordinal) && !wire.Contains(New, StringComparison.Ordinal),
                "The wire contains authentication hashes and the hint, with no plaintext passwords.");
            var auth = payload["authenticationData"]!;
            var unlock = payload["unlockData"]!;
            Check(JsonNode.DeepEquals(auth["kdf"], Kdf()) && JsonNode.DeepEquals(auth["kdf"], unlock["kdf"])
                && auth["salt"]!.GetValue<string>() == kdf.Salt && unlock["salt"]!.GetValue<string>() == kdf.Salt,
                "The mutation preserves the existing KDF and salt.");
            var wrapped = unlock["masterKeyWrappedUserKey"]!.GetValue<string>();
            var nextHash = auth["masterPasswordAuthenticationHash"]!.GetValue<string>();
            Check(modern
                ? unlock["containedKeyId"]!.GetValue<string>() == BitwardenCoseCrypto.KeyId(key) && payload["key"] is null
                : payload["key"]!.GetValue<string>() == wrapped && payload["newMasterPasswordHash"]!.GetValue<string>() == nextHash,
                "Expected wire shape and V2 key binding.");
            var bytes = Encoding.UTF8.GetBytes(New);
            var master = await BitwardenCrypto.DeriveMasterKeyAsync(bytes, kdf);
            var same = BitwardenCrypto.UnwrapUserKey(wrapped, master, allowV2: modern);
            try { Check(same.SequenceEqual(key) && nextHash == Hash(master, bytes), "The original user key is rewrapped."); }
            finally
            {
                CryptographicOperations.ZeroMemory(same);
                CryptographicOperations.ZeroMemory(master);
                CryptographicOperations.ZeroMemory(bytes);
            }
            if (Reject) return new(HttpStatusCode.BadRequest);
            _hash = nextHash;
            _envelope = wrapped;
            if (LoseResponse) throw new HttpRequestException("Synthetic connection lost after commit.");
            return new(HttpStatusCode.NoContent);
        }

        private JsonObject Kdf()
        {
            var parameters = new JsonObject { ["kdfType"] = kdf.Type, ["iterations"] = kdf.Iterations };
            if (modern)
            {
                parameters["memory"] = kdf.Memory;
                parameters["parallelism"] = kdf.Parallelism;
            }
            return parameters;
        }
        private JsonObject Unlock() => new()
        {
            ["kdf"] = Kdf(), ["salt"] = kdf.Salt, ["masterKeyEncryptedUserKey"] = _envelope,
            ["containedKeyId"] = BitwardenCoseCrypto.KeyId(key),
        };
        private static string Hash(byte[] master, byte[] password) =>
            Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(master, password, 1, HashAlgorithmName.SHA256, 32));
        private static HttpResponseMessage Json(JsonObject body, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };

        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(key);
            base.Dispose(disposing);
        }
    }
}
