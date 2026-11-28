using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class BrowserUnlockChecks
{
    private const string AppId = "synthetic-extension";
    private const string StatusCommand = "getBiometricsStatusForUser";
    private const string AuthenticateCommand = "authenticateWithBiometrics";
    private const string UnlockCommand = "unlockWithBiometricsForUser";

    internal static byte[] V2FixtureKey()
    {
        using var stream = typeof(BrowserUnlockChecks).Assembly.GetManifestResourceStream(
            "Arcwarden.Core.Tests.Fixtures.v2-account-state.json")!;
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.GetProperty("userKey").GetBytesFromBase64();
    }

    public static async Task RunAsync()
    {
        var keys = new[] { RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(64), V2FixtureKey() };
        try
        {
            foreach (var key in keys) await CheckAsync(key, acceptsKey: true);
            await CheckAsync(new byte[keys[^1].Length], acceptsKey: false);
        }
        finally
        {
            foreach (var key in keys) CryptographicOperations.ZeroMemory(key);
        }
        Console.WriteLine("PASS: legacy browser transport for 32-byte, 64-byte and V2 keys, malformed keys, account binding, denial, replay and cancellation.");
    }

    private static async Task CheckAsync(byte[] expectedKey, bool acceptsKey)
    {
        var user = Guid.NewGuid();
        var other = Guid.NewGuid();
        var availability = 0;
        var authenticationCalls = 0;
        var unlockCalls = 0;
        var allow = false;
        byte[]? issuedKey = null;
        using var cancellation = new CancellationTokenSource();
        using var protocol = new BrowserUnlockProtocol(
            (id, _) => Task.FromResult(id == user ? availability : -1),
            (id, _) =>
            {
                Assert(id == user, "Authentication is bound to the handshake account");
                authenticationCalls++;
                return Task.FromResult(allow);
            },
            (id, token) =>
            {
                Assert(id == user, "Unlock is bound to the handshake account");
                unlockCalls++;
                issuedKey = allow ? expectedKey.ToArray() : null;
                if (token == cancellation.Token) cancellation.Cancel();
                return Task.FromResult(issuedKey);
            });
        using var rsa = RSA.Create(2048);
        var publicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        JsonObject Setup(Guid id) => new()
        {
            ["appId"] = AppId,
            ["message"] = new JsonObject { ["command"] = "setupEncryption", ["publicKey"] = publicKey, ["userId"] = id },
        };

        async Task<JsonObject> Reply(JsonObject request, CancellationToken token = default) =>
            JsonNode.Parse(await protocol.ReplyAsync(JsonSerializer.SerializeToUtf8Bytes(request), token))!.AsObject();

        async Task<byte[]> Handshake(Guid? account = null)
        {
            var reply = await Reply(Setup(account ?? user));
            Assert((string?)reply["appId"] == AppId && (string?)reply["command"] == "setupEncryption"
                && (int?)reply["messageId"] == -1, "Browser-compatible handshake metadata");
            var secret = rsa.Decrypt(Convert.FromBase64String((string)reply["sharedSecret"]!), RSAEncryptionPadding.OaepSHA1);
            Assert(secret.Length == 64, "The handshake returns separate encryption and authentication keys");
            return secret;
        }

        var wrongUser = await Reply(Setup(Guid.Empty));
        Assert((string?)wrongUser["command"] == "wrongUserId" && wrongUser["sharedSecret"] is null,
            "A malformed account cannot establish a secure channel");
        var secret = await Handshake(other);
        var nextId = 0;
        JsonObject Request(string command, Guid id, bool asObject = true, long? stamp = null)
        {
            var plain = JsonSerializer.SerializeToUtf8Bytes(new
            {
                command, userId = id, messageId = nextId++,
                timestamp = stamp ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            });
            var iv = RandomNumberGenerator.GetBytes(16);
            using var aes = Aes.Create();
            aes.Key = secret[..32];
            var data = aes.EncryptCbc(plain, iv, PaddingMode.PKCS7);
            var mac = HMACSHA256.HashData(secret.AsSpan(32), [.. iv, .. data]);
            var parts = new[] { Convert.ToBase64String(iv), Convert.ToBase64String(data), Convert.ToBase64String(mac) };
            var encrypted = $"2.{string.Join('|', parts)}";
            return new JsonObject
            {
                ["appId"] = AppId,
                ["message"] = asObject ? new JsonObject
                {
                    ["encryptedString"] = encrypted, ["encryptionType"] = 2,
                    ["iv"] = parts[0], ["data"] = parts[1], ["mac"] = parts[2],
                } : JsonValue.Create(encrypted),
            };
        }

        async Task<JsonObject> Command(string command, Guid id, bool asObject = true)
        {
            var expectedId = nextId;
            var reply = await Reply(Request(command, id, asObject));
            Assert((string?)reply["appId"] == AppId && (int?)reply["messageId"] == expectedId
                && !reply.ContainsKey("userKeyB64"), "Response routing metadata and encrypted key transport");
            var message = reply["message"]!;
            var encrypted = asObject ? (string)message["encryptedString"]! : (string)message!;
            var parts = encrypted[2..].Split('|');
            Assert(encrypted.StartsWith("2.") && parts.Length == 3, "Response uses authenticated type 2");
            if (asObject)
                Assert((int?)message["encryptionType"] == 2 && (string?)message["iv"] == parts[0]
                    && (string?)message["data"] == parts[1] && (string?)message["mac"] == parts[2],
                    "Response contains the official EncString object fields");
            var iv = Convert.FromBase64String(parts[0]);
            var data = Convert.FromBase64String(parts[1]);
            var mac = HMACSHA256.HashData(secret.AsSpan(32), [.. iv, .. data]);
            Assert(CryptographicOperations.FixedTimeEquals(mac, Convert.FromBase64String(parts[2])),
                "An independent verifier authenticates the response");
            using var aes = Aes.Create();
            aes.Key = secret[..32];
            var clear = aes.DecryptCbc(data, iv, PaddingMode.PKCS7);
            var result = JsonNode.Parse(clear)!.AsObject();
            Assert((string?)result["command"] == command && (int?)result["messageId"] == expectedId
                && Math.Abs((long)result["timestamp"]! - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) <= 10_000,
                "Decrypted reply matches the command, correlation ID and timestamp");
            return result;
        }

        Assert((int?)((await Command(StatusCommand, other))["response"]) == 8
            && !(bool)(await Command(UnlockCommand, other))["response"]! && unlockCalls == 0,
            "A cold desktop or an unmatched account can finish setup and reply without granting access");
        CryptographicOperations.ZeroMemory(secret);
        availability = 1;
        secret = await Handshake();
        Assert((int?)((await Command(StatusCommand, user))["response"]) == 1
            && !(bool)(await Command(UnlockCommand, user))["response"]! && unlockCalls == 0
            && !(bool)(await Command(AuthenticateCommand, user))["response"]! && authenticationCalls == 0,
            "A locked desktop finishes a fresh handshake and returns UnlockNeeded without opening Hello");
        availability = 0;
        Assert((int?)((await Command(StatusCommand, user))["response"]) == 0, "Unlocking the matching desktop account makes Hello available on the same connection");
        Assert((int?)((await Command(StatusCommand, user, asObject: false))["response"]) == 0,
            "String-envelope compatibility is preserved");
        Assert((int?)((await Command(StatusCommand, other))["response"]) == 8, "Wrong account cannot read the target status");
        Assert(!(bool)(await Command(AuthenticateCommand, other))["response"]! && authenticationCalls == 0,
            "Wrong account cannot request Windows Hello");
        Assert(!(bool)(await Command(UnlockCommand, other))["response"]! && unlockCalls == 0,
            "Wrong account cannot request a key");
        availability = 8;
        Assert(!(bool)(await Command(UnlockCommand, user))["response"]! && unlockCalls == 0,
            "An unavailable Hello key is never requested");
        availability = 0;
        var denied = await Command(UnlockCommand, user);
        Assert(!(bool)denied["response"]! && denied["userKeyB64"] is null && unlockCalls == 1,
            "Declining the desktop prompt releases no key");
        allow = true;
        var authenticated = await Command(AuthenticateCommand, user);
        Assert((bool)authenticated["response"]! && authenticated["userKeyB64"] is null && authenticationCalls == 1,
            "Authentication alone returns no key");
        var unlocked = await Command(UnlockCommand, user);
        Assert((bool)unlocked["response"]! == acceptsKey
            && (acceptsKey ? Convert.FromBase64String((string)unlocked["userKeyB64"]!).SequenceEqual(expectedKey) : unlocked["userKeyB64"] is null)
            && issuedKey!.All(value => value == 0), "Only an approved, supported key can be returned in the authenticated response");

        async Task Reject(JsonObject request)
        {
            var previousCalls = unlockCalls;
            var response = await Reply(request);
            Assert((string?)response["command"] == "invalidateEncryption" && response["message"] is null,
                "Invalid frames invalidate the connection");
            Assert(unlockCalls == previousCalls, "Invalid frames cannot request a key");
        }

        var valid = Request(StatusCommand, user);
        await Reply(valid);
        await Reject(valid);
        await Reject(Request(UnlockCommand, user));
        secret = await Handshake();
        await Reject(Request(UnlockCommand, user, stamp: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 60_000));
        secret = await Handshake();
        var mismatched = Request(UnlockCommand, user);
        mismatched["message"]!["iv"] = "unrelated";
        await Reject(mismatched);
        secret = await Handshake();
        var tampered = Request(UnlockCommand, user);
        var tamperedEnvelope = tampered["message"]!;
        var pieces = ((string)tamperedEnvelope["encryptedString"]!)[2..].Split('|');
        pieces[2] = Convert.ToBase64String(new byte[32]);
        tamperedEnvelope["encryptedString"] = $"2.{string.Join('|', pieces)}";
        tamperedEnvelope["mac"] = pieces[2];
        await Reject(tampered);
        secret = await Handshake();
        var downgrade = Request(UnlockCommand, user);
        downgrade["message"]!["encryptionType"] = 0;
        await Reject(downgrade);
        secret = await Handshake();
        var differentApp = Request(UnlockCommand, user);
        differentApp["appId"] = "another-extension";
        await Reject(differentApp);
        secret = await Handshake();
        try
        {
            await Reply(Request(UnlockCommand, user), cancellation.Token);
            throw new InvalidOperationException("Cancellation after approval must prevent a response");
        }
        catch (OperationCanceledException)
        {
            Assert(issuedKey!.All(value => value == 0), "Cancellation clears the issued key");
        }

    }

    private static void Assert(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
    }
}
