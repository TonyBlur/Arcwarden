using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class KeePassImportChecks
{
    public static async Task RunAsync()
    {
        var independentFixtures = Environment.GetEnvironmentVariable("BYTEWARDEN_TEST_KDBX_FIXTURES");
        using var transport = new CaptureImport();
        using var http = new HttpClient(transport);
        using var snapshot = JsonDocument.Parse("{}");
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var session = new VaultSession(new BitwardenClient(http),
                new(Guid.NewGuid(), "keepass-fixture@example.invalid", AccountServer.SelfHosted, "https://kdbx-fixture.invalid"),
                "fixture-token", null, new VaultSnapshot(Guid.NewGuid(), snapshot.RootElement.Clone()), key.ToArray(), "fixture-wrapped-key");
            const string password = "Synthetic KeePass database password";
            var binaryKey = Fixture("synthetic.keyx");
            var defaultDatabase = Fixture("synthetic-4-argon2id.kdbx");
            foreach (var (file, pin, keyFile) in new (string, string?, byte[]?)[]
            {
                ("synthetic-3.kdbx", password, null),
                ("synthetic-4-argon2id.kdbx", password, binaryKey),
                ("synthetic-4-argon2d.kdbx", null, binaryKey),
            })
            {
                var count = await session.ImportKeePassDatabaseAsync(Fixture(file), pin, keyFile, null, CancellationToken.None);
                Check(count == 1, "Synthetic KDBX imports exactly one entry");
                var payload = transport.Payload!;
                Check(!payload.ToJsonString().Contains("fixture credential", StringComparison.Ordinal) &&
                    !payload.ToJsonString().Contains("synthetic recovery", StringComparison.Ordinal),
                    "Credentials and protected values are encrypted on the wire");
                var item = payload["ciphers"]![0]!;
                var keyForItem = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try
                {
                    Check(Read(item["name"]) == "Synthetic KeePass login" &&
                        Read(item["login"]!["password"]) == " current fixture credential " &&
                        Read(item["passwordHistory"]![0]!["password"]) == "previous fixture credential" &&
                        DateTimeOffset.Parse(item["passwordHistory"]![0]!["lastUsedDate"]!.ToString()) ==
                            new DateTimeOffset(2025, 4, 8, 15, 0, 0, TimeSpan.Zero),
                        "V3 and V4 preserve protected values, exact whitespace and password history");
                    var totp = Read(item["login"]!["totp"])!;
                    var now = DateTimeOffset.FromUnixTimeSeconds(135);
                    Check(totp.Contains("secret=JBSWY3DP", StringComparison.Ordinal)
                        && Totp.Generate(totp, now) is { Period: 45, Value.Length: 8 }, "KeePass native TOTP settings are usable");
                    var field = item["fields"]!.AsArray().Single()!;
                    Check(field["type"]!.GetValue<int>() == 1 && Read(field["value"]) == "synthetic recovery",
                        "Private fields stay hidden");
                    var group = payload["folderRelationships"]![0]!["value"]!.GetValue<int>();
                    Check(BitwardenCrypto.DecryptText(payload["folders"]![group]!["name"]!.ToString(), key)
                        == "Migration fixture/Nested", "Nested groups become folders");
                }
                finally { CryptographicOperations.ZeroMemory(keyForItem); }

                string? Read(JsonNode? node) => BitwardenCrypto.DecryptText(node?.ToString(), keyForItem);
            }
            var invalidKey = System.Text.Encoding.UTF8.GetBytes(
                System.Text.RegularExpressions.Regex.Replace(System.Text.Encoding.UTF8.GetString(binaryKey),
                    "Hash=\"[A-F0-9]{8}\"", "Hash=\"00000000\""));
            var uploaded = transport.Count;
            await RejectInput(() => session.ImportKeePassDatabaseAsync(defaultDatabase, password, invalidKey, null, CancellationToken.None));
            await RejectCredentials(() => session.ImportKeePassDatabaseAsync(defaultDatabase, password, null, null, CancellationToken.None));
            await RejectCredentials(() => session.ImportKeePassDatabaseAsync(defaultDatabase, "wrong password", binaryKey, null, CancellationToken.None));
            foreach (var damaged in new[] { defaultDatabase[..^1], Change(defaultDatabase, defaultDatabase.Length - 1), [0, 1, 2] })
                await RejectInput(() => session.ImportKeePassDatabaseAsync(damaged, password, binaryKey, null, CancellationToken.None));
            Check(transport.Count == uploaded, "Incorrect or damaged input submits no items");
            Console.WriteLine("PASS: KDBX 3 and 4 with AES-KDF, Argon2d/id, password and key-file combinations, history, TOTP, encrypted upload, malformed inputs.");

            if (independentFixtures is null) return;
            byte[] FileBytes(string name) => File.ReadAllBytes(Path.Combine(independentFixtures, name));
            var protectedV3 = FileBytes("ProtectedStrings.kdbx");
            var v4 = FileBytes("Format400.kdbx");
            var v3 = KeePassKdbx.Read(protectedV3, "masterpw", null, CancellationToken.None);
            var protectedEntry = v3.Descendants("Entry").First();
            Check(Value("Password") == "ProtectedPassword" && Value("TestProtected") == "ABC" && Value("TestUnprotected") == "DEF",
                "KeePassXC v3 protected and plaintext values");
            KeePassKdbx.Read(FileBytes("Compressed.kdbx"), "", null, CancellationToken.None);
            KeePassKdbx.Read(FileBytes("Format300.kdbx"), "a", null, CancellationToken.None);
            await Import(v4, "t");
            Check(transport.Payload is not null && transport.Payload["ciphers"] is JsonArray { Count: 1 }, "KeePassXC v4 reaches the import endpoint");
            var record = transport.Payload!["ciphers"]![0]!;
            var itemKey = BitwardenCrypto.UnwrapSymmetricKey(record["key"]!.ToString(), key);
            try
            {
                Check(BitwardenCrypto.DecryptText(record["name"]!.ToString(), itemKey) == "Format400" &&
                    BitwardenCrypto.DecryptText(record["login"]!["username"]!.ToString(), itemKey) == "Format400"
                    && record["attachments"] is null, "V4 values match KeePassXC and are encrypted in the request");
            }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
            var sent = transport.Count;
            await RejectInput(() => Import(FileBytes("BrokenHeaderHash.kdbx"), ""));
            Check(transport.Count == sent, "No failed database submits a request");
            Console.WriteLine("PASS: independent KeePassXC KDBX v3 and v4, protected fields, GZip, encrypted server submission, wrong credentials and integrity checks.");

            string Value(string field) => protectedEntry.Elements("String").Single(item => item.Element("Key")!.Value == field).Element("Value")!.Value;
            Task<int> Import(byte[] bytes, string password) =>
                session.ImportKeePassDatabaseAsync(bytes, password, null, null, CancellationToken.None);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static byte[] Fixture(string name)
    {
        using var stream = typeof(KeePassImportChecks).Assembly.GetManifestResourceStream($"Bytewarden.Core.Tests.Fixtures.{name}")
            ?? throw new InvalidOperationException($"Missing KeePass test fixture {name}");
        var data = new byte[stream.Length];
        stream.ReadExactly(data);
        return data;
    }

    private static async Task RejectCredentials(Func<Task> test)
    {
        try { await test(); throw new InvalidOperationException("Incorrect credentials were accepted"); }
        catch (KeePassCredentialsException) { }
    }

    private static async Task RejectInput(Func<Task> test)
    {
        try { await test(); throw new InvalidOperationException("Damaged KDBX was accepted"); }
        catch (VaultInputException) { }
    }

    private static byte[] Change(byte[] input, int index)
    {
        var bytes = input.ToArray();
        bytes[index] ^= 1;
        return bytes;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class CaptureImport : HttpMessageHandler
    {
        public int Count { get; private set; }
        public JsonObject? Payload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "kdbx-fixture.invalid", AbsolutePath: "/api/ciphers/import" },
                "Unexpected fixture request");
            Count++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(token))!.AsObject();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }
}