using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class PasswordBossImportChecks
{
    internal const string Modern = """
        [
          {"itemTypeName":"Website","name":"Fixture portal","folder":"Work/Services","url":"portal.example.test:8443/list,a",
           "username":" ","email":"casey@example.test","password":" synthetic-pb-password ","notes":"Line 1\nLine 2",
           "totp":"JBSWY3DPEHPK3PXP","customFields":[{"name":"Recovery code","value":"fixture recovery 09"}],
           "tags":["shared","migration"],"otherMetadata":{"serial":"fixture serial"}},
          {"itemTypeName":"CreditCard","name":"Fixture card","folder":"Work/Services","cardNumber":"4111111111111111",
           "nameOnCard":"Fixture Cardholder","expirationDate":"2030-01-31T23:59:59.000Z","securityCode":"013",
           "pin":"0054","issuingBank":"Fixture bank","username":"issuer-login","password":"card-portal-secret"},
          {"itemTypeName":"SecureNote","name":"Fixture note","notes":"Notes-only content","password":"note-extra-secret"}
        ]
        """;
    internal const string Legacy = """
        {"folders":[{"id":"f1","name":"Legacy/Archive"}],"items":[
          {"type":"Website","name":"Old portal","folder":"f1","login_url":"https://legacy.example.test",
           "identifiers":{"username":" legacy login ","email":"legacy@example.test","password":"legacy-secret",
           "notes":"old line\\r\\nsecond line","custom_fields":[{"name":"License","value":"00074"}]}},
          {"type":"CreditCard","name":"Old card","folder":"f1","identifiers":{
           "cardNumber":"4111111111111111","nameOnCard":"Old Cardholder","expires":"04/31","security_code":"082","pin":"0009"}}
        ]}
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var server = new ImportTransport();
            using var http = new HttpClient(server);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.test", AccountServer.SelfHosted, "https://password-boss.invalid");
            var target = Guid.NewGuid();
            var snapshot = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = target, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-envelope");
            Task<int> Import(string json) => session.ImportBackupAsync(Encoding.UTF8.GetBytes(json), VaultImportFormat.PasswordBossJson,
                null, target, CancellationToken.None);

            Check(await Import("\uFEFF" + Modern) == 3, "All flat Password Boss records can be imported.");
            var login = Item(0, "Fixture portal", 1);
            var card = Item(1, "Fixture card", 3);
            var note = Item(2, "Fixture note", 2);
            Check(Field(login, "login", "username") == "casey@example.test"
                && Field(login, "login", "password") == " synthetic-pb-password "
                && Field(login, "login", "totp") == "JBSWY3DPEHPK3PXP"
                && Unseal(login, login["login"]!["uris"]![0]!["uri"]) == "http://portal.example.test:8443/list,a"
                && Unseal(login, login["notes"]) == "Line 1\nLine 2"
                && Extra(login, "Recovery code") == ("fixture recovery 09", 1)
                && Extra(login, "Tags") == ("shared, migration", 0)
                && Extra(login, "otherMetadata") == ("""{"serial":"fixture serial"}""", 1),
                "Current JSON preserves login, URI, TOTP, multiline notes, tags and masked extras.");
            Check(Field(card, "card", "cardholderName") == "Fixture Cardholder"
                && Field(card, "card", "brand") == "Visa" && Field(card, "card", "expMonth") == "1"
                && Field(card, "card", "expYear") == "2030" && Field(card, "card", "code") == "013"
                && Extra(card, "PIN") == ("0054", 1) && Extra(card, "password") == ("card-portal-secret", 1)
                && Extra(card, "Issuing bank") == ("Fixture bank", 0),
                "UTC card expiration and leading zeros survive, with PIN and extra password masked.");
            Check(Unseal(note, note["notes"]) == "Notes-only content" && Extra(note, "password") == ("note-extra-secret", 1)
                && FolderNames().SequenceEqual(["Destination", "Destination/Work/Services"])
                && Relationships().SequenceEqual([1, 1, 0]),
                "Explicit notes stay notes and all items inherit the requested destination.");
            Check(!server.Wire.Contains("synthetic-pb-password", StringComparison.Ordinal)
                && !server.Wire.Contains("fixture recovery 09", StringComparison.Ordinal)
                && !server.Wire.Contains("Work/Services", StringComparison.Ordinal)
                && !server.Wire.Contains("Notes-only content", StringComparison.Ordinal), "Password Boss data is encrypted before upload.");

            Check(await Import(Legacy) == 2, "Both legacy nested records are restored.");
            login = Item(0, "Old portal", 1);
            card = Item(1, "Old card", 3);
            Check(Field(login, "login", "username") == " legacy login " && Field(login, "login", "password") == "legacy-secret"
                && Unseal(login, login["login"]!["uris"]![0]!["uri"]) == "https://legacy.example.test"
                && Unseal(login, login["notes"]) == "old line\nsecond line"
                && Extra(login, "email") == ("legacy@example.test", 0) && Extra(login, "License") == ("00074", 0)
                && Field(card, "card", "code") == "082" && Field(card, "card", "expMonth") == "4"
                && Field(card, "card", "expYear") == "2031" && Extra(card, "PIN") == ("0009", 1)
                && FolderNames().SequenceEqual(["Destination", "Destination/Legacy/Archive"])
                && Relationships().SequenceEqual([1, 1]), "Legacy fields, escaped notes and nested folders are preserved.");

            foreach (var invalid in new[] { "{}", "[]", """{"encrypted":true,"data":"encrypted-backup"}""",
                """[{"name":"Unrelated array"}]""",
                Modern[..Modern.LastIndexOf(']')] + ", null]",
                """[{"itemTypeName":"Website","customFields":{"name":"invalid"}}]""",
                """{"items":[{"type":"Website","identifiers":false}]}""" })
            {
                try { await Import(invalid); }
                catch (VaultInputException) { continue; }
                throw new InvalidOperationException("A malformed or encrypted vendor backup was accepted.");
            }
            Check(server.Requests == 2, "Invalid later records cannot send a partial import.");

            JsonNode Item(int index, string expectedName, int type)
            {
                var item = server.Payload["ciphers"]![index]!;
                Check(item["type"]!.GetValue<int>() == type && Unseal(item, item["name"]) == expectedName, "Imported row type or name differs.");
                return item;
            }
            string? Unseal(JsonNode item, JsonNode? field)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(field?.ToString(), itemKey); }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
            string? Field(JsonNode item, string section, string name) => Unseal(item, item[section]![name]);
            (string? Value, int Type) Extra(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().Single(candidate => Unseal(item, candidate!["name"]) == name)!;
                return (Unseal(item, field["value"]), field["type"]!.GetValue<int>());
            }
            IEnumerable<string?> FolderNames() => server.Payload["folders"]!.AsArray()
                .Select(folder => BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key));
            IEnumerable<int> Relationships() => server.Payload["folderRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>());
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: modern and legacy Password Boss JSON, protected fields, UTC expiration, folded paths and atomic encrypted import.");
    }

    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private sealed class ImportTransport : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal string Wire { get; private set; } = "";
        internal JsonNode Payload { get; private set; } = new JsonObject();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "password-boss.invalid", AbsolutePath: "/api/ciphers/import" }
                && request.Headers.Authorization?.Parameter == "fixture-token", "Unexpected import request.");
            Requests++;
            Wire = await request.Content!.ReadAsStringAsync(cancellation);
            Payload = JsonNode.Parse(Wire)!;
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyPasswordBossV2Async(VaultSession session, V2Server server)
    {
        var cancellation = CancellationToken.None;
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(PasswordBossImportChecks.Modern),
            VaultImportFormat.PasswordBossJson, null, cancellation) == 3, "Password Boss imports all current records with V2 encryption.");
        await session.SyncAsync(cancellation);
        var imported = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(imported.Select(item => item.Type).Order().SequenceEqual([1, 2, 3])
            && imported.Single(item => item.Type == 1).Fields["totp"] == "JBSWY3DPEHPK3PXP"
            && imported.Single(item => item.Type == 3).CustomFields!.Any(field =>
                field.Name == "PIN" && field.Type == VaultFieldType.Hidden && field.Value == "0054"),
            "V2 encrypted sync preserves the Password Boss types and protected values.");
        Console.WriteLine("PASS: Password Boss JSON round-trips through encrypted V2 sync.");
    }
}
