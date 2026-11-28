using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class EnpassImportChecks
{
    internal const string JsonExport = """
        {
          "folders": [
            {"uuid":"child","title":"Accounts","parent_uuid":"root"},
            {"uuid":"root","title":" Work ","parent_uuid":""}
          ],
          "items": [
            {"title":"Enpass login","favorite":1,"template_type":"login.web","folders":["child","root"],"note":"line one\nline two",
             "fields":[
               {"type":"section","label":"Header","value":"not a field"},
               {"type":"email","label":"Login email","value":"test@example.invalid"},
               {"type":"username","label":"Second user","value":"sample-user"},
               {"type":"password","label":"Password","value":" enpass fixture password ","sensitive":1},
               {"type":"totp","label":"OTP","value":"JBSWY3DPEHPK3PXP"},
               {"type":"url","label":"Website","value":" login.example.invalid "},
               {"type":"url","label":"Alternate website","value":"https://alt.example.invalid/signin"},
               {"type":".Android#","label":"App","value":"androidapp://android://YWJjZA==@com.sample.app"},
               {"type":"text","label":"Recovery code","value":"fixture-recovery","sensitive":1}
             ]},
            {"title":"Enpass card","template_type":"creditcard.default","fields":[
               {"type":"ccName","label":"Cardholder","value":"Test Person"},
               {"type":"ccNumber","label":"Number","value":"4111 1111 1111 1111"},
               {"type":"ccCvc","label":"CVC","value":"007","sensitive":1},
               {"type":"ccExpiry","label":"Expiry","value":" 03 / 34 "},
               {"type":"ccPin","label":"PIN","value":"0012"}
             ]},
            {"title":"Enpass identity","template_type":"identity.personal","fields":[
               {"type":"text","label":"Name","value":"Test Person"},
               {"type":"password","label":"Secret","value":"sample hidden text"}
             ]}
          ]
        }
        """;

    internal const string CsvExport = """"
        Title,Field,Value,Note
        CSV login,Email,sample@example.invalid,*Password," sample, fixture ","Website",https://example.invalid,Website,https://alt.example.invalid,One-time code,JBSWY3DPEHPK3PXP,*Security answer,fixture answer,"first
        second, ""quoted"""
        CSV note,"A note without field pairs."
        CSV card,Cardholder,Test Person,Number,5555555555554444,CVC,003,Expiry Date,13/2034,*PIN,0002
        CSV short date,Cardholder,Test Person,Number,378282246310005,Expiry Date,8/32
        """";

    public static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var transport = new ImportTransport();
            using var client = new HttpClient(transport);
            var destination = Guid.NewGuid();
            var snapshot = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = destination, name = BitwardenCrypto.EncryptText("Imported"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://migration.invalid");
            using var session = new VaultSession(new BitwardenClient(client), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-encrypted-user-key");
            Task<int> Import(string source, VaultImportFormat format, Guid? folder = null) =>
                session.ImportBackupAsync(Encoding.UTF8.GetBytes(source), format, null, folder, CancellationToken.None);

            Check(await Import(JsonExport, VaultImportFormat.EnpassJson, destination) == 3, "Enpass JSON migrated all items");
            var payload = transport.Payload!;
            var folders = payload["folders"]!.AsArray();
            Check(folders.Select(folder => BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key))
                    .SequenceEqual(["Imported", "Imported/Work", "Imported/Work/Accounts"])
                && payload["folderRelationships"]![0]!["key"]!.GetValue<int>() == 0
                && payload["folderRelationships"]![0]!["value"]!.GetValue<int>() == 2,
                "Nested Enpass folders and first folder assignment were retained under the selected destination");

            var login = Cipher(0);
            Check(login["type"]!.GetValue<int>() == 1 && login["favorite"]!.GetValue<bool>()
                && Field(login, "login", "username") == "test@example.invalid"
                && Field(login, "login", "password") == " enpass fixture password "
                && Field(login, "login", "totp") == "JBSWY3DPEHPK3PXP"
                && Read(login, login["notes"]!) == "line one\nline two"
                && Uris(login).SequenceEqual(["http://login.example.invalid", "https://alt.example.invalid/signin", "androidapp://com.sample.app"])
                && Extra(login, "Second user") == ("sample-user", false)
                && Extra(login, "Recovery code") == ("fixture-recovery", true),
                "JSON login data, both URLs, Android target, TOTP and masked fields were retained");
            var card = Cipher(1);
            Check(card["type"]!.GetValue<int>() == 3 && Field(card, "card", "brand") == "Visa"
                && Field(card, "card", "code") == "007" && Field(card, "card", "expYear") == "2034"
                && Field(card, "card", "expMonth") == "3" && Extra(card, "PIN") == ("0012", true),
                "Enpass card numbers, dates and secrets survived");
            Check(Cipher(2)["type"]!.GetValue<int>() == 2 && Extra(Cipher(2), "Secret") == ("sample hidden text", true),
                "Enpass identities map to secure notes with masked credential fields");
            Check(!payload.ToJsonString().Contains("enpass fixture password", StringComparison.Ordinal)
                && !payload.ToJsonString().Contains("fixture-recovery", StringComparison.Ordinal),
                "Uploaded JSON was encrypted");

            Check(await Import(CsvExport, VaultImportFormat.EnpassCsv) == 4, "Variable-width CSV and multiline notes migrated");
            login = Cipher(0);
            Check(Field(login, "login", "password") == " sample, fixture "
                && Field(login, "login", "totp") == "JBSWY3DPEHPK3PXP"
                && Uris(login).SequenceEqual(["https://example.invalid", "https://alt.example.invalid"])
                && Read(login, login["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == "first\nsecond, \"quoted\""
                && Extra(login, "Security answer") == ("fixture answer", true),
                "CSV retained both websites, preserved exact password whitespace, and masked starred custom values");
            Check(Cipher(1)["type"]!.GetValue<int>() == 2
                && Read(Cipher(1), Cipher(1)["notes"]!) == "A note without field pairs.",
                "A two-column Enpass export row is a secure note");
            Check(Field(Cipher(2), "card", "brand") == "Mastercard" && Field(Cipher(2), "card", "code") == "003"
                && Extra(Cipher(2), "Expiry Date") == ("13/2034", false) && Extra(Cipher(2), "PIN") == ("0002", true)
                && Field(Cipher(3), "card", "expYear") == "2032", "Valid CSV expiry is normalized and an invalid expiry is retained");
            Check(!transport.Payload!.ToJsonString().Contains("fixture answer", StringComparison.Ordinal), "Uploaded CSV was encrypted");

            var requests = transport.Requests;
            foreach (var (source, format) in new[]
            {
                ("""{"items":[{"title":"Valid"},{"title":"Broken","fields":7}]}""", VaultImportFormat.EnpassJson),
                ("""{"items":[{"name":"Other format","type":1}]}""", VaultImportFormat.EnpassJson),
                ("""{"items":[{"title":"Enpass"}],"folders":[{"uuid":"a","title":"a","parent_uuid":"b"},{"uuid":"b","title":"b","parent_uuid":"a"}]}""", VaultImportFormat.EnpassJson),
                ("Title,Field,Value\nExample,Password,\"unterminated", VaultImportFormat.EnpassCsv),
                ("Title", VaultImportFormat.EnpassCsv),
            })
            {
                try { await Import(source, format); throw new InvalidOperationException("Malformed Enpass input was imported."); }
                catch (VaultInputException) { }
            }
            Check(transport.Requests == requests, "Malformed input was rejected before any upload");

            JsonNode Cipher(int index) => transport.Payload!["ciphers"]![index]!;
            string Field(JsonNode item, string section, string name) => Read(item, item[section]![name]!);
            IEnumerable<string> Uris(JsonNode item) => item["login"]!["uris"]!.AsArray().Select(uri => Read(item, uri!["uri"]!));
            (string Value, bool Hidden) Extra(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().Single(field => Read(item, field!["name"]!) == name)!;
                return (Read(item, field["value"]!), field["type"]!.GetValue<int>() == 1);
            }

            string Read(JsonNode item, JsonNode value)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(value.ToString(), itemKey)!; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Enpass JSON and CSV import, encrypted fields, nested folders, multiple URIs, TOTP, cards, notes and atomic validation.");
    }

    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    private sealed class ImportTransport : HttpMessageHandler
    {
        internal JsonObject? Payload { get; private set; }
        internal int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request is { Method: var method, RequestUri: { Host: "migration.invalid", AbsolutePath: "/api/ciphers/import" } }
                && method == HttpMethod.Post, "Unexpected synthetic request");
            ++Requests;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}
