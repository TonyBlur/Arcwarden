using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class OnePasswordImportChecks
{
    internal const string Export = """
        {"accounts":[{"vaults":[{"items":[
          {"state":"archived","favIndex":2,"categoryUuid":"001",
           "overview":{"title":"1Password login fixture","url":"https://sample.invalid","urls":[
             {"url":"https://sample.invalid"},{"url":"https://second.invalid"}],"tags":["work/security","shared"]},
           "details":{"notesPlain":"Fixture notes",
             "loginFields":[{"name":"username","designation":"username","value":"sample-user"},
               {"name":"password","designation":"password","value":" fixture import password "},
               {"name":"checkbox","fieldType":"C","value":""},{"name":"PIN","fieldType":"P","value":"0007"}],
             "sections":[{"title":"Security","fields":[
               {"title":"One-time password","value":{"totp":"JBSWY3DPEHPK3PXP"}},
               {"title":"Recovery","guarded":true,"value":{"concealed":"fixture recovery phrase"}},
               {"title":"Future field","value":{"future":{"payload":"private future value"}}}]}],
             "passwordHistory":[{"value":"older fixture password","time":1600000000},
               {"value":"newer fixture password","time":1631000000000}]}},
          {"categoryUuid":"002","overview":{"title":"Fixture card"},"details":{"sections":[{"fields":[
             {"id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},
             {"id":"expiry","value":{"monthYear":203007}},{"id":"cvv","value":{"concealed":"001"}}]}]}},
          {"categoryUuid":"004","overview":{"title":"Fixture identity"},"details":{"sections":[{"fields":[
             {"id":"firstname","value":{"string":"Sample"}},{"id":"email","value":{"email":{"email_address":"fixture@example.invalid","provider":"Fixture"}}},
             {"id":"address","value":{"address":{"street":"Example Street","zip":"00001","country":"CA"}}}]}]}},
          {"categoryUuid":"114","overview":{"title":"Fixture key"},"details":{"sections":[{"fields":[{"value":{
             "sshKey":{"privateKey":"fixture-private","metadata":{"publicKey":"fixture-public","fingerprint":"fixture-fingerprint"}}}}]}]}},
          {"categoryUuid":"101","overview":{"title":"Fixture bank"},"details":{"sections":[{"fields":[
             {"id":"routingNo","value":{"concealed":"00019"}},{"id":"accountType","value":{"menu":"Checking"}}]}]}},
          {"categoryUuid":"103","overview":{"title":"Fixture license"},"details":{"sections":[{"fields":[
             {"id":"number","value":{"string":"L0001"}},{"id":"expiry_date","value":{"monthYear":203002}}]}]}},
          {"categoryUuid":"106","overview":{"title":"Fixture passport"},"details":{"sections":[{"fields":[
             {"id":"fullname","value":{"string":"Sample Middle Example"}},{"id":"birthdate","value":{"date":946684800}}]}]}},
          {"categoryUuid":"005","overview":{"title":"Fixture standalone password"},"details":{"password":"password-only fixture"}},
          {"categoryUuid":"006","overview":{"title":"Fixture document"},
           "details":{"documentAttributes":{"documentId":"fixture-document","fileName":"example.pdf"}}},
          {"categoryUuid":"003","state":"trashed","overview":{"title":"Excluded fixture"},"details":{}}
        ]}]} , {"vaults":[{"items":[
          {"categoryUuid":"003","state":"active","overview":{"title":"Another account fixture"},"details":{"notesPlain":"Second account note"}}
        ]}]}]}
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var transport = new ImportTransport();
            using var http = new HttpClient(transport);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://migration.invalid");
            using var snapshot = JsonDocument.Parse("{}");
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot.RootElement.Clone()), key.ToArray(), "fixture-wrapped-key");
            Task<int> Import(byte[] data, CancellationToken token = default) =>
                session.ImportBackupAsync(data, VaultImportFormat.OnePassword1Pux, null, token);

            foreach (var input in new[] { ExportBytes(), Zip("export.data", "files/fixture-document___example.pdf") })
            {
                Check(await Import(input) == 10, "Both sources import active and archived records across multiple accounts");
                var payload = transport.LastImport!;
                var wire = payload.ToJsonString();
                Check(!wire.Contains("fixture import password", StringComparison.Ordinal)
                    && !wire.Contains("fixture recovery phrase", StringComparison.Ordinal)
                    && !wire.Contains("work/security", StringComparison.Ordinal)
                    && !wire.Contains("example.pdf", StringComparison.Ordinal), "Request contains no plaintext credentials or metadata");
                var folder = payload["folders"]!.AsArray().Single()!;
                Check(BitwardenCrypto.DecryptText(folder["name"]!.ToString(), key) == "work/security"
                    && payload["folderRelationships"]!.AsArray().Single()!["key"]!.GetValue<int>() == 0,
                    "First tag becomes a nested folder with the correct item relationship");
                var items = payload["ciphers"]!.AsArray().ToDictionary(item => Read(item!, item!["name"]!), item => item!);
                var login = items["1Password login fixture"];
                Check(login["favorite"]!.GetValue<bool>() && login["reprompt"]!.GetValue<int>() == 1
                    && DateTimeOffset.TryParse(login["archivedDate"]?.ToString(), out _)
                    && Field("1Password login fixture", "login", "password") == " fixture import password "
                    && Field("1Password login fixture", "login", "totp") == "JBSWY3DPEHPK3PXP"
                    && login["login"]!["uris"]!.AsArray().Count == 2
                    && Read(login, login["login"]!["uris"]![0]!["uri"]!) == "https://sample.invalid"
                    && Read(login, login["passwordHistory"]![0]!["password"]!) == "newer fixture password",
                    "Login preserves favorites, archive, guarded access, exact password, URL order, TOTP and history order");
                Check(Custom(login, "Recovery", 1) == "fixture recovery phrase"
                    && Custom(login, "Future field", 1).Contains("private future value", StringComparison.Ordinal)
                    && Custom(login, "Tags", 0) == "work/security, shared"
                    && Custom(login, "PIN", 1) == "0007"
                    && Custom(login, "checkbox", 2) == "false", "Custom fields retain type and privacy");
                Check(Field("Fixture card", "card", "expMonth") == "7" && Field("Fixture card", "card", "brand") == "Visa"
                    && Field("Fixture card", "card", "code") == "001", "Card fields preserve date, brand and CVV");
                Check(Field("Fixture identity", "identity", "postalCode") == "00001"
                    && Custom(items["Fixture identity"], "Email provider", 0) == "Fixture"
                    && Field("Fixture key", "sshKey", "keyFingerprint") == "fixture-fingerprint"
                    && Field("Fixture bank", "bankAccount", "accountType") == "checking"
                    && Field("Fixture bank", "bankAccount", "routingNumber") == "00019", "Identity, SSH and bank fields round-trip");
                Check(Field("Fixture license", "driversLicense", "expirationDate") == "2030-02-28"
                    && Field("Fixture passport", "passport", "givenName") == "Sample Middle"
                    && Field("Fixture passport", "passport", "dateOfBirth") == "2000-01-01"
                    && Field("Fixture standalone password", "login", "password") == "password-only fixture"
                    && Custom(items["Fixture document"], "Original file", 0) == "example.pdf"
                    && items["Fixture document"]["attachments"] is null
                    && !items.ContainsKey("Excluded fixture"), "Document types, password-only entries and skipped trash");
                Check(items.Values.Select(item => item["type"]!.GetValue<int>()).Distinct().Count() == 8, "All eight target types are represented");
                string Field(string item, string section, string field) => Read(items[item], items[item][section]![field]!);
            }

            var completed = transport.Requests;
            foreach (var invalid in new[] { Zip("../export.data"), Zip("export.data", "export.data"),
                Zip("export.attributes"), "{}"u8.ToArray(), "PK\u0003\u0004"u8.ToArray(),
                Encoding.UTF8.GetBytes(Export.Replace("\"archived\"", "\"invalid\"", StringComparison.Ordinal)) })
            {
                try { await Import(invalid); throw new InvalidOperationException("Invalid 1Password import was accepted"); }
                catch (VaultInputException) { }
            }
            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            try { await Import(Zip("export.data"), canceled.Token); throw new InvalidOperationException("Canceled 1Password import was accepted"); }
            catch (OperationCanceledException) { }
            Check(transport.Requests == completed, "Invalid and canceled imports never send a request");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: 1Password 8 1PUX and JSON import, all eight target types, sections, tags, archive, TOTP, history, guarded fields, encrypted upload and malformed inputs.");

        string Read(JsonNode item, JsonNode ciphertext)
        {
            var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
            try { return BitwardenCrypto.DecryptText(ciphertext.ToString(), itemKey)!; }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
        }

        string Custom(JsonNode item, string name, int type)
        {
            var field = item["fields"]!.AsArray().Single(field => Read(item, field!["name"]!) == name)!;
            Check(field["type"]!.GetValue<int>() == type, "Expected custom field type");
            return Read(item, field["value"]!);
        }
    }

    internal static byte[] ExportBytes() => Encoding.UTF8.GetBytes(Export);

    private static byte[] Zip(params string[] paths)
    {
        using var bytes = new MemoryStream();
        using (var archive = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var path in paths)
            {
                using var item = archive.CreateEntry(path).Open();
                item.Write(path.StartsWith("files/", StringComparison.Ordinal) ? "synthetic PDF"u8 : ExportBytes());
            }
        return bytes.ToArray();
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class ImportTransport : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public JsonObject? LastImport { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "migration.invalid", AbsolutePath: "/api/ciphers/import" },
                "Unexpected fixture request");
            Requests++;
            LastImport = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }
}