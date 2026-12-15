using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class OnePasswordPifImportChecks
{
    internal const string Export = """
        ***9ae488fb-2bbd-405e-b596-19917086fe97***
        {"typeName":"webforms.WebForm","title":"门户 fixture","location":"https://portal.invalid/","openContents":{"faveIndex":5,"tags":["Work/Security","Shared"]},"secureContents":{"notesPlain":"line one\nline two","fields":[{"designation":"username","name":"user","type":"T","value":"sample-user"},{"designation":"password","name":"password","type":"P","value":" padded-fixture-password "},{"name":"Remember","type":"C","value":false},{"name":"Empty checkbox","type":"C","value":""}],"URLs":[{"url":"https://portal.invalid/"},{"url":"https://second.invalid/"}],"sections":[{"fields":[{"k":"concealed","n":"recovery","t":"Recovery","v":"fixture recovery value"},{"k":"concealed","n":"TOTP_1","t":"One-time code","v":"JBSWY3DPEHPK3PXP"}]}],"passwordHistory":[{"value":"older fixture","time":1577836800},{"value":"newer fixture","time":"1609459200000"}]}}
        ***956b354e-d56c-4806-a538-8aaa91b3faab***
        {"category":"001","hmac":"plain-export-marker","overview":{"title":"Windows layout fixture","URLs":[{"u":"https://windows.invalid/"}]},"details":{"password":"primary from details","fields":[{"designation":"username","value":"windows-user"},{"designation":"password","type":"P","name":"Backup password","value":"other Windows password"}],"passwordHistory":[{"value":"Windows history fixture","time":1704067200}]}}
        {"typeName":"wallet.financial.CreditCard","title":"Card fixture","secureContents":{"sections":[{"fields":[{"k":"creditCardNumber","n":"ccnum","v":"4111111111111111"},{"k":"concealed","n":"cvv","v":"012"},{"k":"monthYear","n":"expiry","v":203006},{"k":"string","n":"cardholder","v":"Fixture Name"}]}]}}
        {"typeName":"identities.Identity","title":"Identity fixture","secureContents":{"sections":[{"fields":[{"k":"string","n":"firstname","v":"Sample"},{"k":"string","n":"lastname","v":"Example"},{"k":"address","n":"address","v":{"street":"1 Example Street","city":"Victoria","zip":"00007","country":"CA"}}]}]}}
        {"typeName":"wallet.financial.BankAccountUS","title":"Bank fixture","secureContents":{"sections":[{"fields":[{"k":"string","n":"bankName","v":"Fixture bank"},{"k":"menu","n":"accountType","v":"Checking"},{"k":"concealed","n":"accountNo","v":"000123"},{"k":"concealed","n":"telephonePin","v":"0042"}]}]}}
        {"typeName":"wallet.government.DriversLicense","title":"License fixture","secureContents":{"sections":[{"fields":[{"k":"string","n":"fullname","v":"Sample Middle Example"},{"k":"string","n":"number","v":"L-0005"},{"k":"date","n":"expiry_date","v":203002}]}]}}
        {"typeName":"wallet.government.Passport","title":"Passport fixture","secureContents":{"sections":[{"fields":[{"k":"string","n":"fullname","v":"Sample Middle Example"},{"k":"date","n":"birthdate","v":"946684800"},{"k":"string","n":"issuing_country","v":"CA"}]}]}}
        {"typeName":"securenotes.SecureNote","title":"Note fixture","archived":true,"secureContents":{"notesPlain":"Archived fixture note","sections":[{"fields":[{"k":"concealed","n":"note-secret","t":"Private field","v":"note fixture secret"}]}]}}
        {"typeName":"passwords.Password","title":"Password-only fixture","secureContents":{"password":"standalone fixture value"}}
        {"typeName":"securenotes.SecureNote","title":"Trashed fixture","trashed":true,"secureContents":{"notesPlain":"ignored fixture"}}
        """;

    public static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var endpoint = new ImportEndpoint();
            using var http = new HttpClient(endpoint);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://pif-fixture.invalid");
            var destination = Guid.NewGuid();
            var snapshot = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = destination, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-key");
            Task<int> Import(string text, CancellationToken token = default) =>
                session.ImportBackupAsync(Encoding.UTF8.GetBytes(text), VaultImportFormat.OnePassword1Pif, null, destination, token);

            Check(await Import("\uFEFF" + Export.Replace("\n", "\r\n", StringComparison.Ordinal)) == 9, "BOM and CRLF are accepted and trash is skipped.");
            var payload = endpoint.Payload!;
            var items = payload["ciphers"]!.AsArray().OfType<JsonObject>().ToDictionary(item => Read(item, item["name"]));
            var work = items["门户 fixture"];
            var windows = items["Windows layout fixture"];
            Check(work["favorite"]!.GetValue<bool>() && Read(work, work["notes"]) == "line one\nline two"
                && Read(work, work["login"]!["username"]) == "sample-user"
                && Read(work, work["login"]!["password"]) == " padded-fixture-password "
                && Totp.Generate(Read(work, work["login"]!["totp"]), DateTimeOffset.UnixEpoch) is not null
                && work["login"]!["uris"]!.AsArray().Select(link => Read(work, link!["uri"]))
                    .SequenceEqual(["https://portal.invalid/", "https://second.invalid/"])
                && Custom(work, "Recovery") == ("fixture recovery value", 1)
                && Custom(work, "Remember") == ("false", 2)
                && Custom(work, "Empty checkbox") == ("false", 2)
                && Custom(work, "Tags") == ("Work/Security, Shared", 0),
                "Standard records preserve text, exact credentials, multiple URLs, masked fields, tags and TOTP.");
            Check(Read(work, work["passwordHistory"]![0]!["password"]) == "newer fixture" &&
                Read(work, work["passwordHistory"]![1]!["password"]) == "older fixture", "History accepts both seconds and millisecond strings.");
            Check(Read(windows, windows["login"]!["password"]) == "primary from details"
                && Read(windows, windows["login"]!["username"]) == "windows-user"
                && Read(windows, windows["login"]!["uris"]![0]!["uri"]) == "https://windows.invalid/"
                && Custom(windows, "Backup password") == ("other Windows password", 1),
                "Windows OPVault export records retain direct and additional credentials.");
            var folders = payload["folders"]!.AsArray().Select(folder => BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key)).ToArray();
            Check(folders.SequenceEqual(["Destination", "Destination/Work/Security"])
                && payload["folderRelationships"]![0]!["value"]!.GetValue<int>() == 1, "Tags nest under the selected destination.");
            Check(Field("Card fixture", "card", "expYear") == "2030" && Field("Card fixture", "card", "expMonth") == "6"
                && Field("Card fixture", "card", "code") == "012" && Field("Card fixture", "card", "brand") == "Visa"
                && Field("Identity fixture", "identity", "postalCode") == "00007"
                && Field("Bank fixture", "bankAccount", "accountNumber") == "000123"
                && Field("Bank fixture", "bankAccount", "pin") == "0042"
                && Field("Bank fixture", "bankAccount", "accountType") == "checking"
                && Field("License fixture", "driversLicense", "expirationDate") == "2030-02-28"
                && Field("Passport fixture", "passport", "dateOfBirth") == "2000-01-01"
                && Field("Passport fixture", "passport", "givenName") == "Sample Middle"
                && Field("Password-only fixture", "login", "password") == "standalone fixture value", "Typed fields map without losing zero padding.");
            var note = items["Note fixture"];
            Check(note["type"]!.GetValue<int>() == 2 && note["archivedDate"] is not null &&
                Read(note, note["notes"]) == "Archived fixture note" && Custom(note, "Private field") == ("note fixture secret", 1),
                "Archived notes retain their type and masked values.");
            var wire = payload.ToJsonString();
            Check(new[] { "padded-fixture-password", "fixture recovery value", "primary from details", "000123", "Work/Security" }
                .All(value => !wire.Contains(value, StringComparison.Ordinal)), "Sensitive data and folder labels reach the endpoint only as ciphertext.");

            foreach (var invalid in new[] { "{}", "[{}]", Export + "\n{", Export + "\nunrecognized record",
                """{"category":"001","d":"encrypted","o":"encrypted"}""" })
            {
                try { await Import(invalid); throw new InvalidOperationException("Invalid 1PIF reached the server."); }
                catch (VaultInputException) { }
            }
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            try { await Import(Export, cancelled.Token); throw new InvalidOperationException("Canceled import reached the server."); }
            catch (OperationCanceledException) { }
            Check(endpoint.Requests == 1, "Invalid or canceled imports do not create a partial write.");

            string Field(string item, string section, string field) => Read(items[item], items[item][section]![field]);
            string Read(JsonObject item, JsonNode? value)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(value?.ToString(), itemKey) ?? ""; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
            (string, int) Custom(JsonObject item, string name)
            {
                var custom = item["fields"]!.AsArray().Single(field => Read(item, field!["name"]) == name)!;
                return (Read(item, custom["value"]), custom["type"]!.GetValue<int>());
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: classic and Windows 1PIF import, seven item types, TOTP, history, typed and hidden fields, and encrypted atomic upload.");
    }

    private static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
    }

    private sealed class ImportEndpoint : HttpMessageHandler
    {
        public JsonObject? Payload { get; private set; }
        public int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is
                { Host: "pif-fixture.invalid", AbsolutePath: "/api/ciphers/import" }, "Unexpected 1PIF endpoint.");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyOnePasswordPifV2Async(VaultSession session, V2Server server)
    {
        var cancellation = CancellationToken.None;
        var file = Encoding.UTF8.GetBytes(OnePasswordPifImportChecks.Export);
        Assert(await session.ImportBackupAsync(file, VaultImportFormat.OnePassword1Pif, null, cancellation) == 9,
            "Legacy 1PIF uses the authenticated whole-item import path.");
        await session.SyncAsync(cancellation);
        var records = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        var login = records.Single(record => record.Fields["name"] == "门户 fixture");
        Assert(login.Fields["password"] == " padded-fixture-password " && login.Fields["totp"] == "JBSWY3DPEHPK3PXP"
            && login.CustomFields!.Any(field => field is { Name: "Recovery", Type: VaultFieldType.Hidden })
            && session.ReadPasswordHistory(login.Id).First().Password == "newer fixture"
            && records.Any(record => record.Type == 8 && record.Fields["dateOfBirth"] == "2000-01-01"),
            "1PIF secrets and typed fields survive an encrypted V2 sync round-trip.");
    }
}
