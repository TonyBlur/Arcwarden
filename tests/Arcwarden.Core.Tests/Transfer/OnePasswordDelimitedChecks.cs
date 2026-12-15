using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class OnePasswordDelimitedChecks
{
    internal const string Mac = """
        Title,Type,Username,Password,URL,Notes,number(ccnum),verification number(cvv),expiry date(expiry),first name(firstname),last name(lastname),address(address),default phone(defphone),Tags,Created Date,
        "Mac portal",Login,casey," exact \"quoted\" password ",https://mac-fixture.invalid,"First line
        Second line",,,,,,,,,1700000000,
        "Mac card","Credit Card",,,,,4111111111111111,004,03/2032,,,,,,,
        "Mac identity",Identity,,,,,,,,Casey,Example,"First Street
        Other town",000410,"Work,Migration",,
        "Mac note","Secure Note",,,,note body,,,,,,,,,,
        """;

    internal const string Windows = """
        UUID,TITLE,USERNAME,PASSWORD,URL,URLS,NOTES,NAME 1: FIRST NAME,NAME 3: LAST NAME,ADDRESS 1: ADDRESS,INTERNET 2: EMAIL,1: CARDHOLDER NAME,2: NUMBER,3: VERIFICATION NUMBER,4: EXPIRY DATE,SECTION 4: FIXTURE,FIXTURE 1: PRIVATE KEY
        a,"Windows portal",user," exact ""quoted"" SV password ",https://sv-fixture.invalid,"https://sv-fixture.invalid
        https://second-fixture.invalid",Windows note,,,,,,,,,,fixture private value
        b,"Windows card",,,,,,,,,,Fixture Name,4111111111111111,007,1/3/2034 12:23 AM,,
        c,"Windows identity",,,,,,Given,Surname,"1 Fixture Road",identity@example.invalid,,,,,,
        """;

    internal const string Modern = """
        title,url,username,password,notes,otp,tags,folder
        Current login,https://current-fixture.invalid,user," modern password ",note,JBSWY3DPEHPK3PXP,"tag1,tag2",Work
        """;

    internal static async Task RunAsync()
    {
        var userKey = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var endpoint = new ImportEndpoint();
            using var http = new HttpClient(endpoint);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://1p-fixture.invalid");
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture", null,
                new VaultSnapshot(Guid.NewGuid(), JsonSerializer.SerializeToElement(new { ciphers = Array.Empty<object>() })),
                userKey.ToArray(), "fixture-envelope");

            var mac = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(Mac)).ToArray();
            Check(await Import(mac, VaultImportFormat.OnePasswordCsv) == 4, "The legacy Mac export should restore all four item types.");
            Check(Item(0)["type"]!.GetValue<int>() == 1
                && Value(0, "login", "password") == " exact \"quoted\" password "
                && Read(0, Item(0)["notes"])?.Replace("\r\n", "\n", StringComparison.Ordinal) == "First line\nSecond line"
                && Value(1, "card", "number") == "4111111111111111" && Value(1, "card", "code") == "004"
                && Value(1, "card", "expMonth") == "3" && Value(1, "card", "expYear") == "2032"
                && Value(2, "identity", "firstName") == "Casey" && Value(2, "identity", "lastName") == "Example"
                && Value(2, "identity", "phone") == "000410" && Read(3, Item(3)["notes"]) == "note body",
                "Mac escaped quotes, notes, card, identity and numeric strings must survive.");

            var windows = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(Windows)).ToArray();
            Check(await Import(windows, VaultImportFormat.OnePasswordWindowsSv) == 3, "Windows SV with UTF-16 BOM should restore all rows.");
            Check(Value(0, "login", "password") == " exact \"quoted\" SV password "
                && Read(0, Item(0)["login"]!["uris"]![1]!["uri"]) == "https://second-fixture.invalid"
                && Value(1, "card", "code") == "007" && Value(1, "card", "expMonth") == "1" && Value(1, "card", "expYear") == "2034"
                && Value(2, "identity", "email") == "identity@example.invalid", "SV preserves both URIs, expiration, code and email.");
            var extra = Item(0)["fields"]!.AsArray().Single(field => Read(0, field!["name"]) == "FIXTURE 1: PRIVATE KEY")!;
            Check(extra["type"]!.GetValue<int>() == 1 && Read(0, extra["value"]) == "fixture private value"
                && !endpoint.Payload.ToJsonString().Contains("fixture private value", StringComparison.Ordinal)
                && !endpoint.Payload.ToJsonString().Contains("SV password", StringComparison.Ordinal),
                "Unmapped data stays hidden and source secrets remain encrypted on the wire.");

            Check(await Import(Encoding.UTF8.GetBytes(Modern), VaultImportFormat.OnePasswordCsv) == 1
                && Value(0, "login", "password") == " modern password " && Value(0, "login", "totp") == "JBSWY3DPEHPK3PXP"
                && BitwardenCrypto.DecryptText(endpoint.Payload["folders"]![0]!["name"]!.ToString(), userKey) == "Work",
                "The existing modern CSV entry still restores login, TOTP and folder.");

            foreach (var (data, format) in new (byte[], VaultImportFormat)[]
            {
                (Encoding.UTF8.GetBytes(Mac + "\nBad,Login,data"), VaultImportFormat.OnePasswordCsv),
                (Encoding.UTF8.GetBytes(Modern), VaultImportFormat.OnePasswordWindowsSv),
                (Encoding.UTF8.GetBytes("UUID,TITLE,USERNAME,PASSWORD\n1,title,user,secret\n2,\"unclosed"), VaultImportFormat.OnePasswordWindowsSv),
                (new byte[] { 0xef, 0xbb, 0xbf, 0xff }, VaultImportFormat.OnePasswordCsv),
            })
            {
                try { await Import(data, format); }
                catch (VaultInputException) { continue; }
                throw new InvalidOperationException("Malformed 1Password input accepted.");
            }
            Check(endpoint.Writes == 3, "Malformed later rows never create a partial vault import.");

            Task<int> Import(byte[] source, VaultImportFormat format) => session.ImportBackupAsync(source, format, null, CancellationToken.None);
            JsonNode Item(int row) => endpoint.Payload["ciphers"]![row]!;
            string? Value(int row, string type, string field) => Read(row, Item(row)[type]![field]);
            string? Read(int row, JsonNode? node)
            {
                var key = BitwardenCrypto.UnwrapSymmetricKey(Item(row)["key"]!.ToString(), userKey);
                try { return BitwardenCrypto.DecryptText(node?.ToString(), key); }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
        }
        finally { CryptographicOperations.ZeroMemory(userKey); }
        Console.WriteLine("PASS: legacy 1Password Mac CSV and Windows SV, modern CSV, exact secrets, structured data, protected extras, and atomic encrypted import.");
    }

    private static void Check(bool rule, string message)
    {
        if (!rule) throw new InvalidOperationException(message);
    }

    private sealed class ImportEndpoint : HttpMessageHandler
    {
        internal JsonObject Payload { get; private set; } = new();
        internal int Writes { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "1p-fixture.invalid", AbsolutePath: "/api/ciphers/import" },
                "Unexpected test endpoint.");
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            Writes++;
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyOnePasswordDelimitedV2Async(VaultSession session, V2Server server)
    {
        foreach (var (source, format, count, name, password) in new[]
        {
            (OnePasswordDelimitedChecks.Mac, VaultImportFormat.OnePasswordCsv, 4, "Mac portal", " exact \"quoted\" password "),
            (OnePasswordDelimitedChecks.Windows, VaultImportFormat.OnePasswordWindowsSv, 3, "Windows portal", " exact \"quoted\" SV password "),
        })
        {
            Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(source), format, null, CancellationToken.None) == count,
                "Legacy 1Password source imports in a V2 vault.");
            await session.SyncAsync(CancellationToken.None);
            var items = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
            Assert(items.Single(item => item.Fields["name"] == name).Fields["password"] == password
                && items.Any(item => item.Type == 3 && item.Fields["number"] == "4111111111111111")
                && items.Any(item => item.Type == 4 && !string.IsNullOrEmpty(item.Fields["firstName"])),
                "Legacy 1Password login, card and identity survive encrypted V2 sync.");
        }
        Console.WriteLine("PASS: legacy 1Password Mac CSV and Windows SV encrypted V2 round-trips.");
    }
}
