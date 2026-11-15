using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class DashlaneImportChecks
{
    internal const string Credentials = """
        username,username2,title,password,note,url,category,otpUrl,otpSecret
        sample-user,another-user,Dashlane login fixture, dashlane fixture password ,"first line
        second line, still notes",https://sample.invalid,Work,JBSWY3DPEHPK3PXP,old-fixture-otp
        """;

    private static readonly (string Name, string Csv)[] Sheets =
    [
        ("credentials.csv", Credentials),
        ("payments.csv", """
            type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,issuing_bank,note,name
            payment_card,Sample Holder,,4111111111111111,007,06,2031,,,,,Dashlane card
            credit_card,Dashlane older card,,5555555555554444,005,10,2030,,,,,
            bank,Dashlane bank,Sample Holder,,,,,00012,000011,Sample Bank,,
            """),
        ("ids.csv", """
            type,number,name,issue_date,expiration_date,place_of_issue,state
            passport,P0001,Sample Middle Holder,2020-1-2,2030-1-2,CA,
            license,D0001,Sample Holder,2021-2-3,2031-2-3,CA,ON
            social_security,S0001,Sample Holder,,,,
            """),
        ("personal-info.csv", """
            type,title,first_name,last_name,email,item_name,address,zip,phone_number,address_door_code
            name,Dr,Sample,Holder,,,,,,
            email,,,,a@example.invalid,first,,,,
            email,,,,second@example.invalid,second,,,,
            address,,,,,office,Example Street,00012,,0017
            """),
        ("securenotes.csv", """
            title,note
            Dashlane note,"This has a comma, and ""quotes""."
            """),
        ("wifi.csv", """
            title,ssid,password
            Dashlane Wi-Fi,SampleSSID,fixture wifi password
            """),
    ];

    private const string Legacy = """
        {"AUTHENTIFIANT":[{"title":"Legacy Dashlane login","domain":"https://old.invalid","secondaryLogin":"fixture-secondary","email":"email@example.invalid","password":"old-fixture-password"}],
         "ADDRESS":[{"addressName":"Legacy address","addressFull":"Fixture lane","zipcode":"0001"}],
         "PAYMENTMEANS_CREDITCARD":[{"bank":"Legacy card","cardNumber":"4111111111111111","owner":"Sample Holder","securityCode":"003"}],
         "BANKSTATEMENT":[{"BankAccountName":"Legacy bank","accountNumber":"000456","routingNumber":"00012"}],
         "SECURENOTE":[{"title":"Legacy note","content":"fixture note","extra":{"opaque":"fixture secret detail"}}],
         "CUSTOM":[{"title":"Future Dashlane item","secret":"future fixture value"}]}
        """;

    public static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var server = new ImportTransport();
            using var http = new HttpClient(server);
            using var snapshot = JsonDocument.Parse("{}");
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://migration.invalid");
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot.RootElement.Clone()), key.ToArray(), "fixture-encrypted-key");
            Task<int> Import(byte[] data, VaultImportFormat format = VaultImportFormat.DashlaneCsv) =>
                session.ImportBackupAsync(data, format, null, CancellationToken.None);

            Check(await Import(Encoding.UTF8.GetBytes(Credentials)) == 1, "Individual credentials CSV is detected by headers");
            Check(await Import(Zip(Sheets)) == 10, "All six archive categories upload in a single batch");
            var items = OpenItems();
            var login = items["Dashlane login fixture"];
            Check(Field(login, "login", "password") == " dashlane fixture password " &&
                Field(login, "login", "totp") == "JBSWY3DPEHPK3PXP" &&
                Read(login, login["login"]!["uris"]![0]!["uri"]!) == "https://sample.invalid" &&
                Read(login, login["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == "first line\nsecond line, still notes" &&
                Custom(login, "username2") == "another-user", "Login preserves multiline notes, spaces, OTP URL preference and extra username");
            Check(BitwardenCrypto.DecryptText(server.Payload!["folders"]![0]!["name"]!.ToString(), key) == "Work"
                && server.Payload["folderRelationships"]!.AsArray().Count == 1, "Category maps to a vault folder");
            var card = items["Dashlane card"];
            Check(Field(card, "card", "number") == "4111111111111111" && Field(card, "card", "code") == "007" &&
                Field(card, "card", "cardholderName") == "Sample Holder" && Field(card, "card", "expMonth") == "6" &&
                Field(card, "card", "brand") == "Visa" &&
                Field(items["Dashlane older card"], "card", "brand") == "Mastercard", "Both card aliases retain native secret fields");
            Check(Field(items["Dashlane bank"], "bankAccount", "routingNumber") == "00012" &&
                Field(items["Dashlane bank"], "bankAccount", "accountNumber") == "000011" &&
                Field(items["Dashlane bank"], "bankAccount", "bankName") == "Sample Bank", "Bank mapping preserves leading zeros");
            Check(Field(items["Sample Middle Holder passport"], "passport", "expirationDate") == "2030-01-02" &&
                Field(items["Sample Holder license"], "driversLicense", "issuingState") == "ON" &&
                Field(items["Sample Holder social_security"], "identity", "ssn") == "S0001", "ID types and normalized dates are preserved");
            Check(Field(items["Sample Holder"], "identity", "email") == "a@example.invalid" &&
                Custom(items["Sample Holder"], "email") == "second@example.invalid" &&
                Custom(items["Sample Holder"], "address_door_code") == "0017" &&
                Custom(items["Dashlane Wi-Fi"], "password") == "fixture wifi password", "Personal duplicates and Wi-Fi secrets remain masked");
            Check(Read(items["Dashlane note"], items["Dashlane note"]["notes"]!) == "This has a comma, and \"quotes\".", "Quoted notes are preserved");
            Check(!server.Payload.ToJsonString().Contains("dashlane fixture password", StringComparison.Ordinal)
                && !server.Payload.ToJsonString().Contains("fixture wifi password", StringComparison.Ordinal), "Wire contains encrypted values only");

            Check(await Import(Encoding.UTF8.GetBytes(Legacy), VaultImportFormat.DashlaneJson) == 6, "Historical JSON sections are supported");
            items = OpenItems();
            Check(Field(items["Legacy Dashlane login"], "login", "username") == "fixture-secondary" &&
                Custom(items["Legacy Dashlane login"], "email") == "email@example.invalid" &&
                Field(items["Legacy card"], "card", "code") == "003" &&
                Field(items["Legacy address"], "identity", "postalCode") == "0001" &&
                Custom(items["Legacy note"], "extra").Contains("fixture secret detail", StringComparison.Ordinal) &&
                Custom(items["Future Dashlane item"], "secret") == "future fixture value", "Legacy fields and unknown structured data survive encryption");

            var written = server.Requests;
            foreach (var bad in new[]
            {
                Zip([Sheets[0], Sheets[0]]),
                Zip([("credentials.csv", Credentials), ("payments.csv", Credentials)]),
                Zip([("../credentials.csv", Credentials)]),
                Zip([("unrecognized.csv", Credentials)]),
                "username,username,password,url\none,two,secret,https://sample.invalid"u8.ToArray(),
                "username,password,url\none,\"unterminated,https://sample.invalid"u8.ToArray(),
                "PK\u0003\u0004"u8.ToArray(),
            })
            {
                try { await Import(bad); throw new InvalidOperationException("Malformed Dashlane input was accepted"); }
                catch (VaultInputException) { }
            }
            Check(written == server.Requests, "No partial import occurs when a member of a ZIP is invalid");

            Dictionary<string, JsonNode> OpenItems() =>
                server.Payload!["ciphers"]!.AsArray().ToDictionary(node => Read(node!, node!["name"]!), node => node!);

            string Field(JsonNode item, string section, string property) => Read(item, item[section]![property]!);

            string Read(JsonNode item, JsonNode value)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(value.ToString(), itemKey)!; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }

            string Custom(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().Single(node => Read(item, node!["name"]!) == name)!;
                Check(field["type"]!.GetValue<int>() == 1, "Unmapped values are masked");
                return Read(item, field["value"]!);
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Dashlane CSV, whole ZIP and legacy JSON, encrypted wire, current and legacy cards, mixed records, preserved secrets and atomic validation.");
    }

    private static byte[] Zip((string Name, string Csv)[] sheets)
    {
        using var output = new MemoryStream();
        using (var archive = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, csv) in sheets)
            {
                using var stream = archive.CreateEntry(name).Open();
                stream.Write(Encoding.UTF8.GetBytes(csv));
            }
        return output.ToArray();
    }

    private static void Check(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }

    private sealed class ImportTransport : HttpMessageHandler
    {
        public JsonObject? Payload { get; private set; }
        public int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "migration.invalid", AbsolutePath: "/api/ciphers/import" },
                "Unexpected synthetic endpoint");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }
}