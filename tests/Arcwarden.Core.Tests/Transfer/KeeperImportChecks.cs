using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class KeeperImportChecks
{
    internal const string Totp = "otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP";
    internal const string Csv = """"
        Folder,Title,Login,Password,Website Address,Notes,Shared Folder,Custom Fields
        Work\Accounts,Portal,fixture-user," private fixture password ","https://portal.invalid","first line
        line with ""quotes""",,TFC:Keeper,otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP,Recovery Key,fixture recovery
        Domestic,Passport,,,,,Travel#edit,Passport Number,000123,Name,Casey M Example,Date of Birth,1/2/2000,Date Issued,9/2/2024,Date,9/2/2034
        Banking,Account,business-user,password,https://bank.invalid,,,Bank Account,Checking | 001234567 | 00056789,Name,Casey Example
        """";

    internal static byte[] Json(VaultSshKey ssh) => Encoding.UTF8.GetBytes("""
        {
          "shared_folders": [{ "path": "Shared/Team" }],
          "records": [
            {
              "uid": "login-1", "$type": "login", "title": "Keeper login", "login": "keeper-user",
              "password": " JSON fixture secret ", "login_url": "https://keeper.invalid", "notes": "Notes",
              "folders": [{ "shared_folder": "Work", "folder": "Accounts\\Web" }, { "folder": "Alternate" }],
              "custom_fields": { "$url:other:1": ["https://other.invalid", "https://keeper.invalid"],
                "$oneTimeCode::1": ["otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP", "EXTRA-TOTP"],
                "$secret:Recovery": "fixture secret field",
                "$securityQuestion": { "question": "Fixture question", "answer": "private fixture answer" } },
              "references": { "$addressRef::1": ["address-1"] }
            },
            { "$type": "secureNote", "title": "Keeper note", "notes": "Secure fixture note",
              "custom_fields": { "custom": ["first", "second"] } },
            { "$type": "bankCard", "title": "Keeper card",
              "custom_fields": { "$text:cardholderName": "Casey Example", "$paymentCard::1": [
                { "cardNumber": "4111111111111111", "cardExpirationDate": "02/32" },
                { "cardNumber": "5555555555554444", "cardSecurityCode": "098" }
              ], "$pinCode": "0042" } },
            { "uid": "address-1", "$type": "address", "title": "Keeper identity",
              "custom_fields": { "$name::1": {"first": "Casey", "middle": "M", "last": "Example"},
                "$email": "test@example.invalid", "$address": {"street1": "100 Fixture Road", "city": "Sample City", "country": "US"} } },
            { "$type": "sshKeys", "title": "Keeper SSH", "custom_fields": {
                "$keyPair::1": { "privateKey": __PRIVATE__ }, "$host": {"hostName": "ssh.invalid", "port": 22} } },
            { "$type": "sshKeys", "title": "Unrecognized key",
              "custom_fields": { "$keyPair::1": { "privateKey": "unknown-format-ssh-secret" } } },
            { "$type": "bankAccount", "title": "Keeper bank",
              "custom_fields": { "$name": {"first":"Casey","last":"Example"},
                "$bankAccount::1": {"accountType":"Savings","accountNumber":"00123","routingNumber":"00054"} } },
            { "$type": "driverLicense", "title": "Keeper license",
              "custom_fields": { "$accountNumber:dlNumber:1":"000057", "$birthDate": 946771200000, "$expirationDate":"2031-02-03" } },
            { "$type": "passport", "title": "Keeper passport",
              "custom_fields": { "$accountNumber:passportNumber": "000987", "$name": {"first":"Casey","middle":"M","last":"Example"},
                "$date:dateIssued":"2025-01-01" } }
          ]
        }
        """.Replace("__PRIVATE__", System.Text.Json.JsonSerializer.Serialize(ssh.PrivateKey), StringComparison.Ordinal));

    public static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        var ssh = VaultSshKey.Generate();
        try
        {
            using var server = new KeeperTransport();
            using var http = new HttpClient(server);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://keeper-import.invalid");
            var target = Guid.NewGuid();
            var snapshot = System.Text.Json.JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = target, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            using var vault = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-envelope");
            Task<int> Import(string csv) => vault.ImportBackupAsync(Encoding.UTF8.GetBytes(csv), VaultImportFormat.KeeperCsv,
                null, target, CancellationToken.None);

            Check(await Import("\uFEFF" + Csv) == 4, "Keeper CSV preserves the bank portal login and financial record.");
            var login = Item("Portal", 1);
            Check(Field(login, "login", "password") == " private fixture password "
                && Field(login, "login", "totp") == Totp && Extra(login, "Recovery Key") == ("fixture recovery", true)
                && Unseal(login, login["notes"]).Replace("\r\n", "\n", StringComparison.Ordinal) == "first line\nline with \"quotes\"",
                "BOM, quotes, multiline notes, password whitespace, TOTP and masked custom fields survive.");
            var csvPassport = Item("Passport", 8);
            Check(Field(csvPassport, "passport", "passportNumber") == "000123"
                && Field(csvPassport, "passport", "dateOfBirth") == "2000-01-02"
                && Field(csvPassport, "passport", "issueDate") == "2024-09-02"
                && Field(csvPassport, "passport", "givenName") == "Casey M"
                && Folder(csvPassport) == "Destination/Travel/Domestic"
                && Folder(login) == "Destination/Work/Accounts"
                && Field(Item("Account", 6), "bankAccount", "accountNumber") == "001234567"
                && Field(Item("Account", 1), "login", "username") == "business-user",
                "CSV document, bank account, portal login and nested/shared paths survive.");
            Check(await Import("Personal,Legacy note,,,,Note text") == 1 && Item("Legacy note", 2) is not null,
                "A six-column Keeper CSV without a header is supported.");

            var input = Json(ssh);
            Check(await vault.ImportBackupAsync(input, VaultImportFormat.KeeperJson, null, target, CancellationToken.None) == 9,
                "Keeper JSON imports all known records and preserves the unsupported SSH key as a note.");
            login = Item("Keeper login", 1);
            var card = Item("Keeper card", 3);
            Check(Field(login, "login", "totp") == Totp && login["login"]!["uris"]!.AsArray().Count == 2
                && Extra(login, "oneTimeCode") == ("EXTRA-TOTP", true)
                && Extra(login, "secret:Recovery") == ("fixture secret field", true)
                && Extra(login, "Keeper folder").Value == "Alternate"
                && Extra(login, "Keeper reference (address)") == ("100 Fixture Road, Sample City, US", true)
                && Folder(login) == "Destination/Work/Accounts/Web", "JSON preserves extra TOTP, URLs, folder relationships and references.");
            Check(Field(card, "card", "number") == "4111111111111111" && Field(card, "card", "expYear") == "2032"
                && card["card"]!["code"] is null && Extra(card, "paymentCard [2]/cardSecurityCode") == ("098", true)
                && Extra(card, "pinCode") == ("0042", true), "Card groups never borrow the security code of a different card.");
            Check(Field(Item("Keeper identity", 4), "identity", "address1") == "100 Fixture Road"
                && Field(Item("Keeper SSH", 5), "sshKey", "keyFingerprint") == ssh.Fingerprint
                && Extra(Item("Unrecognized key", 2), "Private key") == ("unknown-format-ssh-secret", true)
                && Field(Item("Keeper bank", 6), "bankAccount", "routingNumber") == "00054"
                && Field(Item("Keeper license", 7), "driversLicense", "dateOfBirth") == "2000-01-02"
                && Field(Item("Keeper passport", 8), "passport", "passportNumber") == "000987",
                "Every typed value survives, including a verified SSH fingerprint and a masked unsupported private key.");
            Check(server.Payload!["ciphers"]!.AsArray().OfType<JsonNode>().All(
                    item => item["encryptedFor"]?.ToString() == vault.UserId.ToString()),
                "Every legacy imported record is bound to the authenticated account.");
            var wire = server.Payload!.ToJsonString();
            Check(!wire.Contains("fixture secret", StringComparison.Ordinal) && !wire.Contains("Fixture Road", StringComparison.Ordinal)
                && !wire.Contains("OPENSSH PRIVATE KEY", StringComparison.Ordinal) && !wire.Contains(Totp, StringComparison.Ordinal),
                "Only encrypted Keeper data reaches the import endpoint.");

            var requests = server.Requests;
            await Reject(() => Import("Personal,Valid,,,,note\nPersonal,Bad,,, ,note,,orphan field"));
            await Reject(() => Import("Personal,Invalid,,,,\"unterminated"));
            foreach (var json in new[] { "{}", """{"records":[{"title":"first"},null]}""",
                """{"records":[{"title":"wrong fields","custom_fields":42}]}""",
                """{"records":[{"uid":"duplicate"},{"uid":"duplicate"}]}""" })
                await Reject(() => vault.ImportBackupAsync(Encoding.UTF8.GetBytes(json), VaultImportFormat.KeeperJson, null,
                    CancellationToken.None));
            Check(server.Requests == requests, "Malformed CSV and JSON cannot partially upload earlier records.");

            JsonNode Item(string name, int type) => server.Payload!["ciphers"]!.AsArray().OfType<JsonNode>()
                .Single(item => item["type"]!.GetValue<int>() == type && Unseal(item, item["name"]) == name);
            string Field(JsonNode item, string section, string name) => Unseal(item, item[section]![name]);
            (string Value, bool Masked) Extra(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().OfType<JsonNode>().Single(candidate => Unseal(item, candidate["name"]) == name);
                return (Unseal(item, field["value"]), field["type"]!.GetValue<int>() == 1);
            }
            string Unseal(JsonNode item, JsonNode? field)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(field?.ToString(), itemKey) ?? ""; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
            string Folder(JsonNode item)
            {
                var index = server.Payload!["ciphers"]!.AsArray().IndexOf(item);
                var relation = server.Payload["folderRelationships"]!.AsArray().OfType<JsonNode>()
                    .Single(value => value["key"]!.GetValue<int>() == index);
                var name = server.Payload["folders"]![relation["value"]!.GetValue<int>()]!["name"]!.ToString();
                return BitwardenCrypto.DecryptText(name, key)!;
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Keeper CSV and JSON, eight item types, folders and references, multi-card separation, masked fields, encrypted upload and atomic validation.");
    }

    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private static async Task Reject(Func<Task<int>> import)
    {
        try { await import(); }
        catch (VaultInputException) { return; }
        throw new InvalidOperationException("Malformed Keeper export was accepted.");
    }

    private sealed class KeeperTransport : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public JsonObject? Payload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "keeper-import.invalid", AbsolutePath: "/api/ciphers/import" }
                && request.Headers.Authorization?.Parameter == "fixture-token", "Unexpected Keeper fixture endpoint.");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyKeeperV2Async(VaultSession session, V2Server server)
    {
        var ssh = VaultSshKey.Generate();
        var cancellation = CancellationToken.None;
        Assert(await session.ImportBackupAsync(KeeperImportChecks.Json(ssh), VaultImportFormat.KeeperJson, null, cancellation) == 9,
            "Keeper JSON imports all types into V2.");
        await session.SyncAsync(cancellation);
        var drafts = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(drafts.Select(draft => draft.Type).Distinct().Order().SequenceEqual(Enumerable.Range(1, 8))
            && drafts.Single(draft => draft.Type == 5).Fields["keyFingerprint"] == ssh.Fingerprint
            && drafts.Single(draft => draft.Type == 1).Fields["totp"] == KeeperImportChecks.Totp
            && drafts.Single(draft => draft.Type == 2 && draft.Fields["name"] == "Unrecognized key").CustomFields!
                .Any(field => field.Name == "Private key" && field.Type == VaultFieldType.Hidden),
            "V2 restores all imported types and hidden fields after encrypted sync.");
        Console.WriteLine("PASS: Keeper JSON eight item types and encrypted V2 sync round-trip.");
    }
}
