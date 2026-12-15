using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class DesktopMigrationChecks
{
    private const string KasperskySeed = """
        Websites

        Website name: 测试 Portal
        Website URL: fixture.invalid:8443/account
        Login name: Work
        Login: synthetic-user
        Password: INSERT_TEST_PASSWORD
        Recovery code: 00421
        Comment: 第一行
        Applications
        Password: this is comment text, not a field

        ---

        literal divider above

        ---

        Applications

        Application: Remote console
        Login name: Admin
        Login: fixture-admin
        Password: fixture-app-password
        Comment: Key: fixed value
        ---

        Notes

        Name: 安全备注
        Text: 首行
        Login: this is inside the note
        End of note
        """;
    internal const string KasperskyPassword = " synthetic Web password: x ";
    internal static string Kaspersky => KasperskySeed.Replace("INSERT_TEST_PASSWORD", KasperskyPassword, StringComparison.Ordinal);

    internal const string Passbolt = """"
        "url","username","password","totp","extra","name","grouping","fav"
        "https://fixture.example.invalid","fixture-account","synthetic, ""quoted"" Passbolt password","JBSWY3DPEHPK3PXP","Description one
        Description two: quoted ""example""","Passbolt portal","Workspace\Operations","1"
        "","","","","Synthetic plain description","Passbolt note","(none)","0"
        """";

    private const string ZohoSeed = """
        "Password Name","Description","Password URL","SecretData","Notes","CustomData","Tags","Classification","Favorite","TOTP","Folder Name"
        "Zoho portal","Team document","https://zoho-fixture.invalid:5001/#/login","SecretType:Web Account
        User Name:sample@zoho-fixture.invalid
        Password:INSERT_ZOHO_TEST_PASSWORD
        ","First line
        Second line","Recovery:012345
        Auxiliary:keep:both colons",dept,E,1,otpauth://totp/Zoho?secret=JBSWY3DPEHPK3PXP,Enterprise/Operations
        "Zoho note",,,"SecretType:Note","Private note","Reference ID:03410",,E,0,,Enterprise
        """;

    internal static string Zoho => ZohoSeed.Replace("INSERT_ZOHO_TEST_PASSWORD", " zoho, pass:with colon ", StringComparison.Ordinal);

    internal const string ZohoLegacy = """
        "Secret Name","Secret URL","SecretData","Notes","CustomData","Favorite","login_totp","Folder Name"
        "Zoho legacy portal","https://legacy-zoho.invalid","SecretType:Web Account
        Login Name:legacy-user
        Passphrase:legacy-secret
        ",,,0,JBSWY3DPEHPK3PXP,
        """;

    internal const string TrueKey = """
        kind,name,title,login,password,url,memo,favorite,note,document_content,cardholder,number,expiryDate,cvv,pin,serial
        login,True Key portal,,fixture-login,"  synthetic, ""quoted"" password  ",https://true-key.invalid,"First line
        Second line",TRUE,,,,,,,,
        cc,,True Key card,,,,,false,Card memo,,Fixture Cardholder,4111111111111111,2031-04-01T00:30:00+02:00,007,0024,
        document,,True Key note,,,,,,Secondary note,Primary document,,,,,,000123
        """;
    internal const string Passky = """
        {"encrypted":false,"passwords":[
          {"website":"https://passky.invalid/","username":"fixture 繁體","password":" synthetic-passky-password ","message":"First line\nSecond line"},
          {"website":"","username":"","password":"","message":"Only a note"}
        ]}
        """;

    internal const string RememBear = """
        name,type,trash,website,username,password,notes,cardholder,number,verification,expiryMonth,expiryYear,pin,zipCode
        "Bear portal",LoginItem,false,https://only-a-bear.invalid,bear-user,"synthetic,bear password",Login note,,,,,,,
        "Bear card",CreditCardItem,false,,,,"Line one
        Line two","Fixture Bear",4111111111111111,007,03,2031,0042,01234
        "Bear note",NoteItem,false,,,,Plain note,,,,,,,
        "Old Bear login",LoginItem,true,https://trash-bear.invalid,discard,discard,,,,,,,,
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var endpoint = new ImportEndpoint();
            using var http = new HttpClient(endpoint);
            var target = Guid.NewGuid();
            var account = new AccountProfile(Guid.NewGuid(), "migration@example.invalid", AccountServer.SelfHosted,
                "https://desktop-migration.invalid");
            var snapshot = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = target, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-envelope");
            Task<int> Import(byte[] bytes, VaultImportFormat format) =>
                session.ImportBackupAsync(bytes, format, null, target, CancellationToken.None);

            var windowsText = Kaspersky.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", "\r\n", StringComparison.Ordinal);
            foreach (var encoding in new[] { Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode })
            {
                var bytes = encoding.GetPreamble().Concat(encoding.GetBytes(windowsText)).ToArray();
                Check(await Import(bytes, VaultImportFormat.KasperskyTxt) == 3, "The complete Kaspersky text import should succeed in each supported encoding.");
                var login = Item(0, "测试 Portal: Work", 1);
                var application = Item(1, "Remote console: Admin", 1);
                var note = Item(2, "安全备注", 2);
                Check(Field(login, "login", "username") == "synthetic-user" && Field(login, "login", "password") == KasperskyPassword
                    && Read(login, login["login"]!["uris"]![0]!["uri"]) == "http://fixture.invalid:8443/account"
                    && Read(login, login["notes"]) == "第一行\nApplications\nPassword: this is comment text, not a field\n\n---\n\nliteral divider above"
                    && Extra(login, "Recovery code") == ("00421", 1), "Kaspersky keeps credentials, URL, masked extras and the full comment.");
                Check(application["login"]!["uris"] is null && Field(application, "login", "password") == "fixture-app-password"
                    && Read(application, application["notes"]) == "Key: fixed value"
                    && Read(note, note["notes"]) == "首行\nLogin: this is inside the note\nEnd of note"
                    && Relationships().SequenceEqual([0, 0, 0]), "Application and note records survive without adding an artificial URL.");
                Check(!endpoint.Wire.Contains("fixture-app-password", StringComparison.Ordinal)
                    && !endpoint.Wire.Contains(KasperskyPassword, StringComparison.Ordinal), "Kaspersky item data must be encrypted before upload.");
            }

            Check(await Import(Encoding.UTF8.GetBytes(Passbolt), VaultImportFormat.PassboltCsv) == 2,
                "Passbolt LastPass-compatible export maps both resources using the existing parser.");
            var portal = Item(0, "Passbolt portal", 1);
            var plain = Item(1, "Passbolt note", 2);
            Check(portal["favorite"]!.GetValue<bool>() && Field(portal, "login", "username") == "fixture-account"
                && Field(portal, "login", "password") == "synthetic, \"quoted\" Passbolt password"
                && Field(portal, "login", "totp") == "JBSWY3DPEHPK3PXP"
                && Read(portal, portal["notes"])?.Replace("\r\n", "\n", StringComparison.Ordinal)
                    == "Description one\nDescription two: quoted \"example\""
                && Read(plain, plain["notes"]) == "Synthetic plain description"
                && BitwardenCrypto.DecryptText(endpoint.Payload["folders"]![1]!["name"]!.ToString(), key) == "Destination/Workspace/Operations"
                && Relationships().SequenceEqual([1, 0]), "Passbolt keeps the folder, favorite, TOTP, quoted password and multiline notes.");
            Check(!endpoint.Wire.Contains("Passbolt password", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("JBSWY3DPEHPK3PXP", StringComparison.Ordinal), "Passbolt secrets must be encrypted before upload.");

            Check(await Import(Encoding.UTF8.GetBytes(Zoho), VaultImportFormat.ZohoVaultCsv) == 2,
                "Zoho restores logins and notes through the personal import endpoint.");
            var zoho = Item(0, "Zoho portal", 1);
            var zohoNote = Item(1, "Zoho note", 2);
            Check(zoho["favorite"]!.GetValue<bool>() && Field(zoho, "login", "username") == "sample@zoho-fixture.invalid"
                && Field(zoho, "login", "password") == " zoho, pass:with colon "
                && Field(zoho, "login", "totp") == "otpauth://totp/Zoho?secret=JBSWY3DPEHPK3PXP"
                && Read(zoho, zoho["login"]!["uris"]![0]!["uri"]) == "https://zoho-fixture.invalid:5001/#/login"
                && Read(zoho, zoho["notes"])?.Replace("\r\n", "\n", StringComparison.Ordinal) == "First line\nSecond line"
                && Extra(zoho, "Recovery") == ("012345", 1) && Extra(zoho, "Auxiliary") == ("keep:both colons", 1)
                && Extra(zoho, "Description") == ("Team document", 1)
                && Extra(zohoNote, "Reference ID") == ("03410", 1)
                && Relationships().SequenceEqual([1, 2])
                && BitwardenCrypto.DecryptText(endpoint.Payload["folders"]![1]!["name"]!.ToString(), key) == "Destination/Enterprise/Operations",
                "Zoho preserves nested folders, preserved password spacing, notes, TOTP, favorites and masked custom fields.");
            Check(!endpoint.Wire.Contains("zoho, pass:with colon", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("012345", StringComparison.Ordinal), "Zoho credentials and custom fields are encrypted before upload.");
            Check(await Import(Encoding.UTF8.GetBytes(ZohoLegacy), VaultImportFormat.ZohoVaultCsv) == 1
                && Field(Item(0, "Zoho legacy portal", 1), "login", "totp") == "JBSWY3DPEHPK3PXP",
                "Zoho legacy secret titles, URLs and TOTP columns are supported.");

            Check(await Import(Encoding.UTF8.GetBytes(RememBear), VaultImportFormat.RememBearCsv) == 3,
                "RememBear imports active entries and excludes trashed entries.");
            var bear = Item(0, "Bear portal", 1);
            var card = Item(1, "Bear card", 3);
            var bearNote = Item(2, "Bear note", 2);
            Check(Field(bear, "login", "password") == "synthetic,bear password" && Field(card, "card", "brand") == "Visa"
                && Field(card, "card", "cardholderName") == "Fixture Bear" && Field(card, "card", "expMonth") == "3"
                && Field(card, "card", "expYear") == "2031" && Field(card, "card", "code") == "007"
                && Extra(card, "PIN") == ("0042", 1) && Extra(card, "Zip Code") == ("01234", 1)
                && Read(card, card["notes"])?.Replace("\r\n", "\n", StringComparison.Ordinal) == "Line one\nLine two"
                && Read(bearNote, bearNote["notes"]) == "Plain note" && Relationships().SequenceEqual([0, 0, 0]),
                "RememBear preserves logins, secure notes, card metadata, masked PINs and ZIP codes.");
            Check(!endpoint.Wire.Contains("synthetic,bear password", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("4111111111111111", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("Old Bear login", StringComparison.Ordinal), "RememBear never uploads unencrypted credentials.");

            Check(await Import(Encoding.UTF8.GetBytes(TrueKey), VaultImportFormat.TrueKeyCsv) == 3,
                "True Key imports logins, cards and documents from the same CSV.");
            var trueKeyLogin = Item(0, "True Key portal", 1);
            var trueKeyCard = Item(1, "True Key card", 3);
            var trueKeyNote = Item(2, "True Key note", 2);
            Check(trueKeyLogin["favorite"]!.GetValue<bool>()
                && Field(trueKeyLogin, "login", "password") == "  synthetic, \"quoted\" password  "
                && Read(trueKeyLogin, trueKeyLogin["login"]!["uris"]![0]!["uri"]) == "https://true-key.invalid"
                && Read(trueKeyLogin, trueKeyLogin["notes"])?.Replace("\r\n", "\n", StringComparison.Ordinal) == "First line\nSecond line"
                && Field(trueKeyCard, "card", "brand") == "Visa" && Field(trueKeyCard, "card", "expMonth") == "4"
                && Field(trueKeyCard, "card", "expYear") == "2031" && Field(trueKeyCard, "card", "code") == "007"
                && Extra(trueKeyCard, "pin") == ("0024", 1) && Extra(trueKeyNote, "serial") == ("000123", 1)
                && Read(trueKeyNote, trueKeyNote["notes"]) == "Primary document" && Extra(trueKeyNote, "note") == ("Secondary note", 1)
                && Relationships().SequenceEqual([0, 0, 0]), "True Key preserves exact passwords, date parts, masked extras and destination.");
            Check(!endpoint.Wire.Contains("quoted", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("4111111111111111", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("Primary document", StringComparison.Ordinal), "True Key secrets must be encrypted.");

            Check(await Import(Encoding.UTF8.GetBytes("\uFEFF" + Passky), VaultImportFormat.PasskyJson) == 2,
                "Passky imports login and note records from an unencrypted JSON backup.");
            var passkyLogin = Item(0, "https://passky.invalid/", 1);
            var passkyNote = Item(1, "--", 2);
            Check(Field(passkyLogin, "login", "username") == "fixture 繁體"
                && Field(passkyLogin, "login", "password") == " synthetic-passky-password "
                && Read(passkyLogin, passkyLogin["login"]!["uris"]![0]!["uri"]) == "https://passky.invalid/"
                && Read(passkyLogin, passkyLogin["notes"]) == "First line\nSecond line"
                && Read(passkyNote, passkyNote["notes"]) == "Only a note"
                && Relationships().SequenceEqual([0, 0]), "Passky keeps exact login fields, notes, and destination.");
            Check(!endpoint.Wire.Contains("synthetic-passky-password", StringComparison.Ordinal)
                && !endpoint.Wire.Contains("Only a note", StringComparison.Ordinal), "Passky secrets must be encrypted.");

            var attempts = endpoint.Requests;
            foreach (var input in new List<(VaultImportFormat Format, byte[] Bytes)>
            {
                (VaultImportFormat.KasperskyTxt, Encoding.UTF8.GetBytes("Websites\n")),
                (VaultImportFormat.KasperskyTxt, Encoding.UTF8.GetBytes("Websites\nWebsite name: first\nPassword: x\nPassword: y\n---")),
                (VaultImportFormat.KasperskyTxt, Encoding.UTF8.GetBytes("Websites\nWebsite name: first\n---\nNotes\nName: incomplete")),
                (VaultImportFormat.KasperskyTxt, [0xef, 0xbb, 0xbf, 0xff]),
                (VaultImportFormat.PassboltCsv, Encoding.UTF8.GetBytes(Passbolt + "\n\"broken\",\"missing fields\"")),
                (VaultImportFormat.ZohoVaultCsv, Encoding.UTF8.GetBytes(Zoho + "\n\"broken\",\"missing fields\"")),
                (VaultImportFormat.RememBearCsv, Encoding.UTF8.GetBytes("name,type,trash,password\nTrashed,LoginItem,true,ignored")),
                (VaultImportFormat.RememBearCsv, Encoding.UTF8.GetBytes(RememBear + "\n\"broken\",\"missing fields\"")),
                (VaultImportFormat.TrueKeyCsv, Encoding.UTF8.GetBytes(TrueKey + "\n\"broken\",\"missing fields\"")),
                (VaultImportFormat.TrueKeyCsv, Encoding.UTF8.GetBytes("name,login,password\nfixture,user,secret")),
                (VaultImportFormat.PasskyJson, Encoding.UTF8.GetBytes(Passky.Replace("false", "true", StringComparison.Ordinal))),
                (VaultImportFormat.PasskyJson, Encoding.UTF8.GetBytes(Passky.Replace("\"Only a note\"", "42", StringComparison.Ordinal))),
                (VaultImportFormat.PasskyJson, Encoding.UTF8.GetBytes("""{"encrypted":false,"passwords":[]}""")),
            })
            {
                try { await Import(input.Bytes, input.Format); }
                catch (VaultInputException) { continue; }
                throw new InvalidOperationException("Malformed desktop migration input was accepted.");
            }
            Check(endpoint.Requests == attempts, "Invalid files must not upload any partial set.");

            JsonNode Item(int index, string name, int type)
            {
                var item = endpoint.Payload["ciphers"]![index]!;
                Check(item["type"]!.GetValue<int>() == type && Read(item, item["name"]) == name, "Imported type or title differs.");
                return item;
            }
            string? Read(JsonNode item, JsonNode? field)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(field?.ToString(), itemKey); }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
            string? Field(JsonNode item, string section, string field) => Read(item, item[section]![field]);
            (string? Value, int Type) Extra(JsonNode item, string name)
            {
                var entry = item["fields"]!.AsArray().Single(field => Read(item, field!["name"]) == name)!;
                return (Read(item, entry["value"]), entry["type"]!.GetValue<int>());
            }
            IEnumerable<int> Relationships() => endpoint.Payload["folderRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>());
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Kaspersky text encodings, multiline notes and app logins; Passbolt and Zoho CSV paths, TOTP and favorites; RememBear, True Key and Passky credentials and notes; encrypted atomic imports.");
    }

    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private sealed class ImportEndpoint : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal string Wire { get; private set; } = "";
        internal JsonNode Payload { get; private set; } = new JsonObject();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "desktop-migration.invalid", AbsolutePath: "/api/ciphers/import" }
                && request.Headers.Authorization?.Parameter == "fixture-token", "Unexpected import destination or authorization.");
            Requests++;
            Wire = await request.Content!.ReadAsStringAsync(cancellation);
            Payload = JsonNode.Parse(Wire)!;
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyDesktopMigrationV2Async(VaultSession session, V2Server server)
    {
        var cancellation = CancellationToken.None;
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DesktopMigrationChecks.Kaspersky),
            VaultImportFormat.KasperskyTxt, null, cancellation) == 3, "Kaspersky completes a V2 import.");
        await session.SyncAsync(cancellation);
        var migrated = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(migrated.Select(item => item.Type).SequenceEqual([1, 1, 2])
            && migrated[0].Fields["password"] == DesktopMigrationChecks.KasperskyPassword
            && migrated[0].CustomFields!.Any(field => field.Name == "Recovery code" && field.Type == VaultFieldType.Hidden)
            && migrated[2].Fields["notes"].StartsWith("首行\n", StringComparison.Ordinal),
            "The Kaspersky source fields survive the encrypted V2 sync.");
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DesktopMigrationChecks.Passbolt),
            VaultImportFormat.PassboltCsv, null, cancellation) == 2, "Passbolt completes a V2 import.");
        await session.SyncAsync(cancellation);
        migrated = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(migrated[0].Fields["totp"] == "JBSWY3DPEHPK3PXP" && migrated[0].Favorite == true
            && migrated[0].FolderId is { } folderId && session.ReadFolders().Any(folder => folder.Id == folderId && folder.Name == "Workspace/Operations")
            && migrated[1].Type == 2, "The Passbolt TOTP, favorites and nested folders survive V2 sync.");
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DesktopMigrationChecks.Zoho),
            VaultImportFormat.ZohoVaultCsv, null, cancellation) == 2, "Zoho completes a V2 import.");
        await session.SyncAsync(cancellation);
        migrated = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(migrated[0].Fields["totp"] == "otpauth://totp/Zoho?secret=JBSWY3DPEHPK3PXP"
            && migrated[0].CustomFields!.Any(field => field.Name == "Recovery" && field.Type == VaultFieldType.Hidden)
            && migrated[0].FolderId is { } zohoFolder && session.ReadFolders().Any(folder => folder.Id == zohoFolder && folder.Name == "Enterprise/Operations")
            && migrated[1].Type == 2, "Zoho's TOTP, nested folder and masked custom fields survive V2 sync.");
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DesktopMigrationChecks.RememBear),
            VaultImportFormat.RememBearCsv, null, cancellation) == 3, "RememBear completes a V2 import.");
        await session.SyncAsync(cancellation);
        migrated = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(migrated.Select(item => item.Type).SequenceEqual([1, 3, 2])
            && migrated[1].Fields["number"] == "4111111111111111"
            && migrated[1].CustomFields!.Any(field => field.Name == "PIN" && field.Type == VaultFieldType.Hidden),
            "RememBear login, payment card and note survive V2 sync without reviving trashed items.");
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DesktopMigrationChecks.TrueKey),
            VaultImportFormat.TrueKeyCsv, null, cancellation) == 3, "True Key completes a V2 import.");
        await session.SyncAsync(cancellation);
        migrated = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(migrated.Select(item => item.Type).SequenceEqual([1, 3, 2])
            && migrated[0].Fields["password"] == "  synthetic, \"quoted\" password  "
            && migrated[1].Fields["expMonth"] == "4" && migrated[1].Fields["code"] == "007"
            && migrated[2].CustomFields!.Any(field => field.Name == "serial" && field.Type == VaultFieldType.Hidden),
            "True Key login, card date, leading zeros and masked extras survive V2 sync.");
        Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(DesktopMigrationChecks.Passky),
            VaultImportFormat.PasskyJson, null, cancellation) == 2, "Passky completes a V2 import.");
        await session.SyncAsync(cancellation);
        migrated = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(migrated.Select(item => item.Type).SequenceEqual([1, 2])
            && migrated[0].Fields["password"] == " synthetic-passky-password " && migrated[1].Fields["notes"] == "Only a note",
            "Passky login and secure note survive V2 sync.");
        Console.WriteLine("PASS: Kaspersky, Passbolt, Zoho Vault, RememBear, True Key and Passky encrypted V2 migration round-trips.");
    }
}
