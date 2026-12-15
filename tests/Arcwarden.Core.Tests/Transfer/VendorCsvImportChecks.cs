using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class VendorCsvImportChecks
{
    internal const string AppleSecret = " password, with \"quotes\" ";
    internal const string AppleNotes = "First line\nSecond line, with a comma";
    internal const string AppleTotp = "otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP";
    internal const string NordSecondUrl = "https://nord-secondary.invalid/a?list=x,y";
    internal const string NordHidden = "synthetic hidden field";

    internal static byte[] Apple => Csv(["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
        ["Apple fixture", "https://apple-fixture.invalid", "apple-user", AppleSecret, AppleNotes, AppleTotp]);
    internal static byte[] LegacyApple => Csv(["Title", "Url", "Username", "Password"],
        ["Safari fixture", "https://safari-fixture.invalid", "safari-user", "legacy synthetic password"]);
    internal const string KeePassCsvSecret = " password with \"quotes\", and spaces ";
    internal const string KeePassCsvNotes = "First line\nSecond line, with quotes \"inside\"";
    internal const string KeePassCsvUrl = "https://keepass-fixture.invalid/a?list=x,y";
    internal const string KeePassCsvTotp = "otpauth://totp/Fixture?secret=JBSWY3DPEHPK3PXP&digits=8&period=45";
    internal static byte[] KeePassCsv => Csv(
        ["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Icon", "Last Modified", "Created"],
        ["Root/Work/Team", "KeePassXC fixture", "csv user", KeePassCsvSecret, KeePassCsvUrl, KeePassCsvNotes, KeePassCsvTotp, "0", "2026-11-02T12:00:00Z", "2026-11-01T12:00:00Z"],
        ["Root/Work/Team", "Same group", "other", "second synthetic password", "", "", "", "", "", ""],
        ["", "Ungrouped", "", "", "", "Synthetic note", "", "", "", ""],
        ["Root/Unused", "", "", "", "", "", "", "", "", ""]);

    internal const string MykiSecret = "  Myki password, with \"quotes\"  ";
    internal static byte[] MykiLogin => Csv(
        ["Nickname", "Url", "Username", "Password", "Additional Info", "Two Factor Secret", "Status"],
        ["旧账号", "https://myki-fixture.invalid", "fixture-login", MykiSecret, "Line one\nLine two, here", "JBSWY3DPEHPK3PXP", "Active"]);
    internal static byte[] MykiIdCards => Csv(
        ["nickname", "status", "tags", "idType", "idNumber", "idName", "idIssuanceDate", "idExpirationDate", "idCountry", "additionalInfo"],
        ["Travel fixture", "Active", "Work,Travel", "Passport", "00001234", "First Middle Last", "2020-2-3", "2030-02-03", "Example", "Document note"],
        ["License fixture", "Active", "", "Driver's Licence", "00004567", "First Last", "", "April 23, 2032", "Example", ""],
        ["ID fixture", "Inactive", "", "National ID", "00007890", "Other Last", "2019-01-22", "", "Example", ""]);

    private static readonly string[] NordHeader = ["name", "url", "additional_urls", "username", "password", "note",
        "cardholdername", "cardnumber", "cvc", "expirydate", "zipcode", "folder", "full_name", "phone_number", "email",
        "address1", "address2", "city", "country", "state", "type", "custom_fields"];
    internal static byte[] Nord => Csv(NordHeader,
        NordRow(("name", "Work/Subfolder")),
        NordRow(("name", "Nord login fixture"), ("type", "password"), ("folder", "Work/Subfolder"),
            ("url", "https://nord-fixture.invalid"), ("additional_urls", JsonSerializer.Serialize(new[] { NordSecondUrl })),
            ("username", "nord-user"), ("password", "synthetic Nord password"),
            ("custom_fields", """[{"label":"Account ID","type":"text","value":"0001"},{"label":"Recovery","type":"hidden","value":"synthetic hidden field"}]""")),
        NordRow(("name", "Nord card fixture"), ("type", "credit_card"), ("folder", "Work/Subfolder"), ("zipcode", "00123"),
            ("cardholdername", "Fixture Cardholder"), ("cardnumber", "4111111111111111"), ("cvc", "007"), ("expirydate", "01 / 31")),
        NordRow(("name", "Nord identity fixture"), ("type", "identity"), ("folder", "Work/Subfolder"),
            ("full_name", "Name Middle Surname Jr"), ("phone_number", "+00 123"), ("email", "identity@example.invalid"),
            ("address1", "123 Fixture Lane"), ("address2", "Apartment 001"), ("city", "Example"), ("state", "Fixture State"),
            ("country", "Germany"), ("zipcode", "00456")),
        NordRow(("name", "Nord note fixture"), ("type", "note"), ("folder", "Work/Subfolder"), ("note", "Synthetic note, with comma and \"quote\"."), ("custom_fields", "null")));

    private const string LastPassPassword = "  fixture LastPass password, <&>  ";
    private const string LastPassNote = "NoteType:Wi-Fi Password\nSSID:Test network\nNotes:Placeholder";
    private const string LastPassBranch = "100 LastPass Fixture Lane";
    private const string LastPassCardNotes = "First note line\nSecond line: comma, quote \"";
    private static readonly string[] LastPassTypes = ["login", "note", "card", "identity", "bank", "license", "passport"];

    private static byte[] LastPass => Csv(["url", "username", "password", "totp", "extra", "name", "grouping", "fav"],
        ["https://lastpass-fixture.invalid", "fixture-user", LastPassPassword, AppleTotp, "", "LastPass login", "(none)", "1"],
        LastPassNoteRow("note", LastPassNote),
        LastPassNoteRow("card", "NoteType:Credit Card\nName on Card:Fixture Holder\nNumber:4111111111111111\n"
            + "Security Code:007\nExpiration Date:June,2031\nNotes:" + LastPassCardNotes),
        LastPassNoteRow("identity", "NoteType:Address\nFirst Name:Fixture\nLast Name:Holder\nCity / Town:Example\n"
            + "Zip / Postal Code:00123\nEmail Address:fixture@example.invalid"),
        LastPassNoteRow("bank", "NoteType:Bank Account\nBank Name:Fixture Bank\nAccount Type:Certificate of Deposit\n"
            + "Account Number:00001\nRouting Number:00002\nBranch Address:" + LastPassBranch),
        LastPassNoteRow("license", "NoteType:Driver's License\nName:Example Middle Surname Jr\nNumber:SYNTHETIC-DL-0001\n"
            + "Date of Birth:June,2,1990\nExpiration Date:February,30,2030\nState:ON"),
        LastPassNoteRow("passport", "NoteType:Passport\nName:Example Middle Surname\nNumber:SYNTHETIC-PASSPORT-0001\n"
            + "Date of Birth:June,2,1990\nIssued Date:June,20,2020\nExpiration Date:June,20,2030"));

    private static byte[] LastPassForm => Csv(
        ["profilename", "profilelanguage", "firstname", "lastname", "ccname", "ccnum", "cccsc", "ccexp", "notes", "grouping"],
        ["LastPass profile", "en-US", "Fixture", "Form", "Fixture Card", "4111111111111111", "006", "2031-02",
            "Legacy form fixture", @"Work\Shared"]);

    private static string[] LastPassNoteRow(string type, string content) =>
        ["http://sn", "", "", "", content, $"LastPass {type}", @"Work\Shared", "0"];

    internal const string MSecurePassword = "  fixture | password, \"quotes\"  ";
    internal static byte[] MSecure => Csv(["mSecure6 CSV export file"],
        ["mSecure login|19195", "Login", "Work,Travel", "First line\nSecond, \"quoted\" line",
            "Recovery|8|fixture | recovery", "Website|2|https://msecure-fixture.invalid", "TOTP|8|JBSWY3DPEHPK3PXP",
            "Username|7|msecure-user", "Password|8|" + MSecurePassword, "Login URL|2|https://msecure-fixture.invalid/signin"],
        ["mSecure card", "Credit Card", "", "Billing note", "PIN|8|0004", "CVV|8|007",
            "Name on Card|0|Fixture Holder", "Card Number|8|4111111111111111", "Expiration Date|0|09-2031"],
        ["mSecure note", "Custom template", "", "plain\nnote", "Unlock code|8|00043", "Label|0|Preserved"]);

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var transport = new ImportTransport();
            using var http = new HttpClient(transport);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://vendor-import.invalid");
            var folderId = Guid.NewGuid();
            var storedFolder = new JsonObject { ["id"] = folderId, ["name"] = BitwardenCrypto.EncryptText("Parent"u8, key) };
            var snapshot = JsonSerializer.SerializeToElement(new JsonObject { ["folders"] = new JsonArray(storedFolder) });
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-encrypted-key");
            Task<int> Import(byte[] bytes, VaultImportFormat format) =>
                session.ImportBackupAsync(bytes, format, null, folderId, CancellationToken.None);

            Check(await Import(Apple, VaultImportFormat.ApplePasswordsCsv) == 1, "Apple CSV imports a login");
            var login = Items()["Apple fixture"];
            Check(Read(login, login["login"]!["password"]!) == AppleSecret
                && Read(login, login["login"]!["username"]!) == "apple-user"
                && Read(login, login["login"]!["uris"]![0]!["uri"]!) == "https://apple-fixture.invalid"
                && Read(login, login["login"]!["totp"]!) == AppleTotp
                && Read(login, login["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == AppleNotes,
                "Safari CSV preserves exact password text, quoted multiline notes and OTPAuth");
            Check(await Import(LegacyApple, VaultImportFormat.ApplePasswordsCsv) == 1
                && Items()["Safari fixture"]["login"]!["totp"] is null, "Older Url-formatted exports need no notes or OTP columns");

            Check(await Import(Nord, VaultImportFormat.NordPassCsv) == 4, "NordPass imports four typed records in one batch");
            var items = Items();
            var nordLogin = items["Nord login fixture"];
            Check(nordLogin["login"]!["uris"]!.AsArray().Count == 2
                && Read(nordLogin, nordLogin["login"]!["uris"]![1]!["uri"]!) == NordSecondUrl
                && Field(nordLogin, "Recovery", expectedType: 1) == NordHidden
                && Field(nordLogin, "Account ID", expectedType: 0) == "0001", "Additional URLs and masked custom fields survive");
            var card = items["Nord card fixture"];
            Check(Read(card, card["card"]!["expMonth"]!) == "1" && Read(card, card["card"]!["expYear"]!) == "2031"
                && Read(card, card["card"]!["brand"]!) == "Visa" && Read(card, card["card"]!["code"]!) == "007"
                && Field(card, "Billing postal code", expectedType: 0) == "00123", "The card keeps its expiry, brand, code and postal code");
            var identity = items["Nord identity fixture"];
            Check(Read(identity, identity["identity"]!["lastName"]!) == "Surname Jr"
                && Read(identity, identity["identity"]!["address2"]!) == "Apartment 001"
                && Read(identity, identity["identity"]!["postalCode"]!) == "00456"
                && Read(identity, identity["identity"]!["country"]!) == "GERMANY", "Identity details and full surnames survive");
            Check(items["Nord note fixture"]["type"]!.GetValue<int>() == 2
                && Read(items["Nord note fixture"], items["Nord note fixture"]["notes"]!) == "Synthetic note, with comma and \"quote\".",
                "NordPass note remains a secure note");
            Check(transport.Payload!["folderRelationships"]!.AsArray().Count == 4
                && transport.Payload["folders"]!.AsArray().Count == 2
                && BitwardenCrypto.DecryptText(transport.Payload["folders"]![1]!["name"]!.ToString(), key) == "Parent/Work/Subfolder",
                "Folder markers are skipped and typed items share the encrypted nested folder");
            Check(!transport.Payload.ToJsonString().Contains("synthetic Nord password", StringComparison.Ordinal)
                && !transport.Payload.ToJsonString().Contains(NordHidden, StringComparison.Ordinal)
                && !transport.Payload.ToJsonString().Contains("Work/Subfolder", StringComparison.Ordinal),
                "Passwords, hidden fields and folder names are encrypted before transport");

            Check(await Import(LastPass, VaultImportFormat.LastPassCsv) == 7, "LastPass imports one item for each vault record");
            var lastPassItems = Items();
            var lastPassTypes = LastPassTypes.Select(name => lastPassItems[$"LastPass {name}"]["type"]!.GetValue<int>());
            Check(lastPassTypes.SequenceEqual(new[] { 1, 2, 3, 4, 6, 7, 8 }), "LastPass selects all seven expected vault types");
            var lastPassLogin = lastPassItems["LastPass login"];
            Check(lastPassLogin["favorite"]!.GetValue<bool>()
                && Read(lastPassLogin, lastPassLogin["login"]!["password"]!) == LastPassPassword
                && Read(lastPassLogin, lastPassLogin["login"]!["totp"]!) == AppleTotp,
                "LastPass login preserves favorites, password whitespace and TOTP");
            var lastPassNote = lastPassItems["LastPass note"];
            Check(Read(lastPassNote, lastPassNote["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == LastPassNote,
                "Unsupported LastPass note template is retained as a secure note");
            var lastPassCard = lastPassItems["LastPass card"];
            Check(Read(lastPassCard, lastPassCard["card"]!["expMonth"]!) == "6"
                && Read(lastPassCard, lastPassCard["card"]!["expYear"]!) == "2031"
                && Read(lastPassCard, lastPassCard["card"]!["code"]!) == "007"
                && Read(lastPassCard, lastPassCard["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == LastPassCardNotes,
                "LastPass card has a native expiry and preserves the multiline note");
            var lastPassIdentity = lastPassItems["LastPass identity"];
            Check(Read(lastPassIdentity, lastPassIdentity["identity"]!["postalCode"]!) == "00123",
                "LastPass address retains leading zeros");
            var bank = lastPassItems["LastPass bank"];
            Check(Read(bank, bank["bankAccount"]!["accountType"]!) == "certificateOfDeposit"
                && Read(bank, bank["bankAccount"]!["routingNumber"]!) == "00002"
                && Field(bank, "Branch Address", expectedType: 1) == LastPassBranch,
                "LastPass bank account preserves the native type, routing number and an unmapped detail");
            var license = lastPassItems["LastPass license"];
            Check(Read(license, license["driversLicense"]!["lastName"]!) == "Surname Jr"
                && Read(license, license["driversLicense"]!["dateOfBirth"]!) == "1990-06-02"
                && license["driversLicense"]!["expirationDate"] is null
                && Field(license, "Expiration Date", expectedType: 1) == "February,30,2030",
                "LastPass license retains surname and date, preserving invalid dates as hidden fields");
            var passport = lastPassItems["LastPass passport"];
            Check(Read(passport, passport["passport"]!["givenName"]!) == "Example Middle"
                && Read(passport, passport["passport"]!["issueDate"]!) == "2020-06-20",
                "LastPass passport retains combined given names and issue date");
            var lastPassPayload = transport.Payload!;
            Check(lastPassPayload["folders"]!.AsArray().Count == 2
                && BitwardenCrypto.DecryptText(lastPassPayload["folders"]![1]!["name"]!.ToString(), key) == "Parent/Work/Shared"
                && lastPassPayload["folderRelationships"]!.AsArray().Skip(1).All(entry => entry!["value"]!.GetValue<int>() == 1),
                "LastPass converts nested groups and places the ungrouped login directly within the destination");
            Check(new[] { "fixture LastPass password", LastPassBranch, "SYNTHETIC-PASSPORT-0001", "Work/Shared" }
                .All(value => !lastPassPayload.ToJsonString().Contains(value, StringComparison.Ordinal)),
                "LastPass secret and metadata values are encrypted before upload");
            Check(await Import(LastPassForm, VaultImportFormat.LastPassCsv) == 2, "Legacy LastPass form imports both identity and card");
            var formItems = transport.Payload!["ciphers"]!.AsArray();
            var formCard = formItems.Single(item => item!["type"]!.GetValue<int>() == 3)!;
            var formIdentity = formItems.Single(item => item!["type"]!.GetValue<int>() == 4)!;
            Check(Read(formCard, formCard["card"]!["expMonth"]!) == "2"
                && Read(formCard, formCard["card"]!["code"]!) == "006"
                && Read(formIdentity, formIdentity["identity"]!["lastName"]!) == "Form"
                && transport.Payload["folderRelationships"]!.AsArray().Select(entry => entry!["value"]!.GetValue<int>()).Distinct().Count() == 1,
                "LastPass form restores the original card expiration and places both items in the same folder");

            Check(await Import(MykiLogin, VaultImportFormat.MykiCsv) == 1, "Raw Myki mobile login CSV");
            var mykiLogin = Items()["旧账号"];
            Check(Read(mykiLogin, mykiLogin["login"]!["password"]!) == MykiSecret
                && Read(mykiLogin, mykiLogin["login"]!["username"]!) == "fixture-login"
                && Read(mykiLogin, mykiLogin["login"]!["uris"]![0]!["uri"]!) == "https://myki-fixture.invalid"
                && Read(mykiLogin, mykiLogin["login"]!["totp"]!) == "JBSWY3DPEHPK3PXP"
                && Read(mykiLogin, mykiLogin["notes"]!).Replace("`r`n", "`n", StringComparison.Ordinal) == "Line one\nLine two, here"
                && !transport.Payload!.ToJsonString().Contains("Myki password", StringComparison.Ordinal)
                && transport.Payload["folderRelationships"]!.AsArray().Count == 1,
                "Myki login retains exact password, URL, TOTP, quoted multiline notes and destination");

            var mykiCards = Csv(["Nickname", "Card Number", "CardName", "Exp Month", "Exp Year", "CVV", "Additional Info", "Status"],
                ["Myki card", "4111111111111111", "Fixture Person", "09", "32", "007", "Billing note", "Active"]);
            Check(await Import(mykiCards, VaultImportFormat.MykiCsv) == 1, "Myki credit card CSV");
            var mykiCard = Items()["Myki card"];
            Check(mykiCard["type"]!.GetValue<int>() == 3 && Read(mykiCard, mykiCard["card"]!["brand"]!) == "Visa"
                && Read(mykiCard, mykiCard["card"]!["expMonth"]!) == "9" && Read(mykiCard, mykiCard["card"]!["expYear"]!) == "2032"
                && Read(mykiCard, mykiCard["card"]!["code"]!) == "007", "Myki card expiry and code retain their meaning");

            Check(await Import(MykiIdCards, VaultImportFormat.MykiCsv) == 3, "Normalized Myki ID cards CSV");
            var mykiIds = Items();
            var travel = mykiIds["Travel fixture"];
            var mykiLicense = mykiIds["License fixture"];
            var genericId = mykiIds["ID fixture"];
            Check(travel["type"]!.GetValue<int>() == 8 && Read(travel, travel["passport"]!["passportNumber"]!) == "00001234"
                && Read(travel, travel["passport"]!["issueDate"]!) == "2020-02-03"
                && Read(travel, travel["passport"]!["expirationDate"]!) == "2030-02-03"
                && Field(travel, "Myki tags", 0) == "Work,Travel"
                && mykiLicense["type"]!.GetValue<int>() == 7 && Field(mykiLicense, "ID expiration date", 0) == "April 23, 2032"
                && genericId["type"]!.GetValue<int>() == 4 && Field(genericId, "ID number", 1) == "00007890"
                && Field(genericId, "Myki status", 0) == "Inactive", "Myki documents keep native types when identifiable and retain the original status and dates");

            var addresses = Csv(["nickname", "status", "tags", "firstName", "lastName", "firstAddressLine", "secondAddressLine",
                "title", "gender", "number", "city", "country", "zipCode"],
                ["Myki address", "Active", "", "Fixture", "Person", "001 Main Street", "Unit 1", "Dr", "X", "+1 555 0101", "Fixture City", "Example", "00100"]);
            Check(await Import(addresses, VaultImportFormat.MykiCsv) == 1, "Normalized Myki address CSV");
            var address = Items()["Myki address"];
            Check(address["type"]!.GetValue<int>() == 4 && Read(address, address["identity"]!["title"]!) == "Dr"
                && Read(address, address["identity"]!["address2"]!) == "Unit 1"
                && Read(address, address["identity"]!["postalCode"]!) == "00100" && Field(address, "Gender", 0) == "X",
                "Myki address keeps all applicable native fields");

            Check(await Import(Csv(["Title", "Content", "Status"], ["Myki note", "Note text", "Active"]), VaultImportFormat.MykiCsv) == 1,
                "Raw Myki note headers are accepted");
            var mykiNote = Items()["Myki note"];
            Check(mykiNote["type"]!.GetValue<int>() == 2 && Read(mykiNote, mykiNote["notes"]!) == "Note text", "Myki note body is preserved");

            var authenticators = Csv(["nickname", "status", "tags", "authToken", "additionalInfo"],
                ["Myki code", "Active", "", AppleTotp, "Authenticator note"],
                ["Unsupported code", "Active", "", "not an OTP seed!", ""],
                ["Unsupported algorithm", "Active", "", AppleTotp + "&algorithm=SHA3", ""],
                ["Grouped seed", "Active", "", "JBSW-Y3DP EHPK3PXP", ""]);
            Check(await Import(authenticators, VaultImportFormat.MykiCsv) == 4, "Myki authenticator CSV");
            var mykiCodes = Items();
            Check(Read(mykiCodes["Myki code"], mykiCodes["Myki code"]["login"]!["totp"]!) == AppleTotp
                && mykiCodes["Unsupported code"]["login"]!["totp"] is null
                && Field(mykiCodes["Unsupported code"], "Myki two-factor secret", 1) == "not an OTP seed!"
                && mykiCodes["Unsupported algorithm"]["login"]!["totp"] is null
                && Field(mykiCodes["Unsupported algorithm"], "Myki two-factor secret", 1) == AppleTotp + "&algorithm=SHA3"
                && Read(mykiCodes["Grouped seed"], mykiCodes["Grouped seed"]["login"]!["totp"]!) == "JBSW-Y3DP EHPK3PXP",
                "Supported standalone codes work and unsupported data stays masked");

            Check(await Import(MSecure, VaultImportFormat.MSecureCsv) == 3, "mSecure 6 batch imports three records");
            var msecure = Items();
            var msLogin = msecure["mSecure login"];
            Check(Read(msLogin, msLogin["login"]!["password"]!) == MSecurePassword
                && Read(msLogin, msLogin["login"]!["totp"]!) == "JBSWY3DPEHPK3PXP"
                && Read(msLogin, msLogin["login"]!["username"]!) == "msecure-user"
                && msLogin["login"]!["uris"]!.AsArray().Count == 2
                && Field(msLogin, "Recovery", 1) == "fixture | recovery"
                && Field(msLogin, "mSecure tags", 0) == "Work,Travel"
                && Read(msLogin, msLogin["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == "First line\nSecond, \"quoted\" line"
                && !transport.Payload!.ToJsonString().Contains("fixture | password", StringComparison.Ordinal),
                "mSecure preserves multiple URLs, exact credential bytes, TOTP, tags, multi-line notes and masked fields");
            var msCard = msecure["mSecure card"];
            Check(Read(msCard, msCard["card"]!["expMonth"]!) == "9" && Read(msCard, msCard["card"]!["expYear"]!) == "2031"
                && Read(msCard, msCard["card"]!["code"]!) == "007" && Field(msCard, "PIN", 1) == "0004"
                && Read(msCard, msCard["card"]!["cardholderName"]!) == "Fixture Holder",
                "Labeled mSecure card fields map independently of order");
            var msNote = msecure["mSecure note"];
            Check(msNote["type"]!.GetValue<int>() == 2 && Field(msNote, "mSecure template", 0) == "Custom template"
                && Field(msNote, "Unlock code", 1) == "00043" && Field(msNote, "Label", 0) == "Preserved",
                "An unfamiliar template retains its label and field visibility in a secure note");

            var msLegacy = Csv(["Work", "Login", "mSecure legacy", "", "https://legacy-msecure.invalid", "old-user", "left|8|right"],
                ["Unassigned", "Credit Card", "mSecure legacy card", "", "4111111111111111", "01/32", "Old Holder", "1234", "Bank", "009"],
                ["Unassigned", "Credit Card", "mSecure code first", "", "4111111111111111", "02/32", "008", "Second Holder", "1235"],
                ["Unassigned", "Credit Card", "mSecure ambiguous", "", "4111111111111111", "02/32", "1235", "008"]);
            Check(await Import(msLegacy, VaultImportFormat.MSecureCsv) == 4, "mSecure documented group-first CSV loads");
            var legacyRecords = Items();
            var legacyRecord = legacyRecords["mSecure legacy"];
            var legacyCard = legacyRecords["mSecure legacy card"];
            var codeFirst = legacyRecords["mSecure code first"];
            var ambiguous = legacyRecords["mSecure ambiguous"];
            Check(Read(codeFirst, codeFirst["card"]!["code"]!) == "008" && Field(codeFirst, "PIN", 1) == "1235"
                && Read(codeFirst, codeFirst["card"]!["cardholderName"]!) == "Second Holder"
                && ambiguous["card"]!["code"] is null && Field(ambiguous, "mSecure field 3", 1) == "1235"
                && Field(ambiguous, "mSecure field 4", 1) == "008",
                "The two legacy card layouts work and ambiguous credentials stay hidden without guessing");
            Check(Read(legacyRecord, legacyRecord["login"]!["password"]!) == "left|8|right"
                && Read(legacyRecord, legacyRecord["login"]!["uris"]![0]!["uri"]!) == "https://legacy-msecure.invalid"
                && Read(legacyCard, legacyCard["card"]!["code"]!) == "009" && Field(legacyCard, "PIN", 1) == "1234"
                && transport.Payload!["folders"]!.AsArray().Count == 2
                && BitwardenCrypto.DecryptText(transport.Payload["folders"]![1]!["name"]!.ToString(), key) == "Parent/Work"
                && transport.Payload["folderRelationships"]![0]!["value"]!.GetValue<int>() == 1
                && transport.Payload["folderRelationships"]![1]!["value"]!.GetValue<int>() == 0,
                "Legacy groups nest in the selected destination and credentials and card fields retain their positions");

            var msHeaderless = Csv(["Site|271", "Web Logins", "Unassigned", @"first\nsecond", "Website|2|https://old-msecure.invalid",
                "Username|7|headerless", "Password|8|hello|world"]);
            Check(await Import(msHeaderless, VaultImportFormat.MSecureCsv) == 1, "mSecure title-first export without a header loads");
            var headerless = Items()["Site"];
            Check(Read(headerless, headerless["notes"]!) == "first\nsecond"
                && Read(headerless, headerless["login"]!["password"]!) == "hello|world"
                && transport.Payload!["folders"]!.AsArray().Count == 1
                && transport.Payload["folders"]![0]!["id"]!.ToString() == folderId.ToString(),
                "Headerless mSecure record ID, absent group and escaped line breaks are handled");

            Check(await Import([.. Encoding.UTF8.GetPreamble(), .. KeePassCsv], VaultImportFormat.KeePassXCsv) == 3,
                "Current KeePassXC CSV imports titled rows and accepts a UTF-8 BOM");
            var keepass = Items()["KeePassXC fixture"];
            Check(Read(keepass, keepass["login"]!["password"]!) == KeePassCsvSecret
                && Read(keepass, keepass["login"]!["username"]!) == "csv user"
                && Read(keepass, keepass["login"]!["totp"]!) == KeePassCsvTotp
                && Read(keepass, keepass["login"]!["uris"]!.AsArray().Single()!["uri"]!) == KeePassCsvUrl
                && Read(keepass, keepass["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == KeePassCsvNotes,
                "KeePassXC exports retain quoted passwords, multiline notes, exact URL and TOTP settings");
            Check(transport.Payload!["folders"]!.AsArray().Count == 2
                && BitwardenCrypto.DecryptText(transport.Payload["folders"]![1]!["name"]!.ToString(), key) == "Parent/Work/Team"
                && transport.Payload["folderRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>())
                    .SequenceEqual(new[] { 1, 1, 0 })
                && !transport.Payload.ToJsonString().Contains("JBSWY3DPEHPK3PXP", StringComparison.Ordinal),
                "Group paths are shared and nested, ungrouped items use the destination, and TOTP stays encrypted on the wire");
            var oldKeePass = Csv(["Group", "Title", "Username", "Password", "URL", "Notes"],
                ["Accounts", "KeePassX fixture", "old user", "old synthetic password", "", ""]);
            Check(await Import(oldKeePass, VaultImportFormat.KeePassXCsv) == 1 && Items()["KeePassX fixture"]["login"]!["totp"] is null,
                "Legacy KeePassX CSV does not require a TOTP column");

            var before = transport.Requests;
            foreach (var (bytes, format) in new[]
            {
                (Csv(["Title", "Url", "URL", "Username", "Password"], ["a", "b", "c", "d", "e"]), VaultImportFormat.ApplePasswordsCsv),
                ("Title,URL,Username,Password\nSample,https://bad.invalid,user,\"unclosed"u8.ToArray(), VaultImportFormat.ApplePasswordsCsv),
                (Nord, VaultImportFormat.ApplePasswordsCsv),
                (Apple, VaultImportFormat.MykiCsv),
                (Apple, VaultImportFormat.MSecureCsv),
                (Apple, VaultImportFormat.KeePassXCsv),
                (KeePassCsv.Concat("\nRoot/Work,Malformed,too short"u8.ToArray()).ToArray(), VaultImportFormat.KeePassXCsv),
                (KeePassCsv.Concat("\nRoot/Work,Malformed,\"unclosed"u8.ToArray()).ToArray(), VaultImportFormat.KeePassXCsv),
                ("mSecure6 CSV export file"u8.ToArray(), VaultImportFormat.MSecureCsv),
                (MSecure.Concat("\nIncomplete,Login,Tag"u8.ToArray()).ToArray(), VaultImportFormat.MSecureCsv),
                (MSecure.Concat("\nBad,Login,,\"unclosed"u8.ToArray()).ToArray(), VaultImportFormat.MSecureCsv),
                (Csv(["Nickname", "Title", "Content", "Card Number"], ["Name", "Other", "Note", "4111111111111111"]), VaultImportFormat.MykiCsv),
                (Csv(["Nickname", "authToken", "Two Factor Secret"], ["Code", AppleTotp, "JBSWY3DPEHPK3PXP"]), VaultImportFormat.MykiCsv),
                ("Title,Content,Status\nValid,Note,Active\nMalformed,Row"u8.ToArray(), VaultImportFormat.MykiCsv),
                (LastPass.Concat("\n\"a\",\"unclosed"u8.ToArray()).ToArray(), VaultImportFormat.LastPassCsv),
                (Apple.Concat(new byte[] { 0xff }).ToArray(), VaultImportFormat.ApplePasswordsCsv),
                (Csv(NordHeader, NordRow(("name", "Good"), ("type", "note")),
                    NordRow(("name", "Malformed"), ("type", "password"), ("additional_urls", "not JSON"))), VaultImportFormat.NordPassCsv),
                (Csv(NordHeader, NordRow(("name", "Malformed"), ("type", "note"),
                    ("custom_fields", """[{"label":"Unexpected","value":{"object":true}}]"""))), VaultImportFormat.NordPassCsv),
                (Csv(NordHeader, NordRow(("name", "Unsupported"), ("type", "future_kind"))), VaultImportFormat.NordPassCsv),
            })
            {
                try { await Import(bytes, format); throw new InvalidOperationException("Malformed vendor CSV was accepted"); }
                catch (VaultInputException) { }
            }
            Check(transport.Requests == before, "Malformed or unknown records never submit a partial batch");

            Dictionary<string, JsonNode> Items() =>
                transport.Payload!["ciphers"]!.AsArray().OfType<JsonObject>().ToDictionary(node => Read(node, node["name"]!), node => (JsonNode)node);

            string Read(JsonNode item, JsonNode value)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(value.ToString(), itemKey)!; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }

            string Field(JsonNode item, string label, int expectedType)
            {
                var field = item["fields"]!.AsArray().OfType<JsonObject>().Single(node => Read(item, node["name"]!) == label);
                Check(field["type"]!.GetValue<int>() == expectedType, "Imported custom field has the expected type");
                return Read(item, field["value"]!);
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Apple Passwords/Safari, NordPass, LastPass, Myki, mSecure and KeePassX/KeePassXC CSV, encrypted import and malformed input.");
    }

    internal static async Task VerifyLastPassV2Async(VaultSession session, IReadOnlyList<Guid> importedIds)
    {
        var token = CancellationToken.None;
        Check(await session.ImportBackupAsync(LastPass, VaultImportFormat.LastPassCsv, null, token) == 7,
            "LastPass CSV imports into V2");
        await session.SyncAsync(token);
        var drafts = importedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Check(drafts.Select(draft => draft.Type).SequenceEqual(new[] { 1, 2, 3, 4, 6, 7, 8 })
            && drafts.Single(draft => draft.Type == 1).Fields["password"] == LastPassPassword
            && drafts.Single(draft => draft.Type == 6).CustomFields!.Any(field =>
                field.Name == "Branch Address" && field.Type == VaultFieldType.Hidden && field.Value == LastPassBranch)
            && drafts.Single(draft => draft.Type == 8).Fields["issueDate"] == "2020-06-20",
            "V2 restores the LastPass types, password, dates and hidden data from encrypted imports");
        Check(await session.ImportBackupAsync(LastPassForm, VaultImportFormat.LastPassCsv, null, token) == 2,
            "LastPass legacy form imports into V2");
        await session.SyncAsync(token);
        var forms = importedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Check(forms.Single(draft => draft.Type == 3).Fields["expMonth"] == "2"
            && forms.Single(draft => draft.Type == 4).Fields["lastName"] == "Form"
            && forms[0].FolderId is not null && forms[0].FolderId == forms[1].FolderId,
            "V2 sync restores both items from the form fill and their shared encrypted folder");
    }

    private static string[] NordRow(params (string Field, string Value)[] fields)
    {
        var row = fields.ToDictionary(field => field.Field, field => field.Value, StringComparer.Ordinal);
        return NordHeader.Select(header => row.GetValueOrDefault(header, "")).ToArray();
    }

    private static byte[] Csv(string[] header, params string[][] rows)
    {
        static string Format(string[] row) => string.Join(',', row.Select(value => $"\"{value.Replace("\"", "\"\"", StringComparison.Ordinal)}\""));
        return Encoding.UTF8.GetBytes("\uFEFF" + string.Join('\n', rows.Prepend(header).Select(Format)));
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class ImportTransport : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal JsonObject? Payload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "vendor-import.invalid", AbsolutePath: "/api/ciphers/import" },
                "Unexpected fixture endpoint");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyVendorCsvImportsAsync(VaultSession session, V2Server server)
    {
        var token = CancellationToken.None;
        Assert(await session.ImportBackupAsync(VendorCsvImportChecks.Apple, VaultImportFormat.ApplePasswordsCsv, null, token) == 1,
            "Apple CSV imports into V2");
        await session.SyncAsync(token);
        var apple = session.ReadEditDraft(server.LastImportedIds.Single())!;
        Assert(apple.Fields["password"] == VendorCsvImportChecks.AppleSecret && apple.Fields["totp"] == VendorCsvImportChecks.AppleTotp,
            "V2 preserves Apple OTPAuth and exact password text");
        Assert(await session.ImportBackupAsync(VendorCsvImportChecks.Nord, VaultImportFormat.NordPassCsv, null, token) == 4,
            "NordPass CSV imports into V2");
        await session.SyncAsync(token);
        var drafts = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        var login = drafts.Single(draft => draft.Type == 1);
        Assert(login.Websites!.Any(website => website.Address == VendorCsvImportChecks.NordSecondUrl)
            && login.CustomFields!.Any(field => field.Name == "Recovery" && field.Type == VaultFieldType.Hidden && field.Value == VendorCsvImportChecks.NordHidden)
            && drafts.Select(draft => draft.Type).Order().SequenceEqual(new[] { 1, 2, 3, 4 }),
            "V2 sync restores every NordPass type, additional URLs and hidden fields");
        await VendorCsvImportChecks.VerifyLastPassV2Async(session, server.LastImportedIds);
        Assert(await session.ImportBackupAsync(VendorCsvImportChecks.MykiLogin, VaultImportFormat.MykiCsv, null, token) == 1,
            "Myki login imports into V2");
        await session.SyncAsync(token);
        var myki = session.ReadEditDraft(server.LastImportedIds.Single())!;
        Assert(myki.Fields["password"] == VendorCsvImportChecks.MykiSecret && myki.Fields["totp"] == "JBSWY3DPEHPK3PXP",
            "V2 restores exact Myki password and TOTP from encrypted import");
        Assert(await session.ImportBackupAsync(VendorCsvImportChecks.MykiIdCards, VaultImportFormat.MykiCsv, null, token) == 3,
            "Myki documents import into V2");
        await session.SyncAsync(token);
        var documents = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        Assert(documents.Single(draft => draft.Type == 8).Fields["issueDate"] == "2020-02-03"
            && documents.Single(draft => draft.Type == 7).Fields["licenseNumber"] == "00004567"
            && documents.Single(draft => draft.Type == 4).CustomFields!.Any(field =>
                field is { Name: "ID number", Type: VaultFieldType.Hidden, Value: "00007890" }),
            "V2 restores native document types, dates and masked ID numbers");
        Assert(await session.ImportBackupAsync(VendorCsvImportChecks.MSecure, VaultImportFormat.MSecureCsv, null, token) == 3,
            "mSecure batch imports into V2");
        await session.SyncAsync(token);
        var ms = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        var msLogin = ms.Single(draft => draft.Type == 1);
        Assert(msLogin.Fields["password"] == VendorCsvImportChecks.MSecurePassword && msLogin.Fields["totp"] == "JBSWY3DPEHPK3PXP"
            && msLogin.Websites!.Count == 2 && ms.Single(draft => draft.Type == 3).Fields["code"] == "007"
            && ms.Single(draft => draft.Type == 2).CustomFields!.Any(field =>
                field is { Name: "Unlock code", Type: VaultFieldType.Hidden, Value: "00043" }),
            "V2 restores imported mSecure login, card and masked custom note fields from ciphertext");
        Assert(await session.ImportBackupAsync(VendorCsvImportChecks.KeePassCsv, VaultImportFormat.KeePassXCsv, null, token) == 3,
            "KeePassXC CSV imports into V2");
        await session.SyncAsync(token);
        var keepassId = session.ReadItems().Items.Single(item => item.Name == "KeePassXC fixture").Id;
        var keepass = session.ReadEditDraft(keepassId)!;
        Assert(keepass.Fields["password"] == VendorCsvImportChecks.KeePassCsvSecret
            && keepass.Fields["notes"].Replace("\r\n", "\n", StringComparison.Ordinal) == VendorCsvImportChecks.KeePassCsvNotes
            && keepass.Websites!.Single().Address == VendorCsvImportChecks.KeePassCsvUrl
            && session.ReadTotp(keepassId, DateTimeOffset.FromUnixTimeSeconds(135)) is { Period: 45, Value.Length: 8 }
            && session.ReadFolders().Single(folder => folder.Name == "Work/Team").Id == keepass.FolderId,
            "V2 sync restores imported credentials, TOTP parameters and the nested group from ciphertext");
        Console.WriteLine("PASS: Apple Passwords/Safari, NordPass, LastPass, Myki, mSecure and KeePassX/KeePassXC CSV sync and encrypted V2 round-trip.");
    }
}
