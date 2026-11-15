using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private enum DashlaneSheet { Credentials, Payments, Ids, Personal, Notes, Wifi }

    private static JsonObject ParseDashlane(byte[] data, bool legacyJson, CancellationToken cancellation)
    {
        try
        {
            var result = new DashlaneImport();
            if (legacyJson)
                ReadDashlaneJson(data, result, cancellation);
            else if (!data.AsSpan().StartsWith("PK\u0003\u0004"u8))
                ReadDashlaneCsv(data, null, result, cancellation);
            else
                ReadDashlaneZip(data, result, cancellation);
            return result.Build();
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or IOException
            or InvalidDataException or JsonException or MalformedLineException or NotSupportedException)
        {
            throw new VaultInputException();
        }
    }

    private static void ReadDashlaneZip(byte[] data, DashlaneImport result, CancellationToken cancellation)
    {
        using var archive = new ZipArchive(new MemoryStream(data, writable: false), ZipArchiveMode.Read);
        var sheets = new HashSet<DashlaneSheet>();
        long uncompressed = 0;
        foreach (var entry in archive.Entries)
        {
            cancellation.ThrowIfCancellationRequested();
            if (entry.FullName.StartsWith("__MACOSX/", StringComparison.Ordinal) ||
                !entry.Name.EndsWith(".csv", StringComparison.OrdinalIgnoreCase)) continue;
            var path = entry.FullName.Split('/');
            if (path.Length > 2 || path.Any(part => part is "" or "." or ".." || part.Contains('\\') || part.Contains(':')))
                throw new VaultInputException();
            var sheet = Path.GetFileNameWithoutExtension(entry.Name).ToLowerInvariant() switch
            {
                "credentials" => DashlaneSheet.Credentials,
                "payments" => DashlaneSheet.Payments,
                "id" or "ids" => DashlaneSheet.Ids,
                "personalinfo" or "personal-info" or "personal_info" => DashlaneSheet.Personal,
                "securenotes" or "secure-notes" or "secure_notes" => DashlaneSheet.Notes,
                "wifi" or "wi-fi" or "wifi_credentials" => DashlaneSheet.Wifi,
                _ => throw new VaultInputException(),
            };
            if (!sheets.Add(sheet) || entry.Length < 0 || entry.Length > MaxTransferBytes - uncompressed)
                throw new VaultInputException();
            uncompressed += entry.Length;
            if (entry.Length == 0) continue;
            ReadImportArchiveEntry(entry, bytes =>
            {
                ReadDashlaneCsv(bytes, sheet, result, cancellation);
                return true;
            }, cancellation);
        }
    }

    private static void ReadDashlaneCsv(byte[] data, DashlaneSheet? expected, DashlaneImport result, CancellationToken cancellation)
    {
        using var csv = new TextFieldParser(new MemoryStream(data, writable: false), Encoding.UTF8)
        {
            HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false,
        };
        csv.SetDelimiters(",");
        var header = csv.ReadFields()?.Select(value => value.Trim()).ToArray() ?? throw new VaultInputException();
        var columns = header.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (header.Length > 1000 || columns.Count != header.Length || columns.Contains("")) throw new VaultInputException();
        var sheet = DetectDashlaneSheet(columns);
        if (expected is { } name && name != sheet) throw new VaultInputException();

        var personal = new List<DashlaneRow>();
        while (!csv.EndOfData)
        {
            cancellation.ThrowIfCancellationRequested();
            var fields = csv.ReadFields() ?? throw new VaultInputException();
            if (fields.Length != header.Length) throw new VaultInputException();
            if (fields.All(string.IsNullOrWhiteSpace)) continue;
            result.CountRecord();
            var row = new DashlaneRow();
            for (var i = 0; i < fields.Length; i++)
                if (fields[i].Length > 0) row.Values.Add(header[i], fields[i]);
            if (sheet == DashlaneSheet.Personal) personal.Add(row);
            else AddDashlaneCsvItem(result, sheet, row);
        }
        if (sheet == DashlaneSheet.Personal) AddDashlanePersonal(result, personal, cancellation);
    }

    private static DashlaneSheet DetectDashlaneSheet(HashSet<string> header)
    {
        if (header.Contains("ssid")) return DashlaneSheet.Wifi;
        if (header.IsSupersetOf(["username", "password", "url"])) return DashlaneSheet.Credentials;
        if (header.IsSupersetOf(["type", "account_name"])) return DashlaneSheet.Payments;
        if (header.IsSupersetOf(["type", "number"])) return DashlaneSheet.Ids;
        if (header.IsSupersetOf(["type", "title"])) return DashlaneSheet.Personal;
        if (header.IsSupersetOf(["title", "note"])) return DashlaneSheet.Notes;
        throw new VaultInputException();
    }

    private static void AddDashlaneCsvItem(DashlaneImport result, DashlaneSheet sheet, DashlaneRow row)
    {
        switch (sheet)
        {
            case DashlaneSheet.Credentials:
                var url = row.Take("url");
                var title = row.Take("title") ?? url;
                var login = new JsonObject
                {
                    ["username"] = row.Take("username"), ["password"] = row.Take("password"),
                    ["totp"] = row.Take("otpUrl") ?? row.Take("otpSecret"),
                    ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                };
                var category = row.Take("category");
                var notes = row.Take("note");
                var hasLogin = url is not null || login.Any(field => field.Key != "uris" && field.Value is not null);
                result.Add(hasLogin ? 1 : 2, title, notes, hasLogin ? login : null, row, category);
                break;
            case DashlaneSheet.Payments:
                AddDashlanePayment(result, row);
                break;
            case DashlaneSheet.Ids:
                AddDashlaneId(result, row);
                break;
            case DashlaneSheet.Notes:
                result.Add(2, row.Take("title"), row.Take("note"), null, row);
                break;
            case DashlaneSheet.Wifi:
                var ssid = row.Get("ssid");
                result.Add(2, row.Take("title") ?? ssid, row.Take("note"), null, row);
                break;
        }
    }

    private static void AddDashlanePayment(DashlaneImport result, DashlaneRow row)
    {
        var title = row.Take("account_name");
        switch (row.Get("type")?.ToLowerInvariant())
        {
            case "payment_card":
            case "credit_card":
                row.Take("type");
                var content = new JsonObject();
                row.Copy(content, ("account_holder", "cardholderName"), ("cc_number", "number"), ("code", "code"));
                content["cardholderName"] ??= title;
                content["brand"] = InferImportedCardBrand(content["number"]?.ToString());
                if (int.TryParse(row.Get("expiration_month"), NumberStyles.None, CultureInfo.InvariantCulture, out var month) && month is >= 1 and <= 12)
                {
                    _ = row.Take("expiration_month");
                    content["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
                }
                if (row.Get("expiration_year") is { } year && year.Length is 2 or 4 && year.All(char.IsAsciiDigit))
                    content["expYear"] = row.Take("expiration_year");
                result.Add(3, row.Take("name") ?? title, row.Take("note"), content, row);
                break;
            case "bank":
            case "bank_account":
                row.Take("type");
                var bank = new JsonObject();
                row.Copy(bank, ("account_holder", "nameOnAccount"), ("account_number", "accountNumber"),
                    ("routing_number", "routingNumber"), ("issuing_bank", "bankName"), ("iban", "iban"),
                    ("swift", "swiftCode"), ("branch_number", "branchNumber"), ("pin", "pin"));
                if (row.Take("account_type") is { } accountType) bank["accountType"] = NormalizeImportedBankType(accountType);
                result.Add(6, title, row.Take("note"), bank, row);
                break;
            default:
                result.Add(2, title, row.Take("note"), null, row);
                break;
        }
    }

    private static void AddDashlaneId(DashlaneImport result, DashlaneRow row)
    {
        var name = row.Take("name");
        var kind = row.Get("type")?.ToLowerInvariant();
        var type = kind switch { "passport" => 8, "license" or "driver_license" or "drivers_license" => 7, _ => 4 };
        var content = new JsonObject();
        AddImportedNameParts(content, name, passport: type == 8);
        content[type == 8 ? "passportNumber" : kind == "social_security" ? "ssn" : "licenseNumber"] = row.Take("number");
        if (type is 7 or 8)
        {
            row.Copy(content, ("place_of_issue", "issuingCountry"));
            if (type == 7) row.Copy(content, ("state", "issuingState"));
            foreach (var (column, property) in new[] { ("issue_date", "issueDate"), ("expiration_date", "expirationDate"), ("date_of_birth", "dateOfBirth") })
            {
                if (!DateOnly.TryParseExact(row.Get(column), ["yyyy-M-d", "yyyy-MM-dd"], CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var date)) continue;
                _ = row.Take(column);
                content[property] = date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            }
        }
        result.Add(type, string.Join(' ', new[] { name, kind }.OfType<string>()), row.Take("note"), content, row);
    }

    private static void AddDashlanePersonal(DashlaneImport result, List<DashlaneRow> rows, CancellationToken cancellation)
    {
        var names = rows.Where(row => row.Get("type") == "name").Take(2).ToArray();
        if (names.Length == 1)
        {
            var identity = new JsonObject();
            var extras = new DashlaneRow();
            foreach (var row in rows)
            {
                cancellation.ThrowIfCancellationRequested();
                switch (row.Take("type"))
                {
                    case "name":
                        row.Copy(identity, ("title", "title"), ("first_name", "firstName"), ("middle_name", "middleName"),
                            ("last_name", "lastName"), ("login", "username"));
                        break;
                    case "email":
                        row.Copy(identity, ("email", "email"));
                        break;
                    case "number":
                        row.Copy(identity, ("phone_number", "phone"));
                        break;
                    case "address":
                        row.Copy(identity, ("address", "address1"), ("city", "city"), ("country", "country"),
                            ("zip", "postalCode"), ("state", "state"));
                        break;
                }
                foreach (var (key, value) in row.Remaining()) extras.Add(key, value);
            }
            var name = string.Join(' ', new[] { "firstName", "middleName", "lastName" }.Select(key => identity[key]?.ToString()).OfType<string>());
            result.Add(4, name, null, identity, extras);
            return;
        }
        foreach (var row in rows)
        {
            cancellation.ThrowIfCancellationRequested();
            var name = row.Take("item_name") ?? row.Get("title");
            if (row.Get("type") == "name")
                name = string.Join(' ', new[] { row.Get("title"), row.Get("first_name"), row.Get("middle_name"), row.Get("last_name") }.OfType<string>());
            result.Add(2, name, row.Take("note"), null, row);
        }
    }

    private static void ReadDashlaneJson(byte[] data, DashlaneImport result, CancellationToken cancellation)
    {
        var source = ParseJson(data);
        var known = new[] { "AUTHENTIFIANT", "ADDRESS", "BANKSTATEMENT", "IDCARD", "IDENTITY", "PAYMENTMEANS_CREDITCARD",
            "PAYMENTMEAN_PAYPAL", "EMAIL", "SECURENOTE", "PASSPORT", "DRIVERLICENCE" };
        if (!known.Any(source.ContainsKey)) throw new VaultInputException();
        foreach (var (section, node) in source)
        {
            cancellation.ThrowIfCancellationRequested();
            if (node is not JsonArray records)
            {
                if (node is not null && known.Contains(section, StringComparer.Ordinal)) throw new VaultInputException();
                continue;
            }
            foreach (var record in records)
            {
                cancellation.ThrowIfCancellationRequested();
                if (record is not JsonObject values) throw new VaultInputException();
                result.CountRecord();
                var row = new DashlaneRow();
                foreach (var (name, value) in values)
                {
                    if (value is null) continue;
                    row.Values[name] = value is JsonValue field && field.TryGetValue<string>(out var text) ? text : value.ToJsonString();
                }
                var content = new JsonObject();
                var title = row.Take("title");
                var type = section switch
                {
                    "AUTHENTIFIANT" => 1, "PAYMENTMEANS_CREDITCARD" => 3, "ADDRESS" or "IDENTITY" or "EMAIL" or "IDCARD" => 4,
                    "BANKSTATEMENT" => 6, "PASSPORT" => 8, "DRIVERLICENCE" => 7, _ => 2,
                };
                switch (section)
                {
                    case "AUTHENTIFIANT":
                        content["username"] = row.Take("login") ?? row.Take("secondaryLogin") ?? row.Take("email");
                        row.Copy(content, ("password", "password"));
                        content["totp"] = row.Take("otpUrl") ?? row.Take("otpSecret");
                        if (row.Take("domain") is { } url)
                        {
                            title ??= url;
                            content["uris"] = new JsonArray(new JsonObject { ["uri"] = url });
                        }
                        break;
                    case "PAYMENTMEANS_CREDITCARD":
                        title ??= row.Get("bank");
                        row.Copy(content, ("cardNumber", "number"), ("owner", "cardholderName"), ("securityCode", "code"),
                            ("expireMonth", "expMonth"), ("expireYear", "expYear"));
                        content["brand"] = InferImportedCardBrand(content["number"]?.ToString());
                        break;
                    case "IDENTITY":
                        var name = row.Take("fullName");
                        title ??= name;
                        AddImportedNameParts(content, name);
                        row.Copy(content, ("pseudo", "username"));
                        break;
                    case "ADDRESS":
                        title ??= row.Take("addressName");
                        row.Copy(content, ("addressFull", "address1"), ("city", "city"), ("state", "state"),
                            ("zipcode", "postalCode"), ("country", "country"));
                        break;
                    case "BANKSTATEMENT":
                        title ??= row.Take("BankAccountName");
                        row.Copy(content, ("bank", "bankName"), ("owner", "nameOnAccount"), ("accountNumber", "accountNumber"),
                            ("routingNumber", "routingNumber"), ("IBAN", "iban"), ("BIC", "swiftCode"));
                        break;
                    case "IDCARD":
                    case "PASSPORT":
                    case "DRIVERLICENCE":
                        var holder = row.Take("fullname");
                        title ??= holder;
                        AddImportedNameParts(content, holder, passport: type == 8);
                        content[type == 8 ? "passportNumber" : "licenseNumber"] = row.Take("number");
                        break;
                    case "EMAIL":
                        row.Copy(content, ("email", "email"));
                        break;
                }
                result.Add(type, title ?? section, row.Take("note") ?? row.Take("content"), content, row, row.Take("category"));
            }
        }
    }

    private sealed class DashlaneRow
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _mapped = new(StringComparer.OrdinalIgnoreCase);

        public string? Get(string name) => Values.TryGetValue(name, out var value) && value.Length > 0 ? value : null;

        public string? Take(string name)
        {
            _mapped.Add(name);
            return Get(name);
        }

        public void Copy(JsonObject target, params (string Source, string Target)[] map)
        {
            foreach (var (source, property) in map)
                if (target[property] is null && Take(source) is { } value) target[property] = value;
        }

        public IEnumerable<KeyValuePair<string, string>> Remaining() => Values.Where(field => !_mapped.Contains(field.Key));

        public void Add(string name, string value)
        {
            var label = name;
            for (var copy = 2; Values.ContainsKey(label); copy++) label = $"{name} ({copy})";
            Values.Add(label, value);
        }
    }

    private sealed class DashlaneImport
    {
        private const int MaxItems = 10000;
        private readonly JsonArray _items = new();
        private readonly JsonArray _folders = new();
        private readonly Dictionary<string, string> _folderIds = new(StringComparer.Ordinal);
        private int _records;

        public void CountRecord()
        {
            if (++_records > MaxItems) throw new VaultInputException();
        }

        public void Add(int type, string? title, string? notes, JsonObject? content, DashlaneRow row, string? folder = null)
        {
            var fields = new JsonArray();
            foreach (var (name, value) in row.Remaining()) AddImportedField(fields, name, value, hidden: true);
            if (type == 2) content = new JsonObject { ["type"] = 0 };
            var item = new JsonObject
            {
                ["name"] = string.IsNullOrWhiteSpace(title) ? "Dashlane" : title,
                ["type"] = type, ["notes"] = notes, [TypeNames[type - 1]] = content, ["fields"] = fields,
            };
            if (!string.IsNullOrWhiteSpace(folder))
            {
                folder = folder.Trim();
                if (Encoding.UTF8.GetByteCount(folder) > MaxFolderNameLength) throw new VaultInputException();
                if (!_folderIds.TryGetValue(folder, out var id))
                {
                    id = Guid.NewGuid().ToString();
                    _folderIds.Add(folder, id);
                    _folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
                }
                item["folderId"] = id;
            }
            _items.Add((JsonNode)item);
        }

        public JsonObject Build() => _items.Count != 0
            ? new JsonObject { ["items"] = _items, ["folders"] = _folders } : throw new VaultInputException();
    }
}