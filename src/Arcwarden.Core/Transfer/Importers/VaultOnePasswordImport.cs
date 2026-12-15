using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseOnePassword(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var source = ReadImportArchive(data, "export.data", null, cancellation);
            if (source["accounts"] is not JsonArray { Count: > 0 } accounts) throw new VaultInputException();
            var items = new JsonArray();
            var folders = new JsonArray();
            var folderIds = new Dictionary<string, string>(StringComparer.Ordinal);
            var importedAt = DateTimeOffset.UtcNow;
            foreach (var account in accounts)
            {
                if (account?["vaults"] is not JsonArray vaults) throw new VaultInputException();
                foreach (var vault in vaults)
                {
                    if (vault?["items"] is not JsonArray records) throw new VaultInputException();
                    foreach (var record in records)
                    {
                        cancellation.ThrowIfCancellationRequested();
                        if (record is not JsonObject entry) throw new VaultInputException();
                        var state = OnePasswordText(entry["state"]);
                        if (state is "trashed" or "deleted") continue;
                        if ((entry["state"] is not null && state is not ("active" or "archived")) || items.Count >= 10000)
                            throw new VaultInputException();
                        AddOnePasswordImportItem(items, folders, folderIds, entry, state == "archived" ? importedAt : null);
                    }
                }
            }
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = folders };
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or InvalidDataException or IOException or JsonException or NotSupportedException)
        {
            throw new VaultInputException();
        }
    }

    private static void AddOnePasswordImportItem(JsonArray items, JsonArray folders, Dictionary<string, string> folderIds,
        JsonObject entry, DateTimeOffset? archived)
    {
        var item = ConvertOnePasswordItem(entry, archived);
        var tags = entry["overview"]?["tags"] as JsonArray;
        if (tags?.Select(OnePasswordText).FirstOrDefault(tag => !string.IsNullOrWhiteSpace(tag)) is { } folder)
        {
            folder = folder.Trim();
            if (Encoding.UTF8.GetByteCount(folder) > MaxFolderNameLength) throw new VaultInputException();
            if (!folderIds.TryGetValue(folder, out var id))
            {
                id = Guid.NewGuid().ToString();
                folderIds.Add(folder, id);
                folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
            }
            item["folderId"] = id;
        }
        items.Add((JsonNode)item);
    }

    private static JsonObject ConvertOnePasswordItem(JsonObject entry, DateTimeOffset? archived)
    {
        if (entry["overview"] is not JsonObject overview || entry["details"] is not JsonObject details
            || OnePasswordText(entry["categoryUuid"]) is not { Length: > 0 } category
            || OnePasswordText(overview["title"]) is not { } title || string.IsNullOrWhiteSpace(title))
            throw new VaultInputException();

        var type = category switch
        {
            "001" or "005" or "102" or "109" or "110" or "112" => 1,
            "002" => 3, "004" or "104" or "105" or "107" or "108" => 4, "114" => 5,
            "101" => 6, "103" => 7, "106" => 8, _ => 2,
        };
        var fields = new JsonArray();
        var content = new JsonObject();
        var item = new JsonObject
        {
            ["name"] = title, ["type"] = type, ["notes"] = OnePasswordText(details["notesPlain"]),
            ["favorite"] = entry["favIndex"]?.GetValue<int>() > 0,
            [TypeNames[type - 1]] = content, ["fields"] = fields,
        };
        if (archived is { } date) item["archivedDate"] = date.ToString("O");
        if (type == 2) content["type"] = 0;

        var uniqueUrls = new HashSet<string>(StringComparer.Ordinal);
        var urls = new JsonArray();
        AddUrl(OnePasswordText(overview["url"]));
        foreach (var url in OnePasswordList(overview["urls"])) AddUrl(OnePasswordText(url?["url"]));
        if (category == "005") content["password"] = OnePasswordText(details["password"]);
        foreach (var field in OnePasswordList(details["loginFields"]))
        {
            if (field is null) continue;
            var value = OnePasswordText(field["value"]);
            var kind = OnePasswordText(field["fieldType"]) ?? OnePasswordText(field["type"]);
            var destination = OnePasswordText(field["designation"]);
            if (type == 1 && destination is ("username" or "password") && value is not null && content[destination] is null)
                content[destination] = value;
            else if (kind == "C")
            {
                var checkedValue = value is not null && value is not ("false" or "0");
                AddImportedField(fields, OnePasswordText(field["name"]) ?? "Checkbox", checkedValue ? "true" : "false");
                fields[^1]!["type"] = 2;
            }
            else AddImportedField(fields, OnePasswordText(field["name"]) ?? destination ?? "Login field",
                value, hidden: kind == "P" || destination == "password");
        }

        foreach (var section in OnePasswordList(details["sections"]))
        {
            if (section is null) continue;
            foreach (var field in OnePasswordList(section["fields"]))
            {
                if (field is null || field["value"] is null) continue;
                if (field["value"] is not JsonObject values) throw new VaultInputException();
                var id = OnePasswordText(field["id"]) ?? "";
                var label = OnePasswordText(field["title"]) ?? OnePasswordText(section["title"]) ?? (id.Length > 0 ? id : "Field");
                var guarded = field["guarded"]?.GetValue<bool>() == true;
                foreach (var (kind, node) in values)
                {
                    if (node is null) continue;
                    var value = OnePasswordValue(kind, node);
                    if (string.IsNullOrEmpty(value)) continue;
                    if (guarded) item["reprompt"] = 1;
                    if (type == 1 && kind == "url" && id is ("url" or "hostname"))
                    {
                        AddUrl(value);
                        continue;
                    }
                    if (type == 5 && kind == "sshKey" && node is JsonObject ssh)
                    {
                        var metadata = ssh["metadata"] as JsonObject;
                        var privateKey = OnePasswordText(ssh["privateKey"]) ?? OnePasswordText(metadata?["privateKey"]);
                        if (privateKey is not null && content["privateKey"] is null)
                        {
                            content["privateKey"] = privateKey;
                            content["publicKey"] = OnePasswordText(metadata?["publicKey"]);
                            content["keyFingerprint"] = OnePasswordText(metadata?["fingerprint"]);
                            continue;
                        }
                    }
                    if (MapOnePasswordField(content, type, category, id, label, kind, node, value))
                    {
                        if (kind == "email" && node is JsonObject email)
                            AddImportedField(fields, "Email provider", OnePasswordText(email["provider"]), hidden: guarded);
                        continue;
                    }
                    // Treat unrecognized field types and explicit secrets as masked values.
                    AddImportedField(fields, label, value, hidden: guarded || kind is not
                        ("string" or "date" or "monthYear" or "email" or "phone" or "menu" or "gender" or "url" or "address" or "creditCardType"));
                }
            }
        }

        if (type == 1)
            content["uris"] = urls;
        if (type == 3)
            content["brand"] ??= InferImportedCardBrand(OnePasswordText(content["number"]));
        if (overview["tags"] is JsonArray tags)
            AddImportedField(fields, "Tags", string.Join(", ", tags.Select(OnePasswordText).OfType<string>()));
        if (details["documentAttributes"] is JsonObject document)
            AddImportedField(fields, "Original file", OnePasswordText(document["fileName"]));
        var history = OnePasswordList(details["passwordHistory"])
            .Where(record => record is not null)
            .Select(record => (Password: OnePasswordText(record!["value"]), Date: OnePasswordDate(record["time"])))
            .Where(record => record is { Password: not null, Date: not null })
            .OrderByDescending(record => record.Date).Take(5)
            .Select(record => (JsonNode)new JsonObject { ["password"] = record.Password, ["lastUsedDate"] = record.Date!.Value.ToString("O") })
            .ToArray();
        if (history.Length > 0) item["passwordHistory"] = new JsonArray(history);
        return item;

        void AddUrl(string? url)
        {
            if (string.IsNullOrWhiteSpace(url) || !uniqueUrls.Add(url)) return;
            if (type == 1) urls.Add((JsonNode)new JsonObject { ["uri"] = url });
            else AddImportedField(fields, "Website", url);
        }
    }

    private static bool MapOnePasswordField(JsonObject content, int type, string category, string id, string label,
        string kind, JsonNode source, string value)
    {
        if (type == 4 && kind == "address" && source is JsonObject address && content["address1"] is null)
        {
            content["address1"] = OnePasswordText(address["street"]);
            content["city"] = OnePasswordText(address["city"]);
            content["state"] = OnePasswordText(address["state"]);
            content["postalCode"] = OnePasswordText(address["zip"]);
            content["country"] = OnePasswordText(address["country"]);
            return true;
        }
        if ((type is 7 or 8 && id == "fullname" || type == 4 && id is ("member_name" or "name") && category != "004")
            && content[type == 8 ? "givenName" : "firstName"] is null)
        {
            AddImportedNameParts(content, value, passport: type == 8);
            return true;
        }
        if (id == "expiry" && type == 3 && content["expYear"] is null && TryOnePasswordMonth(value, out var year, out var month))
        {
            content["expYear"] = year.ToString(CultureInfo.InvariantCulture);
            content["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
            return true;
        }
        var target = type switch
        {
            1 when kind == "totp" => "totp",
            1 when id == "username" || label.Equals("username", StringComparison.OrdinalIgnoreCase) => "username",
            1 when id == "password" || label.Equals("password", StringComparison.OrdinalIgnoreCase)
                || category == "112" && (id == "credential" || label.Equals("credential", StringComparison.OrdinalIgnoreCase)) => "password",
            3 => id switch { "cardholder" => "cardholderName", "ccnum" => "number", "cvv" => "code", "type" => "brand", _ => null },
            4 => id switch
            {
                "firstname" => "firstName", "lastName" or "lastname" => "lastName", "initial" => "middleName",
                "defphone" or "phone" => "phone", "company" or "org_name" or "company_name" => "company",
                "email" => "email", "username" => "username", "jobtitle" => "title", "address" => "address1",
                "address1" => "address1", "address2" => "address2", "address3" => "address3",
                "city" => "city", "state" => "state", "country" => "country", "zip" => "postalCode",
                "number" when category == "108" => "ssn",
                _ => kind == "email" ? "email" : null,
            },
            6 => id switch
            {
                "bankName" => "bankName", "owner" => "nameOnAccount", "accountType" => "accountType",
                "routingNo" => "routingNumber", "accountNo" => "accountNumber", "swift" => "swiftCode",
                "iban" => "iban", "telephonePin" => "pin", "branchPhone" => "bankContactPhone", "branchNo" => "branchNumber", _ => null,
            },
            7 => id switch
            {
                "number" => "licenseNumber", "country" => "issuingCountry", "state" => "issuingState",
                "birthdate" => "dateOfBirth", "expiry_date" => "expirationDate", "issue_date" => "issueDate",
                "class" => "licenseClass", _ => null,
            },
            8 => id switch
            {
                "number" => "passportNumber", "issuing_country" => "issuingCountry", "nationality" => "nationality",
                "issuing_authority" => "issuingAuthority", "birthdate" => "dateOfBirth", "birthplace" => "birthPlace",
                "issue_date" => "issueDate", "expiry_date" => "expirationDate", "type" => "passportType", _ => null,
            },
            _ => null,
        };
        if (target is null || content[target] is not null) return false;
        if (target is "dateOfBirth" or "expirationDate" or "issueDate")
        {
            if (kind == "monthYear" && target == "expirationDate" && TryOnePasswordMonth(value, out year, out month))
                value = new DateOnly(year, month, DateTime.DaysInMonth(year, month)).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            if (!IsValidItemDate(value)) return false;
        }
        content[target] = target == "accountType" ? NormalizeImportedBankType(value) : value;
        return true;
    }

    private static JsonArray OnePasswordList(JsonNode? node) =>
        node is null ? [] : node as JsonArray ?? throw new VaultInputException();

    private static string? OnePasswordText(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) && text.Length > 0 ? text : null;

    private static DateTimeOffset? OnePasswordDate(JsonNode? node)
    {
        if (node is not JsonValue value || !value.TryGetValue<long>(out var time) &&
            !(value.TryGetValue<string>(out var text) && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out time)))
            return null;
        try
        {
            return time is <= -100_000_000_000L or >= 100_000_000_000L
                ? DateTimeOffset.FromUnixTimeMilliseconds(time) : DateTimeOffset.FromUnixTimeSeconds(time);
        }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static string OnePasswordValue(string kind, JsonNode node) =>
        kind == "date" && OnePasswordDate(node) is { } date ? date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
        : kind == "email" && node is JsonObject emailField && OnePasswordText(emailField["email_address"]) is { } email ? email
        : OnePasswordText(node) ?? node.ToJsonString();

    private static bool TryOnePasswordMonth(string value, out int year, out int month)
    {
        year = 0;
        month = 0;
        return value.Length == 6 && int.TryParse(value.AsSpan(0, 4), NumberStyles.None, CultureInfo.InvariantCulture, out year)
            && int.TryParse(value.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out month)
            && year is >= 1 and <= 9999 && month is >= 1 and <= 12;
    }
}