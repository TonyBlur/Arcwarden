using System.Globalization;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private sealed record LastPassNoteTemplate(int Type, string Section, (string Label, string Field)[] Fields);

    private static readonly Dictionary<string, LastPassNoteTemplate> LastPassNoteTemplates = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Credit Card"] = new(3, "card",
            [("Number", "number"), ("Name on Card", "cardholderName"), ("Security Code", "code"), ("Expiration Date", "expiration")]),
        ["Address"] = new(4, "identity",
            [("Title", "title"), ("First Name", "firstName"), ("Middle Name", "middleName"), ("Last Name", "lastName"),
                ("Company", "company"), ("Address 1", "address1"), ("Address 2", "address2"), ("Address 3", "address3"),
                ("City / Town", "city"), ("State", "state"), ("Zip / Postal Code", "postalCode"), ("Country", "country"),
                ("Email Address", "email"), ("Username", "username"), ("Phone", "phone")]),
        ["Bank Account"] = new(6, "bankAccount",
            [("Bank Name", "bankName"), ("Name on Account", "nameOnAccount"), ("Account Type", "accountType"),
                ("Routing Number", "routingNumber"), ("Account Number", "accountNumber"), ("SWIFT Code", "swiftCode"),
                ("IBAN Number", "iban"), ("Pin", "pin"), ("Branch Phone", "bankContactPhone")]),
        ["Driver's License"] = new(7, "driversLicense",
            [("Number", "licenseNumber"), ("Expiration Date", "expirationDate"), ("License Class", "licenseClass"),
                ("Name", "fullName"), ("State", "issuingState"), ("Country", "issuingCountry"), ("Date of Birth", "dateOfBirth")]),
        ["Passport"] = new(8, "passport",
            [("Type", "passportType"), ("Name", "fullName"), ("Country", "issuingCountry"), ("Number", "passportNumber"),
                ("Nationality", "nationality"), ("Issuing Authority", "issuingAuthority"), ("Date of Birth", "dateOfBirth"),
                ("Issued Date", "issueDate"), ("Expiration Date", "expirationDate")]),
    };

    private static readonly (string Column, string Field)[] LastPassIdentityColumns =
        [("title", "title"), ("firstname", "firstName"), ("middlename", "middleName"), ("lastname", "lastName"),
            ("username", "username"), ("company", "company"), ("ssn", "ssn"), ("address1", "address1"), ("address2", "address2"),
            ("address3", "address3"), ("city", "city"), ("state", "state"), ("zip", "postalCode"), ("country", "country"),
            ("email", "email"), ("phone", "phone")];

    private static string? LastPassFolder(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var path = string.Concat(value.Where(character => !char.IsControl(character))).Replace('\\', '/').Trim();
        return path.Length == 0 || path.Equals("(none)", StringComparison.OrdinalIgnoreCase) ? null : path;
    }

    private static JsonObject? ImportLastPassRecord(Func<string, string?> read)
    {
        var url = read("url") ?? read("website");
        var user = read("username") ?? read("login");
        var password = read("password");
        var totp = read("totp") ?? read("otpauth") ?? read("otp") ?? read("one-time password");
        var notes = read("extra") ?? read("notes") ?? read("note");
        var name = read("name") ?? read("title");
        if (string.IsNullOrWhiteSpace(name))
            name = Uri.TryCreate(url, UriKind.Absolute, out var site) && site.Host.Length > 0 ? site.Host : url ?? user;
        var favorite = (read("fav") ?? read("favorite")) is "1" or "true";
        var isNote = url is "http://sn" or "https://sn" || (url is null && user is null && password is null && totp is null);
        if (isNote && notes is null && name is null) return null;

        var fields = new JsonArray();
        AddImportedField(fields, "Tags", read("tags"));
        if (isNote)
        {
            AddImportedField(fields, "Username", user, hidden: true);
            AddImportedField(fields, "Password", password, hidden: true);
            AddImportedField(fields, "TOTP", totp, hidden: true);
            return ImportLastPassNote(name, notes, favorite, fields);
        }
        return LastPassItem(1, "login", name, notes, favorite, new JsonObject
        {
            ["username"] = user, ["password"] = password, ["totp"] = totp,
            ["uris"] = string.IsNullOrWhiteSpace(url) ? null : new JsonArray(new JsonObject { ["uri"] = url }),
        }, fields);
    }

    private static JsonObject ImportLastPassNote(string? name, string? notes, bool favorite, JsonArray fields)
    {
        using var reader = new StringReader(notes ?? "");
        string? line;
        do { line = reader.ReadLine(); } while (line is not null && string.IsNullOrWhiteSpace(line));
        var colon = line?.IndexOf(':') ?? -1;
        if (line is null || colon < 0 || !line[..colon].Trim().Equals("NoteType", StringComparison.OrdinalIgnoreCase)
            || !LastPassNoteTemplates.TryGetValue(line[(colon + 1)..].Trim(), out var template))
            return LastPassItem(2, "secureNote", name, notes, favorite, new JsonObject { ["type"] = 0 }, fields);

        var content = new JsonObject();
        string? body = null;
        while ((line = reader.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            colon = line.IndexOf(':');
            if (colon <= 0)
            {
                AddImportedField(fields, "Unmapped detail", line, hidden: true);
                continue;
            }
            var label = line[..colon].Trim();
            var value = line[(colon + 1)..];
            if (label.Equals("Notes", StringComparison.OrdinalIgnoreCase))
            {
                var remainder = reader.ReadToEnd();
                body = remainder.Length == 0 ? value : value.Length == 0 ? remainder : value + "\n" + remainder;
                break;
            }
            if (value.Length == 0) continue;
            var (_, field) = template.Fields.FirstOrDefault(pair => pair.Label.Equals(label, StringComparison.OrdinalIgnoreCase));
            if (field is not null && !content.ContainsKey(field)) content[field] = value;
            else AddImportedField(fields, label.Length == 0 ? "Unmapped detail" : label, value, hidden: true);
        }

        if (template.Type == 3)
        {
            content["brand"] = InferImportedCardBrand(content["number"]?.ToString());
            if (TakeLastPassValue(content, "expiration") is { } expiration) LastPassCardExpiration(content, fields, expiration, form: false);
        }
        if (template.Type == 6 && TakeLastPassValue(content, "accountType") is { } accountType)
        {
            var normalized = NormalizeImportedBankType(accountType, fallback: "");
            if (normalized.Length == 0)
            {
                AddImportedField(fields, "Account Type", accountType, hidden: true);
                normalized = "other";
            }
            content["accountType"] = normalized;
        }
        if (template.Type is 7 or 8)
        {
            if (TakeLastPassValue(content, "fullName") is { } fullName)
                SetLastPassName(content, fullName, passport: template.Type == 8);
            foreach (var (key, label) in new[]
            {
                ("dateOfBirth", "Date of Birth"), ("issueDate", "Issued Date"), ("expirationDate", "Expiration Date"),
            })
            {
                if (TakeLastPassValue(content, key) is not { } date) continue;
                if (TryLastPassDate(date, out var parsed)) content[key] = parsed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                else AddImportedField(fields, label, date, hidden: true);
            }
        }
        return LastPassItem(template.Type, template.Section, name, body, favorite, content, fields);
    }

    private static JsonObject[] ImportLastPassForm(Func<string, string?> read)
    {
        var name = read("profilename");
        var notes = read("notes");
        var identity = new JsonObject();
        foreach (var (column, field) in LastPassIdentityColumns)
            if (read(column) is { } value && !string.IsNullOrWhiteSpace(value)) identity[field] = value;
        var card = new JsonObject();
        var cardFields = new JsonArray();
        foreach (var (column, field) in new[] { ("ccname", "cardholderName"), ("ccnum", "number"), ("cccsc", "code") })
            if (read(column) is { } value && !string.IsNullOrWhiteSpace(value)) card[field] = value;
        if (read("ccexp") is { } expiry) LastPassCardExpiration(card, cardFields, expiry, form: true);

        var hasCard = card.Count > 0 || cardFields.Count > 0;
        if (hasCard) card["brand"] = InferImportedCardBrand(card["number"]?.ToString());
        if (identity.Count > 0)
        {
            var address = LastPassItem(4, "identity", name, notes, false, identity, new JsonArray());
            return hasCard ? [address, LastPassItem(3, "card", name, null, false, card, cardFields)] : [address];
        }
        return hasCard ? [LastPassItem(3, "card", name, notes, false, card, cardFields)]
            : [LastPassItem(2, "secureNote", name, notes, false, new JsonObject { ["type"] = 0 }, new JsonArray())];
    }

    private static string? TakeLastPassValue(JsonObject content, string field)
    {
        var value = content[field]?.GetValue<string>();
        content.Remove(field);
        return value;
    }

    private static void SetLastPassName(JsonObject content, string fullName, bool passport)
    {
        var names = fullName.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (names.Length == 0) return;
        var middle = names.Length > 2 ? names[1] : null;
        var last = names.Length > 2 ? string.Join(' ', names[2..]) : names.ElementAtOrDefault(1);
        if (passport)
        {
            content["givenName"] = middle is null ? names[0] : $"{names[0]} {middle}";
            content["surname"] = last;
        }
        else
        {
            content["firstName"] = names[0];
            content["middleName"] = middle;
            content["lastName"] = last;
        }
    }

    private static bool TryLastPassDate(string value, out DateOnly parsed) =>
        DateOnly.TryParseExact(string.Join(',', value.Split(',', StringSplitOptions.TrimEntries)),
            ["MMMM,d,yyyy", "MMM,d,yyyy", "yyyy-M-d"], CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed);

    private static void LastPassCardExpiration(JsonObject card, JsonArray fields, string value, bool form)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Trim() == ",") return;
        var date = form ? value.Trim() + "-1" : string.Join(',', value.Split(',', StringSplitOptions.TrimEntries)) + ",1";
        string[] formats = form ? ["yyyy-M-d"] : ["MMMM,yyyy,d", "MMM,yyyy,d", "M,yyyy,d"];
        if (DateOnly.TryParseExact(date, formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var expiration))
        {
            card["expMonth"] = expiration.Month.ToString(CultureInfo.InvariantCulture);
            card["expYear"] = expiration.Year.ToString(CultureInfo.InvariantCulture);
        }
        else AddImportedField(fields, "Expiration Date", value, hidden: true);
    }

    private static JsonObject LastPassItem(int type, string section, string? name, string? notes,
        bool favorite, JsonObject content, JsonArray fields)
    {
        var item = new JsonObject
        {
            ["type"] = type, ["name"] = string.IsNullOrWhiteSpace(name) ? "--" : name,
            ["notes"] = notes, ["favorite"] = favorite, [section] = content,
        };
        if (fields.Count > 0) item["fields"] = fields;
        return item;
    }
}
