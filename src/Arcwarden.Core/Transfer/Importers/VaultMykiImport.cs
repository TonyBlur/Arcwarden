using System.Globalization;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private enum MykiKind { Login, Card, IdCard, Address, Note, Authenticator }

    private static string MykiHeader(string header) =>
        string.Concat(header.Where(char.IsAsciiLetterOrDigit)).ToLowerInvariant() switch
        {
            "twofactorsecret" or "2fasecret" or "authtoken" => "twofasecret",
            "idtyoe" => "idtype",
            var name => name,
        };

    private static MykiKind? DetectMykiKind(Dictionary<string, int> columns)
    {
        bool Has(string column) => columns.ContainsKey(column);
        var login = Has("password") && (Has("url") || Has("username"));
        var kinds = new[]
        {
            (login, MykiKind.Login),
            (Has("cardnumber"), MykiKind.Card),
            (Has("idnumber") && Has("idtype"), MykiKind.IdCard),
            (Has("firstname") && (Has("lastname") || Has("firstaddressline")), MykiKind.Address),
            (Has("content"), MykiKind.Note),
            (!login && Has("twofasecret"), MykiKind.Authenticator),
        }.Where(candidate => candidate.Item1).Select(candidate => candidate.Item2).ToArray();
        return kinds is [var kind] && (Has("nickname") || kind == MykiKind.Note && Has("title")) ? kind : null;
    }

    private static JsonObject ImportMykiRecord(MykiKind kind, Func<string, string?> read)
    {
        var heading = read("nickname") ?? (kind == MykiKind.Note ? read("title") : null);
        var fields = new JsonArray();
        var item = new JsonObject
        {
            ["name"] = string.IsNullOrWhiteSpace(heading) ? "--" : heading.Trim(),
            ["notes"] = read(kind == MykiKind.Note ? "content" : "additionalinfo"),
        };
        AddImportedField(fields, "Myki tags", read("tags"));
        if (read("status") is { } status && !status.Trim().Equals("active", StringComparison.OrdinalIgnoreCase))
            AddImportedField(fields, "Myki status", status);

        switch (kind)
        {
            case MykiKind.Login:
            case MykiKind.Authenticator:
                var seed = read("twofasecret");
                if (seed is not null && !Totp.CanImportSecret(seed))
                {
                    AddImportedField(fields, "Myki two-factor secret", seed, hidden: true);
                    seed = null;
                }
                item["type"] = 1;
                item["login"] = new JsonObject
                {
                    ["username"] = read("username"), ["password"] = read("password"), ["totp"] = seed,
                    ["uris"] = read("url") is { } url && !string.IsNullOrWhiteSpace(url)
                        ? new JsonArray(new JsonObject { ["uri"] = url.Trim() }) : null,
                };
                break;
            case MykiKind.Card:
                var number = read("cardnumber");
                var card = new JsonObject
                {
                    ["number"] = number, ["cardholderName"] = read("cardname"), ["code"] = read("cvv"),
                    ["brand"] = InferImportedCardBrand(number),
                };
                var month = read("expmonth");
                var year = read("expyear");
                if (!TryReadImportedCardExpiration($"{month}/{year}", card))
                {
                    AddImportedField(fields, "Expiration month", month);
                    AddImportedField(fields, "Expiration year", year);
                }
                item["type"] = 3;
                item["card"] = card;
                break;
            case MykiKind.IdCard:
                ImportMykiIdCard(item, fields, read);
                break;
            case MykiKind.Address:
                item["type"] = 4;
                item["identity"] = new JsonObject
                {
                    ["title"] = read("title"), ["firstName"] = read("firstname"), ["middleName"] = read("middlename"),
                    ["lastName"] = read("lastname"), ["email"] = read("email"), ["phone"] = read("number"),
                    ["address1"] = read("firstaddressline"), ["address2"] = read("secondaddressline"),
                    ["city"] = read("city"), ["country"] = read("country"), ["postalCode"] = read("zipcode"),
                };
                AddImportedField(fields, "Gender", read("gender"));
                break;
            case MykiKind.Note:
                item["type"] = 2;
                item["secureNote"] = new JsonObject { ["type"] = 0 };
                break;
        }
        if (fields.Count > 0) item["fields"] = fields;
        return item;
    }

    private static void ImportMykiIdCard(JsonObject item, JsonArray fields, Func<string, string?> read)
    {
        var idType = read("idtype");
        var type = MykiHeader(idType ?? "") switch
        {
            "passport" => 8,
            "driverlicense" or "driverslicense" or "driverlicence" or "driverslicence" or "drivinglicense" or "drivinglicence" => 7,
            _ => 4,
        };
        var document = new JsonObject();
        AddImportedNameParts(document, read("idname"), passport: type == 8);
        var country = read("idcountry");
        var number = read("idnumber");
        item["type"] = type;
        if (type == 4)
        {
            document["country"] = country;
            AddImportedField(fields, "ID type", idType);
            AddImportedField(fields, "ID number", number, hidden: true);
            AddImportedField(fields, "ID issuance date", read("idissuancedate"));
            AddImportedField(fields, "ID expiration date", read("idexpirationdate"));
            item["identity"] = document;
            return;
        }

        document["issuingCountry"] = country;
        document[type == 8 ? "passportNumber" : "licenseNumber"] = number;
        foreach (var (column, property, label) in new[]
        {
            ("idissuancedate", "issueDate", "ID issuance date"),
            ("idexpirationdate", "expirationDate", "ID expiration date"),
        })
        {
            if (read(column) is not { } date) continue;
            if (DateOnly.TryParseExact(date.Trim(), "yyyy-M-d", CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
                document[property] = parsed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            else
                AddImportedField(fields, label, date);
        }
        item[type == 8 ? "passport" : "driversLicense"] = document;
    }
}
