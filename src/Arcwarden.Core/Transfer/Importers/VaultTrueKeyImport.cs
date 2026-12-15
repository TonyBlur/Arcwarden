using System.Globalization;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ImportTrueKeyRecord(Func<string, string?> read, string[] columns)
    {
        var kind = NonBlank(read("kind"))?.Trim().ToLowerInvariant() ?? throw new VaultInputException();
        var type = kind switch { "login" => 1, "cc" => 3, _ => 2 };
        var document = NonBlank(read("document_content"));
        var note = NonBlank(read("note"));
        var item = new JsonObject
        {
            ["name"] = (type == 1 ? NonBlank(read("name")) ?? NonBlank(read("title"))
                : NonBlank(read("title")) ?? NonBlank(read("name"))) ?? "--",
            ["notes"] = type == 1 ? read("memo") ?? note : document ?? note ?? read("memo"),
            ["type"] = type,
            ["favorite"] = bool.TryParse(read("favorite"), out var favorite) && favorite,
        };
        var fields = new JsonArray();
        if (type == 1)
        {
            var url = NonBlank(read("url"))?.Trim();
            item["login"] = new JsonObject
            {
                ["username"] = read("login"), ["password"] = read("password"),
                ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url }),
            };
        }
        else if (type == 3)
        {
            var number = read("number");
            var card = new JsonObject
            {
                ["cardholderName"] = read("cardholder"), ["number"] = number, ["brand"] = InferImportedCardBrand(number),
                ["code"] = NonBlank(read("cvv")) ?? NonBlank(read("cvc")) ?? NonBlank(read("securityCode")),
            };
            if (NonBlank(read("expiryDate")) is { } expiration && !TryReadImportedCardExpiration(expiration, card))
            {
                if (DateTimeOffset.TryParseExact(expiration.Trim(),
                    ["yyyy-MM-dd", "yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "M/d/yyyy"],
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
                {
                    card["expMonth"] = date.Month.ToString(CultureInfo.InvariantCulture);
                    card["expYear"] = date.Year.ToString(CultureInfo.InvariantCulture);
                }
                else AddImportedField(fields, "expiryDate", expiration, hidden: true);
            }
            item["card"] = card;
        }
        else
            item["secureNote"] = new JsonObject { ["type"] = 0 };

        foreach (var header in columns)
        {
            var column = header.Trim();
            var mapped = column.ToLowerInvariant() switch
            {
                "kind" or "name" or "title" or "favorite" or "autologin" or "hexcolor"
                    or "protectedwithpassword" or "subdomainonly" or "tk_export_version" or "type" => true,
                "memo" => type == 1 || document is null && note is null,
                "note" => type == 1 ? read("memo") is null : document is null,
                "document_content" => type != 1,
                "login" or "password" or "url" => type == 1,
                "number" or "cardholder" or "expirydate" => type == 3,
                "cvv" or "cvc" or "securitycode" => type == 3 && read(column) == item["card"]!["code"]?.GetValue<string>(),
                _ => false,
            };
            if (!mapped) AddImportedField(fields, column, read(column), hidden: true);
        }
        item["fields"] = fields;
        return item;
    }
}
