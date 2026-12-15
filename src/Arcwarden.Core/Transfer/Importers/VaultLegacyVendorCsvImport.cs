using System.Globalization;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject? ImportZohoVaultRecord(Func<string, string?> read)
    {
        var name = NonBlank(read("Password Name")) ?? NonBlank(read("Secret Name"));
        if (name is null) return null;
        var username = NonBlank(read("Username")) ?? NonBlank(read("User Name"));
        var password = NonBlank(read("Password"));
        var url = NonBlank(read("Password URL")) ?? NonBlank(read("Secret URL"));
        var totp = NonBlank(read("TOTP")) ?? NonBlank(read("login_totp"));
        var fields = new JsonArray();
        ReadData("SecretData");
        ReadData("CustomData");
        AddImportedField(fields, "Description", read("Description"), hidden: true);
        AddImportedField(fields, "Tags", read("Tags"), hidden: true);

        var login = username is not null || password is not null || url is not null || totp is not null;
        var item = new JsonObject
        {
            ["name"] = name,
            ["type"] = login ? 1 : 2,
            ["notes"] = read("Notes"),
            ["favorite"] = read("Favorite")?.Trim() == "1",
            ["fields"] = fields,
        };
        if (login)
            item["login"] = new JsonObject
            {
                ["username"] = username, ["password"] = password, ["totp"] = totp,
                ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url.Trim() }),
            };
        else
            item["secureNote"] = new JsonObject { ["type"] = 0 };
        return item;

        void ReadData(string column)
        {
            if (read(column) is not { } data) return;
            using var lines = new StringReader(data);
            while (lines.ReadLine() is { } line)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var separator = line.IndexOf(':');
                if (separator <= 0 || string.IsNullOrWhiteSpace(line[..separator]))
                {
                    AddImportedField(fields, column, line, hidden: true);
                    continue;
                }
                var field = line[..separator].Trim();
                var value = line[(separator + 1)..];
                if (string.IsNullOrWhiteSpace(value)) continue;
                switch (field.ToLowerInvariant())
                {
                    case "secrettype":
                        break;
                    case "user" or "name" or "user name" or "username" or "login name" or "email" or "e-mail"
                        or "id" or "userid" or "user id" or "login" or "form_loginname" or "wpname" or "mail"
                        or "loginid" or "login id" or "log" or "personlogin" or "first name" or "last name"
                        or "card#" or "account #" or "member" or "member #" or "nom" or "benutzername" when username is null:
                        username = value;
                        break;
                    case "password" or "pass word" or "passphrase" or "pass phrase" or "pass" or "code" or "code word"
                        or "codeword" or "secret" or "secret word" or "personpwd" or "key" or "keyword" or "key word"
                        or "keyphrase" or "key phrase" or "form_pw" or "wppassword" or "pin" or "pwd" or "pw"
                        or "pword" or "passwd" or "p" or "serial" or "serial#" or "license key" or "reg #" or "passwort" when password is null:
                        password = value;
                        break;
                    default:
                        AddImportedField(fields, field, value, hidden: true);
                        break;
                }
            }
        }
    }

    private static JsonObject? ImportRememBearRecord(Func<string, string?> read)
    {
        if (bool.TryParse(read("trash"), out var removed) && removed) return null;
        var name = NonBlank(read("name")) ?? "--";
        var item = new JsonObject { ["name"] = name, ["notes"] = read("notes") };
        switch (read("type")?.Trim().ToLowerInvariant())
        {
            case "loginitem":
                var url = NonBlank(read("website"))?.Trim();
                item["type"] = 1;
                item["login"] = new JsonObject
                {
                    ["username"] = read("username"), ["password"] = read("password"), ["totp"] = read("totp"),
                    ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                };
                break;
            case "creditcarditem":
                var number = read("number");
                var card = new JsonObject
                {
                    ["cardholderName"] = read("cardholder"), ["number"] = number,
                    ["code"] = read("verification"), ["brand"] = InferImportedCardBrand(number),
                };
                var fields = new JsonArray();
                ReadExpiry(read("expiryMonth"), "expMonth", "Expiry month", 12);
                ReadExpiry(read("expiryYear"), "expYear", "Expiry year", 9999);
                AddImportedField(fields, "PIN", read("pin"), hidden: true);
                AddImportedField(fields, "Zip Code", read("zipCode"), hidden: true);
                item["type"] = 3;
                item["card"] = card;
                item["fields"] = fields;
                break;

                void ReadExpiry(string? value, string field, string label, int max)
                {
                    if (int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var part) && part >= 1 && part <= max)
                        card[field] = part.ToString(CultureInfo.InvariantCulture);
                    else
                        AddImportedField(fields, label, value, hidden: true);
                }
            default:
                var extra = new JsonArray();
                foreach (var column in new[] { "username", "password", "website", "totp", "cardholder", "number", "verification",
                    "expiryMonth", "expiryYear", "pin", "zipCode" })
                    AddImportedField(extra, column, read(column), hidden: true);
                item["type"] = 2;
                item["secureNote"] = new JsonObject { ["type"] = 0 };
                item["fields"] = extra;
                break;
        }
        return item;
    }

    private static string? NonBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
