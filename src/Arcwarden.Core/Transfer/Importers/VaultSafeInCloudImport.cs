using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseSafeInCloudXml(byte[] data, CancellationToken cancellation)
    {
        try
        {
            // Allow a UTF-8 BOM and XML whitespace before the optional declaration.
            var start = data.AsSpan().StartsWith("\uFEFF"u8) ? 3 : 0;
            while (start < data.Length && data[start] is 9 or 10 or 13 or 32) start++;
            if (start + 1 < data.Length && data[start + 1] == 0) start = 0;
            var root = ReadImportXml(data, LoadOptions.PreserveWhitespace, start).Root;
            if (root?.Name != "database") throw new VaultInputException();

            var items = new JsonArray();
            foreach (var record in root.Elements("card"))
            {
                cancellation.ThrowIfCancellationRequested();
                if ((string?)record.Attribute("template") == "true" || (string?)record.Attribute("deleted") == "true") continue;
                if (items.Count >= 10000) throw new VaultInputException();
                items.Add((JsonNode)ReadSafeInCloudCard(record));
            }
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items };
        }
        catch (XmlException)
        {
            throw new VaultInputException();
        }
    }

    private static JsonObject ReadSafeInCloudCard(XElement record)
    {
        var source = record.Elements("field").Where(field => !string.IsNullOrWhiteSpace(field.Value)).ToArray();
        var isNote = (string?)record.Attribute("type") == "note";
        var isCard = !isNote && source.Any(field => (string?)field.Attribute("autofill") == "cc-number");
        var data = new JsonObject();
        var fields = new JsonArray();
        var uris = new JsonArray();
        var notes = record.Elements("notes").Select(node => node.Value).Where(value => value.Length > 0).ToList();
        var passwords = new List<(string Name, string Value, bool PasswordType)>();

        foreach (var field in source)
        {
            var value = field.Value;
            var type = ((string?)field.Attribute("type"))?.ToLowerInvariant();
            var autofill = (string?)field.Attribute("autofill");
            var name = (string?)field.Attribute("name") ?? autofill ?? type ?? "Field";
            var hidden = type is "password" or "secret" or "pin" or "one_time_password"
                || autofill is "cc-number" or "cc-csc";
            if (type == "notes") { notes.Add(value); continue; }
            if (isCard)
            {
                var target = autofill switch
                {
                    "cc-number" => "number", "cc-name" => "cardholderName", "cc-csc" => "code", _ => null,
                };
                if (target is not null && !data.ContainsKey(target)) { data[target] = value; continue; }
                if (autofill == "cc-exp" && !data.ContainsKey("expMonth") && TryReadImportedCardExpiration(value, data)) continue;
            }
            else if (!isNote)
            {
                switch (type)
                {
                    case "login" when !data.ContainsKey("username"):
                        data["username"] = value;
                        continue;
                    case "password" or "secret":
                        passwords.Add((name, value, type == "password"));
                        continue;
                    case "one_time_password" when !data.ContainsKey("totp") && Totp.Generate(value, DateTimeOffset.UnixEpoch) is not null:
                        data["totp"] = value;
                        continue;
                    case "website" or "weblogin":
                        foreach (var uri in value.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            uris.Add((JsonNode)new JsonObject { ["uri"] = uri });
                        continue;
                }
            }
            AddImportedField(fields, name, value, hidden);
        }

        if (isCard) data["brand"] = InferImportedCardBrand((string?)data["number"]);
        else if (isNote) data["type"] = 0;
        else
        {
            if (uris.Count != 0) data["uris"] = uris;
            var primary = passwords.FindIndex(field => field.Name.Equals("password", StringComparison.OrdinalIgnoreCase));
            if (primary == -1) primary = passwords.FindIndex(field => field.PasswordType);
            if (primary == -1 && passwords.Count > 0) primary = 0;
            for (var index = 0; index < passwords.Count; index++)
            {
                var password = passwords[index];
                if (index == primary) data["password"] = password.Value;
                if (index != primary || !password.Name.Equals("password", StringComparison.OrdinalIgnoreCase))
                    AddImportedField(fields, password.Name, password.Value, hidden: true);
            }
        }

        var title = (string?)record.Attribute("title");
        return new JsonObject
        {
            ["name"] = string.IsNullOrWhiteSpace(title) ? "SafeInCloud item" : title,
            ["type"] = isCard ? 3 : isNote ? 2 : 1,
            ["favorite"] = (string?)record.Attribute("star") == "true",
            ["notes"] = notes.Count == 0 ? null : string.Join('\n', notes),
            ["fields"] = fields,
            [isCard ? "card" : isNote ? "secureNote" : "login"] = data,
        };
    }
}
