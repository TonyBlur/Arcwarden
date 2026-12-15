using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseOnePasswordPif(byte[] data, CancellationToken cancellation)
    {
        try
        {
            using var stream = new MemoryStream(data, writable: false);
            using var reader = new StreamReader(stream, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: true);
            var items = new JsonArray();
            var folders = new JsonArray();
            var folderIds = new Dictionary<string, string>(StringComparer.Ordinal);
            var importedAt = DateTimeOffset.UtcNow;
            while (reader.ReadLine() is { } line)
            {
                cancellation.ThrowIfCancellationRequested();
                var record = line.AsSpan().Trim();
                if (record.IsEmpty || record.StartsWith("***", StringComparison.Ordinal)
                    && record.EndsWith("***", StringComparison.Ordinal)) continue;
                if (record[0] != '{' || JsonNode.Parse(record.ToString()) is not JsonObject entry)
                    throw new VaultInputException();
                if (entry["trashed"]?.GetValue<bool>() == true ||
                    OnePasswordText(entry["state"]) is "trashed" or "deleted") continue;
                if (items.Count >= 10000) throw new VaultInputException();

                var normalized = NormalizeOnePasswordPif(entry);
                var archived = entry["archived"]?.GetValue<bool>() == true || OnePasswordText(entry["state"]) == "archived";
                AddOnePasswordImportItem(items, folders, folderIds, normalized, archived ? importedAt : null);
            }
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = folders };
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or IOException or JsonException)
        {
            throw new VaultInputException();
        }
    }

    private static JsonObject NormalizeOnePasswordPif(JsonObject entry)
    {
        var overview = entry["overview"]?.AsObject();
        var details = (entry["secureContents"] ?? entry["details"])?.AsObject();
        var open = entry["openContents"]?.AsObject();
        var typeName = OnePasswordText(entry["typeName"]);
        var category = OnePasswordText(entry["categoryUuid"]) ?? OnePasswordText(entry["category"]);
        if (typeName is null && category is null || details is null && (entry["d"] is not null || entry["o"] is not null))
            throw new VaultInputException();
        var title = OnePasswordText(overview?["title"]) ?? OnePasswordText(entry["title"]);
        if (string.IsNullOrWhiteSpace(title)) throw new VaultInputException();

        category ??= typeName switch
        {
            "webforms.WebForm" => "001",
            "passwords.Password" => "005",
            "securenotes.SecureNote" => "003",
            "wallet.financial.CreditCard" => "002",
            "identities.Identity" => "004",
            "wallet.financial.BankAccountUS" => "101",
            "wallet.government.DriversLicense" => "103",
            "wallet.government.Passport" => "106",
            "wallet.government.SsnUS" => "108",
            _ => LegacyLoginCategory(details, entry["location"]),
        };

        var urls = new JsonArray();
        foreach (var block in new[] { overview, details, entry })
        {
            foreach (var url in OnePasswordList(block?["URLs"] ?? block?["urls"]))
            {
                if (url is null) continue;
                var address = url is JsonObject link ? OnePasswordText(link["url"] ?? link["u"]) : OnePasswordText(url);
                if (address is not null) urls.Add((JsonNode)new JsonObject { ["url"] = address });
            }
        }
        if (OnePasswordText(overview?["url"] ?? entry["location"]) is { } primary)
            urls.Insert(0, new JsonObject { ["url"] = primary });

        var sectionFields = new JsonArray();
        var checkboxes = new JsonArray();
        if (details is not null)
        {
            AddField("password", "Password", "concealed", details["password"]);
            foreach (var field in OnePasswordList(details["fields"]))
            {
                if (field is null) continue;
                AddField(OnePasswordText(field["designation"] ?? field["id"]), OnePasswordText(field["name"]),
                    OnePasswordText(field["type"]), field["value"]);
            }
            foreach (var section in OnePasswordList(details["sections"]))
            {
                if (section is null) continue;
                foreach (var field in OnePasswordList(section["fields"]))
                {
                    if (field is null) continue;
                    AddField(OnePasswordText(field["n"]), OnePasswordText(field["t"] ?? section["title"]),
                        OnePasswordText(field["k"]), field["v"]);
                }
            }
            foreach (var (name, value) in details)
            {
                if (name is "fields" or "sections" or "URLs" or "urls" or "notesPlain" or "passwordHistory" or "documentAttributes" or "password")
                    continue;
                var kind = name switch
                {
                    "url" or "hostname" => "url",
                    "address" when value is JsonObject => "address",
                    "birthdate" or "issue_date" or "expiry_date" => "date",
                    _ => "concealed",
                };
                AddField(name, name, kind, value);
            }
        }

        return new JsonObject
        {
            ["categoryUuid"] = category,
            ["favIndex"] = LegacyFavorite(open?["faveIndex"] ?? entry["fave"] ?? entry["favIndex"]) ? 1 : 0,
            ["overview"] = new JsonObject
            {
                ["title"] = title, ["urls"] = urls,
                ["tags"] = (overview?["tags"] ?? open?["tags"] ?? entry["tags"])?.DeepClone(),
            },
            ["details"] = new JsonObject
            {
                ["notesPlain"] = details?["notesPlain"]?.DeepClone(),
                ["passwordHistory"] = details?["passwordHistory"]?.DeepClone(),
                ["documentAttributes"] = details?["documentAttributes"]?.DeepClone(),
                ["loginFields"] = checkboxes,
                ["sections"] = new JsonArray(new JsonObject { ["fields"] = sectionFields }),
            },
        };

        void AddField(string? id, string? name, string? sourceKind, JsonNode? value)
        {
            if (value is null) return;
            var text = value is JsonValue scalar && scalar.TryGetValue<string>(out var raw) ? raw : null;
            id ??= name ?? "";
            if (id.Length == 0 && string.IsNullOrWhiteSpace(name)) name = "1Password field";
            var kind = sourceKind switch
            {
                "T" => "string", "P" => "concealed", "C" or "checkbox" => "checkbox",
                "otp" => "totp", _ => sourceKind ?? "concealed",
            };
            if (id.StartsWith("TOTP_", StringComparison.OrdinalIgnoreCase)) kind = "totp";
            if (category == "103" && id == "expiry_date" && TryOnePasswordMonth(OnePasswordValue("string", value), out _, out _))
                kind = "monthYear";
            if (kind == "checkbox")
            {
                var state = (text ?? value.ToJsonString()).Trim();
                var marked = state is not ("" or "0") && !state.Equals("false", StringComparison.OrdinalIgnoreCase);
                checkboxes.Add((JsonNode)new JsonObject
                    { ["name"] = name ?? id, ["fieldType"] = "C", ["value"] = marked ? "true" : "false" });
                return;
            }
            if (text?.Length == 0) return;
            sectionFields.Add((JsonNode)new JsonObject
                { ["id"] = id, ["title"] = name, ["value"] = new JsonObject { [kind] = value.DeepClone() } });
        }
    }

    private static string LegacyLoginCategory(JsonObject? details, JsonNode? location)
    {
        if (details?["ccnum"] is not null || details?["cvv"] is not null) return "002";
        if (details?["firstname"] is not null || details?["address1"] is not null) return "004";
        return location is not null || details?["password"] is not null || details?["fields"] is JsonArray fields
            && fields.OfType<JsonObject>().Any(field => OnePasswordText(field["designation"]) is "username" or "password")
            ? "001" : "003";
    }

    private static bool LegacyFavorite(JsonNode? node) => node is JsonValue value &&
        (value.TryGetValue<bool>(out var flag) && flag || value.TryGetValue<int>(out var rank) && rank > 0);
}
