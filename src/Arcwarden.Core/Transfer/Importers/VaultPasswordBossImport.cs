using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParsePasswordBossJson(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var offset = data.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
            using var document = JsonDocument.Parse(data.AsMemory(offset));
            var root = document.RootElement;
            var legacy = root.ValueKind == JsonValueKind.Object;
            var records = legacy ? root.Field("items") : root;
            if (records.ValueKind != JsonValueKind.Array || records.GetArrayLength() is 0 or > 10000)
                throw new VaultInputException();

            var items = new JsonArray();
            var folders = new JsonArray();
            var folderIds = new Dictionary<string, string>(StringComparer.Ordinal);
            if (legacy && root.Field("folders") is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } groups)
            {
                if (groups.ValueKind != JsonValueKind.Array || groups.GetArrayLength() > 10000)
                    throw new VaultInputException();
                foreach (var group in groups.EnumerateArray())
                {
                    cancellation.ThrowIfCancellationRequested();
                    var id = PasswordBossValue(group.Field("id"));
                    var name = PasswordBossValue(group.Field("name"));
                    if (id is null || name is null || !folderIds.TryAdd(id, id)) throw new VaultInputException();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = name });
                }
            }

            foreach (var record in records.EnumerateArray())
            {
                cancellation.ThrowIfCancellationRequested();
                var type = record.Text(legacy ? "type" : "itemTypeName");
                var fields = legacy ? record.Field("identifiers") : record;
                if (fields.ValueKind != JsonValueKind.Object || string.IsNullOrWhiteSpace(type))
                    throw new VaultInputException();
                var item = ReadPasswordBossItem(record, fields, type, legacy, cancellation);
                if (PasswordBossValue(record.Field("folder")) is { } folder)
                {
                    if (!legacy && !folderIds.ContainsKey(folder))
                    {
                        var id = Guid.NewGuid().ToString("D");
                        folderIds.Add(folder, id);
                        folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
                    }
                    item["folderId"] = folderIds.GetValueOrDefault(folder);
                }
                items.Add((JsonNode)item);
            }
            return new JsonObject { ["items"] = items, ["folders"] = folders };
        }
        catch (JsonException) { throw new VaultInputException(); }
    }

    private static JsonObject ReadPasswordBossItem(JsonElement record, JsonElement values, string kind, bool legacy,
        CancellationToken cancellation)
    {
        var preserved = new JsonArray();
        var used = new HashSet<string>(StringComparer.Ordinal) { "ignoreItemInSecurityScore" };
        if (!legacy) used.UnionWith(["id", "name", "folder", "itemType", "itemTypeName", "logoColor"]);
        var notes = Read("notes");
        if (legacy) notes = notes?.Replace("\\r\\n", "\n", StringComparison.Ordinal).Replace("\\n", "\n", StringComparison.Ordinal);
        var item = new JsonObject { ["name"] = PasswordBossValue(record.Field("name")) ?? "--", ["notes"] = notes };

        if (kind.Equals("CreditCard", StringComparison.OrdinalIgnoreCase))
        {
            var number = Read("cardNumber");
            var card = new JsonObject
            {
                ["cardholderName"] = Read("nameOnCard"),
                ["number"] = number,
                ["code"] = Read(legacy ? "security_code" : "securityCode"),
                ["brand"] = InferImportedCardBrand(number) ?? PasswordBossValue(values.Field("cardType")),
            };
            used.Add("cardType");
            var expirationField = legacy ? "expires" : "expirationDate";
            if (PasswordBossValue(values.Field(expirationField)) is { } expires && TryPasswordBossExpiration(card, expires))
                used.Add(expirationField);
            AddImportedField(preserved, "Issuing bank", Read("issuingBank"));
            AddImportedField(preserved, "Issue date", Read("issueDate"));
            AddImportedField(preserved, "PIN", Read("pin"), hidden: true);
            item["type"] = 3;
            item["card"] = card;
            AddImportedField(preserved, "login_url", legacy ? PasswordBossValue(record.Field("login_url")) : null);
        }
        else
        {
            var explicitNote = kind.Equals("SecureNote", StringComparison.OrdinalIgnoreCase);
            var url = legacy ? PasswordBossValue(record.Field("login_url")) : null;
            var username = explicitNote ? null : Read("username") ?? Read("email");
            var password = explicitNote ? null : Read("password");
            var totp = explicitNote ? null : Read("totp");
            if (!explicitNote)
            {
                url ??= legacy ? Read("url") ?? Read("website") ?? Read("uri") ?? Read("link") : Read("url");
                if (url is not null || username is not null || password is not null || totp is not null)
                {
                    item["type"] = 1;
                    item["login"] = new JsonObject
                    {
                        ["username"] = username, ["password"] = password, ["totp"] = totp,
                        ["uris"] = url is null ? new JsonArray() : new JsonArray(new JsonObject { ["uri"] = NormalizeBareImportedUri(url) }),
                    };
                }
            }
            else AddImportedField(preserved, "login_url", url);
            if (item["type"] is null)
            {
                item["type"] = 2;
                item["secureNote"] = new JsonObject { ["type"] = 0 };
            }
        }

        var customKey = legacy ? "custom_fields" : "customFields";
        used.Add(customKey);
        foreach (var field in PasswordBossArray(values.Field(customKey)))
        {
            cancellation.ThrowIfCancellationRequested();
            if (field.ValueKind != JsonValueKind.Object) throw new VaultInputException();
            AddField(PasswordBossValue(field.Field("name")) ?? "Field", field.Field("value"));
        }
        used.Add("tags");
        var tags = PasswordBossArray(values.Field("tags")).Select(PasswordBossValue).OfType<string>().ToArray();
        if (tags.Length > 0) AddImportedField(preserved, "Tags", string.Join(", ", tags));
        foreach (var property in values.EnumerateObject())
        {
            cancellation.ThrowIfCancellationRequested();
            if (!used.Contains(property.Name)) AddField(property.Name, property.Value);
        }
        item["fields"] = preserved;
        return item;

        string? Read(string key)
        {
            used.Add(key);
            return PasswordBossValue(values.Field(key));
        }

        void AddField(string name, JsonElement value)
        {
            var structured = value.ValueKind is JsonValueKind.Array or JsonValueKind.Object;
            AddImportedField(preserved, name, structured ? value.GetRawText() : PasswordBossValue(value),
                structured || PasswordBossSensitiveField(name));
        }
    }

    private static IEnumerable<JsonElement> PasswordBossArray(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Array when value.GetArrayLength() <= 1000 => value.EnumerateArray(),
        JsonValueKind.Null or JsonValueKind.Undefined => [],
        _ => throw new VaultInputException(),
    };

    private static string? PasswordBossValue(JsonElement value)
    {
        var text = value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => value.GetRawText(),
            _ => null,
        };
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }


    private static bool TryPasswordBossExpiration(JsonObject card, string expiration)
    {
        if (TryReadImportedCardExpiration(expiration, card)) return true;
        if (!DateTimeOffset.TryParse(expiration, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) || date.Year < 1900)
            return false;
        card["expYear"] = date.Year.ToString(CultureInfo.InvariantCulture);
        card["expMonth"] = date.Month.ToString(CultureInfo.InvariantCulture);
        return true;
    }

    private static bool PasswordBossSensitiveField(string name)
    {
        var key = string.Concat(name.Where(char.IsLetterOrDigit)).ToLowerInvariant();
        return key is "pin" or "pincode" or "code" or "cvc" or "cvv" or "pwd" or "pw" or "pass" or "key" or "cardnumber"
            || key.Contains("password", StringComparison.Ordinal) || key.Contains("passphrase", StringComparison.Ordinal)
            || key.Contains("secret", StringComparison.Ordinal) || key.Contains("token", StringComparison.Ordinal)
            || key.Contains("totp", StringComparison.Ordinal) || key.Contains("security", StringComparison.Ordinal)
            || key.Contains("recovery", StringComparison.Ordinal) || key.Contains("privatekey", StringComparison.Ordinal);
    }
}
