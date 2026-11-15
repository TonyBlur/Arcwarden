using System.Text;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseCsv(byte[] data)
    {
        using var stream = new MemoryStream(data);
        using var csv = new TextFieldParser(stream, Encoding.UTF8) { HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        var header = csv.ReadFields() ?? throw new VaultInputException();
        var nameIndex = Array.FindIndex(header, value => value.Equals("name", StringComparison.OrdinalIgnoreCase));
        var typeIndex = Array.FindIndex(header, value => value.Equals("type", StringComparison.OrdinalIgnoreCase));
        if (nameIndex < 0 || typeIndex < 0) throw new VaultInputException();
        var items = new JsonArray();
        var folders = new JsonArray();
        var collections = new JsonArray();
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        var collectionIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
        while (!csv.EndOfData)
        {
            var columns = csv.ReadFields() ?? throw new VaultInputException();
            if (columns.Length != header.Length || items.Count >= 10000) throw new VaultInputException();
            string? Field(string field) => Array.FindIndex(header, name => name.Equals(field, StringComparison.OrdinalIgnoreCase)) is var index &&
                index >= 0 && columns[index].Length > 0 ? columns[index] : null;
            var type = columns[typeIndex].ToLowerInvariant() switch { "login" => 1, "note" => 2, _ => throw new VaultInputException() };
            var item = new JsonObject
            {
                ["name"] = columns[nameIndex], ["type"] = type, ["notes"] = Field("notes"),
                ["favorite"] = Field("favorite") is "1" or "true", ["reprompt"] = Field("reprompt") == "1" ? 1 : 0,
            };
            if (Field("archivedDate") is { } archive)
                item["archivedDate"] = ItemDate(archive) ?? throw new VaultInputException();
            if (Field("folder") is { } folder)
            {
                if (!ids.TryGetValue(folder, out var id))
                {
                    ids[folder] = id = Guid.NewGuid();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["name"] = folder });
                }
                item["folderId"] = id.ToString();
            }
            if (Field("collections") is { } groups)
            {
                var selected = new JsonArray();
                foreach (var group in groups.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal))
                {
                    if (!collectionIds.TryGetValue(group, out var groupId))
                    {
                        collectionIds[group] = groupId = Guid.NewGuid();
                        collections.Add((JsonNode)new JsonObject { ["id"] = groupId, ["name"] = group });
                    }
                    selected.Add((JsonNode)JsonValue.Create(groupId.ToString())!);
                }
                item["collectionIds"] = selected;
            }
            if (Field("fields") is { } custom)
                item["fields"] = new JsonArray(custom.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                    .Select(line => line.TrimEnd('\r').Split(':', 2)).Where(pair => pair.Length == 2)
                    .Select(pair => (JsonNode?)new JsonObject { ["type"] = 0, ["name"] = pair[0], ["value"] = pair[1].TrimStart() }).ToArray());
            if (type == 1)
            {
                item["login"] = new JsonObject
                {
                    ["username"] = Field("login_username"), ["password"] = Field("login_password"), ["totp"] = Field("login_totp"),
                    ["uris"] = Field("login_uri") is { } uri ? ImportUris(uri) : null,
                };
            }
            items.Add((JsonNode)item);
        }
        return new JsonObject { ["items"] = items, ["folders"] = folders, ["collections"] = collections };
    }

    private static JsonArray ImportUris(string value) =>
        new(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(uri => (JsonNode?)new JsonObject { ["uri"] = uri }).ToArray());

    private static JsonObject ParseExternalCsv(byte[] data, VaultImportFormat format)
    {
        using var stream = new MemoryStream(data);
        using var csv = new TextFieldParser(stream, Encoding.UTF8) { HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        var header = (csv.ReadFields() ?? throw new VaultInputException()).Select(name => name.Trim()).ToArray();
        var indices = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < header.Length; i++) indices.TryAdd(header[i], i);
        if (!indices.ContainsKey("password") ||
            (format == VaultImportFormat.OnePasswordCsv
                ? !indices.ContainsKey("title") && !indices.ContainsKey("name")
                : !indices.ContainsKey("url") && !indices.ContainsKey("website")))
            throw new VaultInputException();

        var items = new JsonArray();
        var folders = new JsonArray();
        var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
        while (!csv.EndOfData)
        {
            var row = csv.ReadFields() ?? throw new VaultInputException();
            if (row.Length != header.Length || items.Count >= 10000) throw new VaultInputException();
            string? Value(params string[] names) => names.Select(name => indices.TryGetValue(name, out var i) ? row[i] : null)
                .FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
            var url = Value("url", "website");
            var user = Value("username", "login");
            var secret = Value("password");
            var notes = Value("notes", "note", "extra");
            var totp = Value("totp", "otpauth", "otp", "one-time password");
            var type = format == VaultImportFormat.LastPassCsv && url is "http://sn" or "https://sn" ? 2 : 1;
            if (type == 1 && url is null && user is null && secret is null && totp is null)
            {
                if (notes is null) continue;
                type = 2;
            }
            var title = Value("name", "title") ??
                (Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.Host : url) ?? user ?? "Imported";
            var item = new JsonObject
            {
                ["type"] = type, ["name"] = title, ["notes"] = notes,
                ["favorite"] = Value("fav", "favorite") is "1" or "true",
            };
            if (Value("grouping", "folder", "vault") is { } folder)
            {
                if (!folderIds.TryGetValue(folder, out var id))
                {
                    folderIds[folder] = id = Guid.NewGuid();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
                }
                item["folderId"] = id;
            }
            if (type == 1)
                item["login"] = new JsonObject
                {
                    ["username"] = user, ["password"] = secret, ["totp"] = totp,
                    ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                };
            else
                item["secureNote"] = new JsonObject { ["type"] = 0 };
            if (Value("tags") is { } tags)
                item["fields"] = new JsonArray(new JsonObject { ["type"] = 0, ["name"] = "Tags", ["value"] = tags });
            items.Add((JsonNode)item);
        }
        return new JsonObject { ["items"] = items, ["folders"] = folders };
    }
}
