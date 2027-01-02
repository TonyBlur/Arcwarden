using System.Text;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseCsv(byte[] data, CancellationToken cancellation)
    {
        try
        {
        using var stream = new MemoryStream(data);
        using var csv = new TextFieldParser(stream, Encoding.UTF8) { HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        var header = csv.ReadFields() ?? throw new VaultInputException();
        var indices = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < header.Length; index++) indices.TryAdd(header[index], index);
        if (!indices.TryGetValue("name", out var nameIndex) || !indices.TryGetValue("type", out var typeIndex))
            throw new VaultInputException();
        var items = new JsonArray();
        var folders = new JsonArray();
        var collections = new JsonArray();
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        var collectionIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
        while (!csv.EndOfData)
        {
            cancellation.ThrowIfCancellationRequested();
            var columns = csv.ReadFields() ?? throw new VaultInputException();
            if (columns.Length != header.Length || items.Count >= 10000) throw new VaultInputException();
            string? Field(string field) =>
                indices.TryGetValue(field, out var index) && columns[index].Length > 0 ? columns[index] : null;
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
                        if (collections.Count >= 10000) throw new VaultInputException();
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
        catch (Exception error) when (error is MalformedLineException or IOException or ArgumentException)
        {
            // Never expose raw CSV row content (which may contain passwords) via MalformedLineException.Message.
            throw new VaultInputException();
        }
    }

    private static JsonArray ImportUris(string value) =>
        new(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(uri => (JsonNode?)new JsonObject { ["uri"] = uri }).ToArray());

    private static JsonObject ParseExternalCsv(byte[] data, CancellationToken cancellation)
    {
        try
        {
        using var stream = new MemoryStream(data);
        using var csv = new TextFieldParser(stream, Encoding.UTF8) { HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        csv.SetDelimiters(",");
        var header = (csv.ReadFields() ?? throw new VaultInputException()).Select(name => name.Trim()).ToArray();
        var indices = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < header.Length; i++) indices.TryAdd(header[i], i);
        if (!indices.ContainsKey("password") || !indices.ContainsKey("url") && !indices.ContainsKey("website"))
            throw new VaultInputException();

        var items = new JsonArray();
        var folders = new JsonArray();
        var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
        while (!csv.EndOfData)
        {
            cancellation.ThrowIfCancellationRequested();
            var row = csv.ReadFields() ?? throw new VaultInputException();
            if (row.Length != header.Length || items.Count >= 10000) throw new VaultInputException();
            string? Value(params string[] names) => names.Select(name => indices.TryGetValue(name, out var i) ? row[i] : null)
                .FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));
            var url = Value("url", "website");
            var user = Value("username", "login");
            var secret = Value("password");
            var notes = Value("notes", "note", "extra");
            var totp = Value("totp", "otpauth", "otp", "one-time password");
            var type = 1;
            if (url is null && user is null && secret is null && totp is null)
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
        catch (Exception error) when (error is MalformedLineException or IOException or ArgumentException)
        {
            throw new VaultInputException();
        }
    }
}
