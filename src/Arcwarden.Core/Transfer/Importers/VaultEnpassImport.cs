using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private sealed record EnpassField(string Name, string Kind, string Value, bool Hidden);

    private static JsonObject ParseEnpassJson(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var export = ParseJson(data);
            if (export["items"] is not JsonArray { Count: > 0 and <= 10000 } entries)
                throw new VaultInputException();

            var folders = new JsonArray();
            var folderIds = ReadEnpassFolders(export["folders"], folders, cancellation);
            var items = new JsonArray();
            foreach (var node in entries)
            {
                cancellation.ThrowIfCancellationRequested();
                if (node is not JsonObject source || !source.ContainsKey("title") && !source.ContainsKey("template_type")
                    && !source.ContainsKey("note") && !source.ContainsKey("uuid"))
                    throw new VaultInputException();
                var template = source["template_type"]?.GetValue<string>() ?? "";
                var fields = ReadEnpassFields(source["fields"]);
                var type = template.StartsWith("creditcard.", StringComparison.Ordinal) ? 3
                    : template.StartsWith("login.", StringComparison.Ordinal)
                      || template.StartsWith("password.", StringComparison.Ordinal)
                      || !template.StartsWith("identity.", StringComparison.Ordinal) && fields.Any(field => field.Kind == "password") ? 1 : 2;
                var item = EnpassItem(source["title"]?.GetValue<string>(), source["note"]?.GetValue<string>(), type, fields);
                item["favorite"] = source["favorite"]?.GetValue<int>() > 0;
                if (source["folders"] is JsonArray { Count: > 0 } references
                    && references[0]?.GetValue<string>() is { } folder && folderIds.TryGetValue(folder, out var id))
                    item["folderId"] = id;
                else if (source["folders"] is not (null or JsonArray)) throw new VaultInputException();
                items.Add((JsonNode)item);
            }
            return new JsonObject { ["items"] = items, ["folders"] = folders };
        }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException or FormatException or JsonException)
        {
            throw new VaultInputException();
        }
    }

    private static Dictionary<string, Guid> ReadEnpassFolders(JsonNode? value, JsonArray folders, CancellationToken cancellation)
    {
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        if (value is null) return ids;
        if (value is not JsonArray { Count: <= 10000 } entries) throw new VaultInputException();

        var sources = new Dictionary<string, (string Title, string? Parent)>(StringComparer.Ordinal);
        foreach (var node in entries)
        {
            cancellation.ThrowIfCancellationRequested();
            if (node is not JsonObject folder || folder["uuid"]?.GetValue<string>() is not { Length: > 0 } id)
                throw new VaultInputException();
            var title = folder["title"]?.GetValue<string>()?.Trim() ?? "";
            if (!sources.TryAdd(id, (title, folder["parent_uuid"]?.GetValue<string>())))
                throw new VaultInputException();
        }

        var paths = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var id in sources.Keys)
        {
            cancellation.ThrowIfCancellationRequested();
            Resolve(id, 0);
        }
        return ids;

        string Resolve(string id, int depth)
        {
            if (depth >= 32) throw new VaultInputException();
            if (paths.TryGetValue(id, out var path)) return path;
            var entry = sources[id];
            var parent = entry.Parent is { Length: > 0 } parentId && sources.ContainsKey(parentId) ? Resolve(parentId, depth + 1) : "";
            path = entry.Title.Length == 0 ? parent : parent.Length == 0 ? entry.Title : $"{parent}/{entry.Title}";
            if (Encoding.UTF8.GetByteCount(path) > MaxFolderNameLength) throw new VaultInputException();
            paths.Add(id, path);
            if (entry.Title.Length != 0)
            {
                var folderId = Guid.NewGuid();
                ids.Add(id, folderId);
                folders.Add((JsonNode)new JsonObject { ["id"] = folderId, ["name"] = path });
            }
            return path;
        }
    }

    private static List<EnpassField> ReadEnpassFields(JsonNode? source)
    {
        var fields = new List<EnpassField>();
        if (source is null) return fields;
        if (source is not JsonArray { Count: <= 1000 } entries) throw new VaultInputException();
        foreach (var node in entries)
        {
            if (node is not JsonObject field) throw new VaultInputException();
            var kind = field["type"]?.GetValue<string>() ?? "text";
            if (kind == "section") continue;
            var value = field["value"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(value)) continue;
            var name = field["label"]?.GetValue<string>();
            var hidden = field["sensitive"]?.GetValue<int>() == 1 || kind is "password" or "pin" or "totp" or "ccCvc" or "ccPin" or "ccTxnpassword";
            fields.Add(new(string.IsNullOrWhiteSpace(name) ? kind : name, kind, value, hidden));
        }
        return fields;
    }

    private static JsonObject ParseEnpassCsv(byte[] data, CancellationToken cancellation)
    {
        try
        {
            using var stream = new MemoryStream(data, writable: false);
            if (data.AsSpan().StartsWith(Encoding.UTF8.Preamble)) stream.Position = Encoding.UTF8.Preamble.Length;
            using var parser = new TextFieldParser(stream, new UTF8Encoding(false, true), detectEncoding: false)
            {
                HasFieldsEnclosedInQuotes = true,
                TrimWhiteSpace = false,
            };
            parser.SetDelimiters(",");
            var items = new JsonArray();
            var firstRow = true;
            while (!parser.EndOfData)
            {
                cancellation.ThrowIfCancellationRequested();
                var row = parser.ReadFields() ?? throw new VaultInputException();
                var header = firstRow && row.Length > 0 && row[0].Trim().Equals("Title", StringComparison.OrdinalIgnoreCase);
                firstRow = false;
                if (row.All(string.IsNullOrWhiteSpace) || header) continue;
                if (row.Length is < 2 or > 2002 || items.Count >= 10000) throw new VaultInputException();

                // Each row is a title and label/value pairs, optionally followed by one unpaired note.
                var hasNote = row.Length % 2 == 0;
                var fields = new List<EnpassField>();
                var labels = new HashSet<string>(StringComparer.Ordinal);
                for (var column = 1; column < row.Length - (hasNote ? 1 : 0); column += 2)
                {
                    var label = row[column].Trim();
                    var hidden = label.StartsWith('*');
                    if (hidden) label = label[1..].Trim();
                    var kind = EnpassCsvFieldKind(label);
                    labels.Add(kind);
                    if (!string.IsNullOrWhiteSpace(row[column + 1]))
                        fields.Add(new(label.Length == 0 ? "Field" : label, kind, row[column + 1],
                            hidden || kind is "password" or "totp" or "ccCvc"));
                }
                var type = labels.Contains("ccName") && labels.Contains("ccNumber") && labels.Contains("ccExpiry") ? 3
                    : labels.Overlaps(["username", "password", "url", "totp"]) ? 1 : 2;
                items.Add((JsonNode)EnpassItem(row[0], hasNote ? row[^1] : null, type, fields));
            }
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = new JsonArray() };
        }
        catch (Exception error) when (error is MalformedLineException or DecoderFallbackException)
        {
            throw new VaultInputException();
        }
    }

    private static string EnpassCsvFieldKind(string label) => label.ToLowerInvariant() switch
    {
        "username" or "e-mail" or "email" => "username",
        "password" => "password",
        "url" or "website" => "url",
        "totp" or "one-time code" => "totp",
        "cardholder" => "ccName",
        "number" => "ccNumber",
        "expiry date" => "ccExpiry",
        "cvc" => "ccCvc",
        "type" => "ccType",
        _ => "text",
    };

    private static JsonObject EnpassItem(string? title, string? note, int type, IReadOnlyList<EnpassField> fields)
    {
        var section = new JsonObject();
        var uris = new JsonArray();
        var extra = new JsonArray();
        foreach (var field in fields)
        {
            if (type == 1 && field.Kind is "url" or ".Android#")
            {
                uris.Add((JsonNode)new JsonObject { ["uri"] = EnpassUri(field.Value, field.Kind == ".Android#") });
                continue;
            }

            var target = (type, field.Kind) switch
            {
                (1, "email" or "username") => "username",
                (1, "password" or "totp") => field.Kind,
                (3, "ccName") => "cardholderName",
                (3, "ccNumber") => "number",
                (3, "ccCvc") => "code",
                _ => null,
            };
            if (target is not null && section[target] is null)
            {
                section[target] = field.Value;
                continue;
            }
            if (type == 3)
            {
                if (field.Kind == "ccType") continue;
                if (field.Kind == "ccExpiry" && section["expYear"] is null && SetEnpassExpiry(section, field.Value)) continue;
            }
            AddImportedField(extra, field.Name, field.Value, field.Hidden);
        }

        if (type == 1 && section.Count == 0 && uris.Count == 0) type = 2;
        if (type == 1) section["uris"] = uris;
        else if (type == 2) section["type"] = 0;
        else section["brand"] = InferImportedCardBrand(section["number"]?.GetValue<string>());
        return new JsonObject
        {
            ["name"] = string.IsNullOrWhiteSpace(title) ? "--" : title,
            ["notes"] = string.IsNullOrWhiteSpace(note) ? null : note,
            ["type"] = type,
            [type == 1 ? "login" : type == 3 ? "card" : "secureNote"] = section,
            ["fields"] = extra,
        };
    }

    private static string EnpassUri(string input, bool android)
    {
        var value = input.Trim();
        if (!android)
            return !value.Contains("://", StringComparison.Ordinal) && value.Contains('.') ? "http://" + value : value;

        if (value.StartsWith("androidapp://", StringComparison.Ordinal)) value = value["androidapp://".Length..];
        if (value.StartsWith("android://", StringComparison.Ordinal)) value = value["android://".Length..];
        var delimiter = value.IndexOf("==@", StringComparison.Ordinal);
        if (delimiter >= 0 && value.AsSpan(0, delimiter).IndexOfAnyExcept(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/") < 0)
            value = value[(delimiter + 3)..];
        return "androidapp://" + value;
    }

    private static bool SetEnpassExpiry(JsonObject section, string value)
    {
        var parts = string.Concat(value.Where(character => !char.IsWhiteSpace(character))).Split('/');
        if (parts is not [var monthText, var yearText] || monthText.Length is < 1 or > 2 || yearText.Length is not (2 or 4)
            || !int.TryParse(monthText, NumberStyles.None, CultureInfo.InvariantCulture, out var month) || month is < 1 or > 12
            || !int.TryParse(yearText, NumberStyles.None, CultureInfo.InvariantCulture, out var year)
            || yearText.Length == 4 && year is < 1000 or > 2999)
            return false;

        section["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
        section["expYear"] = (yearText.Length == 2 ? 2000 + year : year).ToString(CultureInfo.InvariantCulture);
        return true;
    }
}
