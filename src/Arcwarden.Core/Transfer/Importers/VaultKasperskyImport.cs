using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private enum KasperskySection { Websites, Applications, Notes }

    private static JsonObject ParseKasperskyText(byte[] data, CancellationToken cancellation)
    {
        try
        {
            using var input = new MemoryStream(data, writable: false);
            Encoding encoding = new UTF8Encoding(false, true);
            var bytes = data.AsSpan();
            if (bytes.StartsWith(Encoding.UTF8.Preamble)) input.Position = Encoding.UTF8.Preamble.Length;
            else if (bytes.StartsWith(Encoding.Unicode.Preamble) || bytes.StartsWith(Encoding.BigEndianUnicode.Preamble))
            {
                encoding = new UnicodeEncoding(data[0] == 0xfe, byteOrderMark: false, throwOnInvalidBytes: true);
                input.Position = 2;
            }
            using var reader = new StreamReader(input, encoding, detectEncodingFromByteOrderMarks: false);
            var items = new JsonArray();
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            KasperskySection? section = null;
            StringBuilder? comment = null;
            var line = ReadLine();
            while (line is not null)
            {
                var trimmed = line.Trim();
                if (trimmed == "---" && section is { } current)
                {
                    // The printing format has no escaping. A divider followed by prose
                    // inside a note belongs to the note rather than starting a new record.
                    var after = ReadLine();
                    var blanks = 0;
                    while (after is not null && string.IsNullOrWhiteSpace(after))
                    {
                        blanks++;
                        after = ReadLine();
                    }
                    if (after is null || KasperskyHeader(after) is not null || StartsKasperskyRecord(after, current))
                        AppendRecord();
                    else if (comment is not null)
                    {
                        comment.Append('\n').Append(line).Append('\n', blanks);
                    }
                    else throw new VaultInputException();
                    line = after;
                    continue;
                }

                if (comment is not null) comment.Append('\n').Append(line);
                else if (trimmed.Length != 0)
                {
                    if (fields.Count == 0 && KasperskyHeader(trimmed) is { } header)
                        section = header;
                    else
                    {
                        var separator = line.IndexOf(':');
                        if (section is null || separator <= 0 || fields.Count >= 1000) throw new VaultInputException();
                        var field = line[..separator].Trim();
                        var value = line[(separator + 1)..];
                        if (value.StartsWith(' ')) value = value[1..];
                        if (field.Length == 0 || !fields.TryAdd(field, value)) throw new VaultInputException();
                        if (field.Equals(section == KasperskySection.Notes ? "Text" : "Comment", StringComparison.OrdinalIgnoreCase))
                            comment = new StringBuilder(value);
                    }
                }
                line = ReadLine();
            }
            AppendRecord();
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = new JsonArray() };

            string? ReadLine()
            {
                cancellation.ThrowIfCancellationRequested();
                var next = reader.ReadLine();
                if (next?.Contains('\0') == true) throw new VaultInputException();
                return next;
            }

            void AppendRecord()
            {
                if (fields.Count == 0) return;
                if (items.Count >= 10000 || section is null) throw new VaultInputException();
                // A blank line before a divider is part of the printable layout.
                if (comment is { Length: > 0 } && comment[^1] == '\n') comment.Length--;
                items.Add((JsonNode)KasperskyItem(section.Value, fields, comment?.ToString()));
                fields.Clear();
                comment = null;
            }
        }
        catch (DecoderFallbackException) { throw new VaultInputException(); }
    }

    private static KasperskySection? KasperskyHeader(string text) => text.Trim().ToLowerInvariant() switch
    {
        "websites" => KasperskySection.Websites,
        "applications" => KasperskySection.Applications,
        "notes" => KasperskySection.Notes,
        _ => null,
    };

    private static bool StartsKasperskyRecord(string line, KasperskySection section)
    {
        var separator = line.IndexOf(':');
        if (separator <= 0) return false;
        var field = line[..separator].Trim().ToLowerInvariant();
        return section switch
        {
            KasperskySection.Websites => field is "website name" or "website url",
            KasperskySection.Applications => field is "application" or "application name",
            _ => field is "name",
        };
    }

    private static JsonObject KasperskyItem(KasperskySection section, Dictionary<string, string> fields, string? comment)
    {
        string? Take(string key) => fields.Remove(key, out var value) && value.Length > 0 ? value : null;
        var extra = new JsonArray();
        var item = new JsonObject { ["notes"] = comment, ["fields"] = extra };
        if (section == KasperskySection.Notes)
        {
            if (!fields.ContainsKey("Name") || !fields.ContainsKey("Text")) throw new VaultInputException();
            item["name"] = Take("Name")?.Trim() is { Length: > 0 } name ? name : "--";
            _ = Take("Text");
            item["type"] = 2;
            item["secureNote"] = new JsonObject { ["type"] = 0 };
        }
        else
        {
            var website = section == KasperskySection.Websites;
            var hasTitle = website ? fields.ContainsKey("Website name") || fields.ContainsKey("Website URL")
                : fields.ContainsKey("Application") || fields.ContainsKey("Application name");
            if (!hasTitle) throw new VaultInputException();
            var title = website ? Take("Website name") : Take("Application") ?? Take("Application name");
            var url = Take("Website URL");
            var label = Take("Login name")?.Trim();
            var username = Take("Login");
            var password = Take("Password");
            _ = Take("Comment");
            title = title?.Trim();
            item["name"] = (title is { Length: > 0 }, label is { Length: > 0 }) switch
            {
                (true, true) => $"{title}: {label}",
                (true, false) => title,
                (false, true) => label,
                _ => url?.Trim() ?? username?.Trim() ?? "--",
            };
            item["type"] = 1;
            item["login"] = new JsonObject
            {
                ["username"] = username,
                ["password"] = password,
                ["uris"] = string.IsNullOrWhiteSpace(url) ? null : new JsonArray(new JsonObject { ["uri"] = NormalizeBareImportedUri(url) }),
            };
        }
        foreach (var (key, value) in fields)
            AddImportedField(extra, key, value, hidden: true);
        return item;
    }
}
