using System.Text;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseDelineaCsv(byte[] data, CancellationToken cancellation)
    {
        try
        {
            using var input = new MemoryStream(data, writable: false);
            Encoding encoding = new UTF8Encoding(true, true);
            if (data.AsSpan().StartsWith(Encoding.Unicode.Preamble))
                encoding = new UnicodeEncoding(false, true, true);
            else if (data.AsSpan().StartsWith(Encoding.BigEndianUnicode.Preamble))
                encoding = new UnicodeEncoding(true, true, true);
            if (data.AsSpan().StartsWith(encoding.Preamble)) input.Position = encoding.Preamble.Length;

            using var csv = new TextFieldParser(input, encoding, detectEncoding: false)
            {
                HasFieldsEnclosedInQuotes = true,
                TrimWhiteSpace = false,
            };
            csv.SetDelimiters(",");
            var header = csv.ReadFields() ?? throw new VaultInputException();
            CheckDelineaHeader(header);

            var import = new DelineaImport();
            while (csv.ReadFields() is { } row)
            {
                cancellation.ThrowIfCancellationRequested();
                if (row.All(string.IsNullOrWhiteSpace)) continue;
                if (row[0].Trim().Equals("Secret Name", StringComparison.OrdinalIgnoreCase)
                    && (row.SequenceEqual(header, StringComparer.OrdinalIgnoreCase) || IsDelineaTemplateHeader(row)))
                {
                    CheckDelineaHeader(row);
                    header = row;
                    continue;
                }
                if (row.Length != header.Length) throw new VaultInputException();

                string? folder = null;
                var fields = new List<DelineaField>();
                for (var index = 1; index < header.Length; index++)
                {
                    var label = header[index].Trim();
                    if (DelineaFieldKey(label) == "folder" && folder is null)
                        folder = row[index];
                    else
                        fields.Add(new(label, label, row[index]));
                }
                import.AddSecret(row[0], folder, fields);
            }
            return import.Finish();
        }
        catch (Exception error) when (error is MalformedLineException or DecoderFallbackException)
        {
            throw new VaultInputException();
        }
    }

    private static void CheckDelineaHeader(string[] columns)
    {
        if (columns.Length is < 2 or > 1000 || columns.Any(string.IsNullOrWhiteSpace)
            || !columns[0].Trim().Equals("Secret Name", StringComparison.OrdinalIgnoreCase))
            throw new VaultInputException();
    }

    private static bool IsDelineaTemplateHeader(string[] row)
    {
        // The export repeats the name and metadata columns for each template.
        return row.Skip(1).Any(value => DelineaFieldKey(value) == "datecreated")
            && row.Skip(1).Any(value => DelineaFieldKey(value) is "expires" or "folder");
    }

    private static JsonObject ParseDelineaXml(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var root = ReadImportXml(data, LoadOptions.PreserveWhitespace).Root;
            if (root?.Name.LocalName != "ImportFile") throw new VaultInputException();
            var ns = root.Name.Namespace;
            var import = new DelineaImport();
            foreach (var folder in root.Element(ns + "Folders")?.Elements(ns + "Folder") ?? [])
            {
                cancellation.ThrowIfCancellationRequested();
                import.EnsureFolder((string?)folder.Element(ns + "FolderPath"));
            }
            foreach (var secret in root.Element(ns + "Secrets")?.Elements(ns + "Secret") ?? [])
            {
                cancellation.ThrowIfCancellationRequested();
                var fields = new List<DelineaField>();
                foreach (var item in secret.Element(ns + "SecretItems")?.Elements(ns + "SecretItem") ?? [])
                {
                    cancellation.ThrowIfCancellationRequested();
                    var slug = (string?)item.Element(ns + "Slug");
                    var label = (string?)item.Element(ns + "FieldName");
                    var value = (string?)item.Element(ns + "Value");
                    fields.Add(new(NonBlank(slug) ?? label ?? "", NonBlank(label) ?? slug ?? "Field", value));
                    if (fields.Count > 1000) throw new VaultInputException();
                }
                fields.Insert(0, new("TotpKey", "TOTP Key", (string?)secret.Element(ns + "TotpKey")));
                if (secret.Element(ns + "TotpBackupCodes") is { } codes)
                {
                    var value = codes.HasElements ? string.Join('\n', codes.Elements().Select(code => code.Value)) : codes.Value;
                    fields.Add(new("TotpBackupCodes", "TOTP Backup Codes", value));
                }
                import.AddSecret((string?)secret.Element(ns + "SecretName"), (string?)secret.Element(ns + "FolderPath"), fields);
            }
            return import.Finish();
        }
        catch (XmlException)
        {
            throw new VaultInputException();
        }
    }

    private static string DelineaFieldKey(string name) => name.Trim().Replace(" ", "").Replace("-", "").ToLowerInvariant();

    private readonly record struct DelineaField(string Key, string Label, string? Value);

    private sealed class DelineaImport
    {
        private readonly JsonArray _items = new();
        private readonly JsonArray _folders = new();
        private readonly Dictionary<string, Guid> _folderIds = new(StringComparer.Ordinal);

        internal Guid? EnsureFolder(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            var folder = string.Join('/', path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries));
            if (folder.Length == 0) return null;
            if (_folderIds.TryGetValue(folder, out var existing)) return existing;
            if (_folderIds.Count >= 10000 || Encoding.UTF8.GetByteCount(folder) > MaxFolderNameLength)
                throw new VaultInputException();

            var id = Guid.NewGuid();
            _folderIds.Add(folder, id);
            _folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
            return id;
        }

        internal void AddSecret(string? name, string? path, List<DelineaField> source)
        {
            if (_items.Count >= 10000) throw new VaultInputException();
            var hasUrl = source.Any(field => DelineaFieldKey(field.Key) == "url" && !string.IsNullOrWhiteSpace(field.Value));
            var login = new JsonObject();
            var uris = new JsonArray();
            var custom = new JsonArray();
            var notes = new List<string>();

            foreach (var field in source)
            {
                if (string.IsNullOrWhiteSpace(field.Value)) continue;
                var key = DelineaFieldKey(field.Key);
                switch (key)
                {
                    case "notes":
                        notes.Add(field.Value);
                        break;
                    case "url" when hasUrl:
                        uris.Add((JsonNode)new JsonObject { ["uri"] = field.Value.Trim() });
                        break;
                    case "username" or "password" when hasUrl && !login.ContainsKey(key):
                        login[key] = field.Value;
                        break;
                    case "totpkey" when hasUrl && !login.ContainsKey("totp") && Totp.Generate(field.Value, DateTimeOffset.UnixEpoch) is not null:
                        login["totp"] = field.Value;
                        break;
                    default:
                        AddImportedField(custom, field.Label, field.Value, hidden: key is not ("datecreated" or "expires"));
                        break;
                }
            }

            if (hasUrl) login["uris"] = uris;
            _items.Add((JsonNode)new JsonObject
            {
                ["name"] = NonBlank(name) ?? "--",
                ["type"] = hasUrl ? 1 : 2,
                ["folderId"] = EnsureFolder(path),
                ["fields"] = custom,
                ["notes"] = notes.Count == 0 ? null : string.Join('\n', notes),
                [hasUrl ? "login" : "secureNote"] = hasUrl ? login : new JsonObject { ["type"] = 0 },
            });
        }

        internal JsonObject Finish()
        {
            if (_items.Count == 0 && _folders.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = _items, ["folders"] = _folders };
        }
    }
}
