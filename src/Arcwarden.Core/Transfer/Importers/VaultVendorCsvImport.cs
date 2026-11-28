using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseVendorCsv(byte[] data, VaultImportFormat format, CancellationToken cancellation)
    {
        try
        {
            using var input = new MemoryStream(data, writable: false);
            if (data.AsSpan().StartsWith(Encoding.UTF8.Preamble)) input.Position = Encoding.UTF8.Preamble.Length;
            using var csv = new TextFieldParser(input, new UTF8Encoding(false, true), detectEncoding: false)
            {
                HasFieldsEnclosedInQuotes = true,
                TrimWhiteSpace = false,
            };
            csv.SetDelimiters(",");
            var header = csv.ReadFields() ?? throw new VaultInputException();
            var columns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (header.Length is < 1 or > 1000) throw new VaultInputException();
            for (var index = 0; index < header.Length; index++)
            {
                var name = header[index].Trim();
                if (name.Length == 0 || !columns.TryAdd(name, index)) throw new VaultInputException();
            }

            var roboForm = format == VaultImportFormat.RoboFormCsv;
            var overflowColumn = header[^1].Trim();
            var roboFormExtra = roboForm && (overflowColumn.Equals("rf_fields", StringComparison.OrdinalIgnoreCase)
                || overflowColumn.Equals("rffieldsv2", StringComparison.OrdinalIgnoreCase));
            var lastPassForm = format == VaultImportFormat.LastPassCsv
                && columns.ContainsKey("profilename") && columns.ContainsKey("profilelanguage");
            var validHeader = format switch
            {
                VaultImportFormat.NordPassCsv => columns.ContainsKey("name") && columns.ContainsKey("type"),
                VaultImportFormat.RoboFormCsv => columns.ContainsKey("Name")
                    && new[] { "Url", "Login", "Pwd", "Password", "Note", "Rf_fields", "RfFieldsV2" }.Any(columns.ContainsKey),
                VaultImportFormat.LastPassCsv => lastPassForm || columns.ContainsKey("password")
                    && (columns.ContainsKey("url") || columns.ContainsKey("website")),
                VaultImportFormat.ApplePasswordsCsv => new[] { "Title", "URL", "Username", "Password" }.All(columns.ContainsKey),
                _ => false,
            };
            if (!validHeader) throw new VaultInputException();

            var items = new JsonArray();
            var folders = new JsonArray();
            var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
            var recordCount = 0;
            while (!csv.EndOfData)
            {
                cancellation.ThrowIfCancellationRequested();
                var row = csv.ReadFields() ?? throw new VaultInputException();
                var validRow = roboForm ? row.Length <= header.Length || roboFormExtra : row.Length == header.Length;
                if (++recordCount > 10000 || row.Length > 2000 || !validRow) throw new VaultInputException();
                if (row.All(value => value.Length == 0) || roboForm && row.All(string.IsNullOrWhiteSpace)) continue;

                string? Read(string field) =>
                    columns.TryGetValue(field, out var column) && column < row.Length && row[column].Length != 0 ? row[column] : null;

                switch (format)
                {
                    case VaultImportFormat.ApplePasswordsCsv:
                        Append(ImportApplePasswordsRecord(Read), null);
                        break;
                    case VaultImportFormat.NordPassCsv:
                        var type = Read("type")?.Trim().ToLowerInvariant();
                        // Older exports list the folder name in a row before the items in it.
                        if (string.IsNullOrEmpty(type))
                        {
                            var nameColumn = columns["name"];
                            if (row.Where((_, index) => index != nameColumn).Any(value => !string.IsNullOrWhiteSpace(value)))
                                throw new VaultInputException();
                            break;
                        }
                        Append(ImportNordPassRecord(type, Read), Read("folder")?.Trim());
                        break;
                    case VaultImportFormat.RoboFormCsv:
                        Append(ImportRoboFormRecord(Read, row.AsSpan(Math.Min(header.Length, row.Length))), RoboFormFolder(Read("Folder")));
                        break;
                    case VaultImportFormat.LastPassCsv:
                        var folder = LastPassFolder(Read("grouping") ?? Read("folder") ?? Read("vault"));
                        if (lastPassForm)
                        {
                            foreach (var item in ImportLastPassForm(Read)) Append(item, folder);
                        }
                        else if (ImportLastPassRecord(Read) is { } item) Append(item, folder);
                        break;
                }
            }

            void Append(JsonObject item, string? folder)
            {
                if (items.Count >= 10000) throw new VaultInputException();
                if (folder is { Length: > 0 })
                {
                    if (!folderIds.TryGetValue(folder, out var id))
                    {
                        folderIds.Add(folder, id = Guid.NewGuid());
                        folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
                    }
                    item["folderId"] = id;
                }
                items.Add((JsonNode)item);
            }

            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = folders };
        }
        catch (Exception error) when (error is IOException or ArgumentException or MalformedLineException or JsonException)
        {
            // Parser errors can contain the original CSV line or JSON value.
            throw new VaultInputException();
        }
    }

    private static JsonObject ImportApplePasswordsRecord(Func<string, string?> read)
    {
        var url = read("URL");
        var title = read("Title");
        if (string.IsNullOrWhiteSpace(title))
            title = Uri.TryCreate(url, UriKind.Absolute, out var site) && site.Host.Length > 0 ? site.Host
                : read("Username") ?? url;

        return new JsonObject
        {
            ["type"] = 1,
            ["name"] = string.IsNullOrWhiteSpace(title) ? "--" : title,
            ["notes"] = read("Notes"),
            ["login"] = new JsonObject
            {
                ["username"] = read("Username"),
                ["password"] = read("Password"),
                ["totp"] = read("OTPAuth"),
                ["uris"] = string.IsNullOrWhiteSpace(url) ? null : new JsonArray(new JsonObject { ["uri"] = url }),
            },
        };
    }

    private static JsonObject ImportNordPassRecord(string type, Func<string, string?> read)
    {
        var fields = new JsonArray();
        if (read("custom_fields") is { } savedFields) ReadNordPassFields(savedFields, fields);

        var item = new JsonObject
        {
            ["name"] = read("name") is { } title && !string.IsNullOrWhiteSpace(title) ? title : "--",
            ["notes"] = read("note"),
        };
        switch (type)
        {
            case "password":
                item["type"] = 1;
                item["login"] = new JsonObject
                {
                    ["username"] = read("username"), ["password"] = read("password"),
                    ["uris"] = ImportNordPassUris(read("url"), read("additional_urls")),
                };
                break;
            case "note":
                item["type"] = 2;
                item["secureNote"] = new JsonObject { ["type"] = 0 };
                break;
            case "credit_card":
                item["type"] = 3;
                var number = read("cardnumber");
                var card = new JsonObject
                {
                    ["cardholderName"] = read("cardholdername"), ["number"] = number,
                    ["code"] = read("cvc"), ["brand"] = InferImportedCardBrand(number),
                };
                if (read("expirydate") is { } expiration) ReadNordPassExpiration(expiration, card, fields);
                AddImportedField(fields, "Billing postal code", read("zipcode"));
                item["card"] = card;
                break;
            case "identity":
                item["type"] = 4;
                var parts = read("full_name")?.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) ?? [];
                item["identity"] = new JsonObject
                {
                    ["firstName"] = parts.FirstOrDefault(),
                    ["middleName"] = parts.Length >= 3 ? parts[1] : null,
                    ["lastName"] = parts.Length >= 3 ? string.Join(' ', parts[2..]) : parts.ElementAtOrDefault(1),
                    ["address1"] = read("address1"), ["address2"] = read("address2"),
                    ["city"] = read("city"), ["state"] = read("state"), ["postalCode"] = read("zipcode"),
                    ["country"] = read("country")?.ToUpperInvariant(), ["email"] = read("email"), ["phone"] = read("phone_number"),
                };
                break;
            default:
                throw new VaultInputException();
        }
        if (fields.Count > 0) item["fields"] = fields;
        return item;
    }

    private static void ReadNordPassFields(string savedFields, JsonArray fields)
    {
        using var document = JsonDocument.Parse(savedFields);
        var root = document.RootElement;
        if (root.ValueKind == JsonValueKind.Null) return;
        if (root.ValueKind != JsonValueKind.Array || root.GetArrayLength() > 1000) throw new VaultInputException();
        foreach (var field in root.EnumerateArray())
        {
            if (field.ValueKind != JsonValueKind.Object || field.Text("label") is not { Length: > 0 } label
                || field.Field("value").ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                throw new VaultInputException();
            var fieldType = field.Text("type");
            AddImportedField(fields, label, field.Text("value"), hidden: fieldType is "hidden" or "password");
        }
    }

    private static JsonArray ImportNordPassUris(string? primary, string? additional)
    {
        var uris = new JsonArray();
        if (!string.IsNullOrWhiteSpace(primary)) uris.Add((JsonNode)new JsonObject { ["uri"] = primary });
        if (additional is null) return uris;
        using var document = JsonDocument.Parse(additional);
        if (document.RootElement.ValueKind != JsonValueKind.Array || document.RootElement.GetArrayLength() > 1000)
            throw new VaultInputException();
        foreach (var entry in document.RootElement.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.String) throw new VaultInputException();
            if (entry.GetString() is { } url && !string.IsNullOrWhiteSpace(url))
                uris.Add((JsonNode)new JsonObject { ["uri"] = url });
        }
        return uris;
    }

    private static void ReadNordPassExpiration(string expiration, JsonObject card, JsonArray fields)
    {
        var parts = expiration.Split('/', StringSplitOptions.TrimEntries);
        if (parts is [var monthText, var yearText] && monthText.Length is 1 or 2 && yearText.Length is 2 or 4
            && int.TryParse(monthText, NumberStyles.None, CultureInfo.InvariantCulture, out var month) && month is >= 1 and <= 12
            && int.TryParse(yearText, NumberStyles.None, CultureInfo.InvariantCulture, out var year) && (yearText.Length == 2 || year >= 1900))
        {
            card["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
            card["expYear"] = (yearText.Length == 2 ? year + 2000 : year).ToString(CultureInfo.InvariantCulture);
        }
        else AddImportedField(fields, "Expiration date", expiration);
    }
}
