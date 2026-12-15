using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseOnePasswordDelimited(byte[] data, bool windows, CancellationToken cancellation)
    {
        try
        {
            var (encoding, offset) = OnePasswordTextEncoding(data);
            using var input = new MemoryStream(data, offset, data.Length - offset, writable: false);
            using var csv = new TextFieldParser(input, encoding, detectEncoding: false);
            try { return ReadOnePasswordRows(csv, windows, cancellation); }
            catch (Exception error) when (error is MalformedLineException or VaultInputException)
            {
                cancellation.ThrowIfCancellationRequested();
                var buffer = encoding.GetChars(data, offset, data.Length - offset);
                try
                {
                    if (!NormalizeOnePasswordQuotes(buffer, cancellation)) throw;
                    using var legacy = new TextFieldParser(new StringReader(new string(buffer)));
                    return ReadOnePasswordRows(legacy, windows, cancellation);
                }
                finally { buffer.AsSpan().Clear(); }
            }
        }
        catch (Exception error) when (error is ArgumentException or IOException or MalformedLineException)
        {
            // A parser exception can contain the original plaintext record.
            throw new VaultInputException();
        }
    }

    private static (Encoding Encoding, int Offset) OnePasswordTextEncoding(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith(Encoding.Unicode.Preamble)) return (new UnicodeEncoding(false, false, true), 2);
        if (bytes.StartsWith(Encoding.BigEndianUnicode.Preamble)) return (new UnicodeEncoding(true, false, true), 2);
        return (new UTF8Encoding(false, true), bytes.StartsWith(Encoding.UTF8.Preamble) ? 3 : 0);
    }

    private static bool NormalizeOnePasswordQuotes(Span<char> source, CancellationToken cancellation)
    {
        var changed = false;
        var quoted = false;
        var fieldStart = true;
        for (var i = 0; i < source.Length; i++)
        {
            if ((i & 4095) == 0) cancellation.ThrowIfCancellationRequested();
            if (quoted && i + 1 < source.Length && source[i + 1] == '"' && source[i] is '\\' or '"')
            {
                changed |= source[i] == '\\';
                source[i++] = '"';
            }
            else if (source[i] == '"' && (quoted || fieldStart))
            {
                quoted = !quoted;
                fieldStart = false;
            }
            else if (!quoted)
            {
                if (source[i] is ',' or '\r' or '\n') fieldStart = true;
                else if (!char.IsWhiteSpace(source[i])) fieldStart = false;
            }
        }
        return changed;
    }

    private static JsonObject ReadOnePasswordRows(TextFieldParser csv, bool windows, CancellationToken cancellation)
    {
        csv.HasFieldsEnclosedInQuotes = true;
        csv.TrimWhiteSpace = false;
        csv.SetDelimiters(",");
        var header = csv.ReadFields() ?? throw new VaultInputException();
        if (header.Length is < 2 or > 1000) throw new VaultInputException();
        var columns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var aliases = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < header.Length; index++)
        {
            var name = header[index] = header[index].Trim();
            if (name.Length == 0 && index == header.Length - 1) continue;
            if (name.Length == 0 || !columns.TryAdd(name, index)) throw new VaultInputException();
            if (OnePasswordColumnAlias(name, windows) is not { } alias) continue;
            if (!aliases.TryGetValue(alias, out var indices)) aliases[alias] = indices = [];
            indices.Add(index);
        }
        var typed = !windows && columns.ContainsKey("type");
        if ((!columns.ContainsKey("title") && (windows || !columns.ContainsKey("name")))
            || windows && !columns.ContainsKey("uuid")
            || !windows && !typed && !columns.ContainsKey("password") && !aliases.ContainsKey("password")) throw new VaultInputException();

        var items = new JsonArray();
        var folders = new JsonArray();
        var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
        var count = 0;
        while (!csv.EndOfData)
        {
            cancellation.ThrowIfCancellationRequested();
            var row = csv.ReadFields() ?? throw new VaultInputException();
            // Older Mac exports have a trailing delimiter in every record, including the header.
            if (++count > 10000 || row.Length != header.Length || header[^1].Length == 0 && row[^1].Length != 0)
                throw new VaultInputException();
            if (row.All(string.IsNullOrWhiteSpace)) continue;

            var used = new bool[row.Length];
            int Find(string[] keys)
            {
                foreach (var key in keys)
                {
                    if (columns.TryGetValue(key, out var i) && Available(i)) return i;
                    if (aliases.TryGetValue(key, out var matches))
                        foreach (var alternative in matches)
                            if (Available(alternative)) return alternative;
                }
                return -1;
            }
            bool Available(int i) => !used[i] && !string.IsNullOrWhiteSpace(row[i]);
            string? Peek(params string[] keys) => Find(keys) is var i && i >= 0 ? row[i] : null;
            string? Take(params string[] keys)
            {
                var index = Find(keys);
                if (index < 0) return null;
                used[index] = true;
                return row[index];
            }

            var title = Take("title", "name");
            var originalType = typed ? Peek("type")?.Trim().ToLowerInvariant() : null;
            var hasLogin = Peek("username", "login", "email", "password", "url", "urls", "website", "totp", "otp", "otpauth", "one-time password") is not null;
            var type = originalType switch
            {
                "credit card" => 3,
                "identity" => 4,
                "secure note" => 2,
                "login" or "password" => 1,
                _ when windows && Peek("first name", "last name", "initial", "identity email") is not null => 4,
                _ when windows && Peek("number") is not null && Peek("expiry date") is not null => 3,
                _ => hasLogin ? 1 : 2,
            };
            if (originalType is "credit card" or "identity" or "secure note" or "login" or "password") _ = Take("type");
            var notes = string.Join("\n\n", new[] { Take("notesplain"), Take("notes", "note", "extra") }
                .OfType<string>().Distinct(StringComparer.Ordinal));
            if (title is null)
            {
                if (windows || typed) throw new VaultInputException();
                if (!hasLogin && notes.Length == 0) continue;
                var address = Peek("url", "website");
                title = (Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Host.Length > 0 ? uri.Host : address)
                    ?? Peek("username", "login") ?? "Imported";
            }

            var favorite = Take("favorite", "fav");
            var item = new JsonObject
            {
                ["name"] = title, ["type"] = type, ["notes"] = notes.Length > 0 ? notes : null,
                ["favorite"] = favorite == "1" || bool.TryParse(favorite, out var flag) && flag,
            };
            var fields = new JsonArray();
            switch (type)
            {
                case 1:
                    var username = Take("username", "login");
                    if (username is null && Peek("email") is { } email && !email.Contains("://", StringComparison.Ordinal))
                        username = Take("email");
                    var links = new[] { Take("url", "website"), Take("urls"), Take("url(url)") }.OfType<string>()
                        .SelectMany(value => value.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                        .Distinct(StringComparer.Ordinal);
                    item["login"] = new JsonObject
                    {
                        ["username"] = username, ["password"] = Take("password"), ["totp"] = Take("totp", "otp", "otpauth", "one-time password"),
                        ["uris"] = new JsonArray(links.Select(link => (JsonNode)new JsonObject { ["uri"] = link }).ToArray()),
                    };
                    break;
                case 3:
                    var number = Take("number(ccnum)", "number");
                    var card = new JsonObject
                    {
                        ["cardholderName"] = Take("cardholder name", "cardholder"), ["number"] = number,
                        ["code"] = Take("verification number", "cvv", "cvc", "security code"),
                        ["brand"] = InferImportedCardBrand(number),
                    };
                    if (Take("expiry date(expiry)", "expiry date", "expiration") is { } expiry && !TryReadImportedCardExpiration(expiry, card))
                    {
                        if (DateTime.TryParseExact(expiry.Trim(), ["M/d/yyyy h:mm tt", "M/d/yyyy", "M/d/yyyy H:mm", "yyyy-MM-dd"],
                            CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out var date))
                        {
                            card["expMonth"] = date.Month.ToString(CultureInfo.InvariantCulture);
                            card["expYear"] = date.Year.ToString(CultureInfo.InvariantCulture);
                        }
                        else AddImportedField(fields, "Expiry date", expiry, hidden: true);
                    }
                    item["card"] = card;
                    break;
                case 4:
                    item["identity"] = new JsonObject
                    {
                        ["firstName"] = Take("first name"), ["lastName"] = Take("last name"), ["middleName"] = Take("initial", "middle name"),
                        ["username"] = Take("identity username", "username"), ["email"] = Take("identity email", "email"),
                        ["company"] = Take("company", "company name"), ["phone"] = Take("default phone", "telephone", "phone"),
                    };
                    AddImportedField(fields, "Address", Take("address(address)", "address"));
                    break;
                default:
                    item["secureNote"] = new JsonObject { ["type"] = 0 };
                    break;
            }

            if (Take("folder", "grouping", "vault") is { } folder)
            {
                if (!folderIds.TryGetValue(folder, out var id))
                {
                    folderIds[folder] = id = Guid.NewGuid();
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = folder });
                }
                item["folderId"] = id;
            }
            AddImportedField(fields, "Tags", Take("tags"));
            for (var index = 0; index < row.Length; index++)
            {
                if (!Available(index)) continue;
                var column = header[index].ToLowerInvariant();
                if (column is "ainfo" or "autosubmit" or "ps" or "scope" or "uuid"
                    || column.StartsWith("section:", StringComparison.Ordinal) || column.StartsWith("section ", StringComparison.Ordinal))
                    continue;
                if (column is "created date" or "modified date")
                {
                    var original = row[index];
                    var value = long.TryParse(original, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
                        && seconds is >= -62135596800 and <= 253402300799
                        ? DateTimeOffset.FromUnixTimeSeconds(seconds).ToString("u", CultureInfo.InvariantCulture) : original;
                    AddImportedField(fields, "1Password " + header[index], value);
                }
                else AddImportedField(fields, header[index], row[index], hidden: true);
            }
            item["fields"] = fields;
            items.Add((JsonNode)item);
        }
        if (items.Count == 0) throw new VaultInputException();
        return new JsonObject { ["items"] = items, ["folders"] = folders };
    }

    private static string? OnePasswordColumnAlias(string header, bool windows)
    {
        if (!windows)
        {
            var suffix = header.LastIndexOf('(');
            return suffix > 0 && header.EndsWith(')') ? header[..suffix].Trim() : null;
        }

        var colon = header.IndexOf(':');
        if (colon <= 0) return null;
        var prefix = header.AsSpan(0, colon).Trim();
        if (prefix.IsEmpty || !char.IsAsciiDigit(prefix[^1])) return null;
        var ordinal = prefix.LastIndexOf(' ');
        var section = ordinal < 0 ? "" : prefix[..ordinal].ToString();
        var label = header[(colon + 1)..].Trim();
        if (section.Equals("Internet", StringComparison.OrdinalIgnoreCase)) return $"identity {label}";
        return ordinal < 0 || section.Equals("Name", StringComparison.OrdinalIgnoreCase)
            || section.Equals("Address", StringComparison.OrdinalIgnoreCase) ? label : null;
    }
}
