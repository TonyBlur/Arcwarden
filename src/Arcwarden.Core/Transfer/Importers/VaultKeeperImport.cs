using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseKeeperCsv(byte[] data, CancellationToken cancellation)
    {
        var import = new KeeperImport();
        try
        {
            using var stream = new MemoryStream(data, writable: false);
            if (data.AsSpan().StartsWith(Encoding.UTF8.Preamble)) stream.Position = Encoding.UTF8.Preamble.Length;
            using var csv = new TextFieldParser(stream, new UTF8Encoding(false, true), detectEncoding: false)
            {
                HasFieldsEnclosedInQuotes = true,
                TrimWhiteSpace = false,
            };
            csv.SetDelimiters(",");
            var rowNumber = 0;
            while (!csv.EndOfData)
            {
                cancellation.ThrowIfCancellationRequested();
                var row = csv.ReadFields() ?? throw new VaultInputException();
                if (row.All(string.IsNullOrWhiteSpace)) continue;
                if (++rowNumber == 1 && IsKeeperCsvHeader(row)) continue;
                if (row.Length is < 6 or > 2007 || row.Length > 7 && (row.Length - 7) % 2 != 0) throw new VaultInputException();

                var fields = new KeeperFields();
                for (var i = 7; i < row.Length; i += 2)
                    fields.Add(row[i], row[i + 1]);
                var type = fields.Has("Passport Number") ? "passport" : fields.Has("Driver's License Number") ? "driverLicense"
                    : fields.Has("Bank Account") ? "bankAccount" : null;
                var shared = row.ElementAtOrDefault(6);
                // Sharing permissions are specific to Keeper. Keep the folder path.
                while (shared is { Length: > 0 } && (shared.EndsWith("#edit", StringComparison.OrdinalIgnoreCase)
                    || shared.EndsWith("#reshare", StringComparison.OrdinalIgnoreCase)))
                    shared = shared[..shared.LastIndexOf('#')];
                import.Append(type, row[1], row[2], row[3], row[4], row[5], fields, [KeeperFolderPath(row[0], shared)]);
            }
        }
        catch (Exception error) when (error is MalformedLineException or IOException or DecoderFallbackException)
        { throw new VaultInputException(); }
        return import.Finish();
    }

    private static bool IsKeeperCsvHeader(string[] row) => row.Length is >= 6 and <= 8
        && row[0].Trim().Equals("Folder", StringComparison.OrdinalIgnoreCase)
        && row[1].Trim().Equals("Title", StringComparison.OrdinalIgnoreCase)
        && row[2].Trim().Equals("Login", StringComparison.OrdinalIgnoreCase)
        && row[3].Trim().Equals("Password", StringComparison.OrdinalIgnoreCase)
        && (row[4].Trim().Equals("Website Address", StringComparison.OrdinalIgnoreCase)
            || row[4].Trim().Equals("URL", StringComparison.OrdinalIgnoreCase))
        && row[5].Trim().Equals("Notes", StringComparison.OrdinalIgnoreCase);

    private static JsonObject ParseKeeperJson(byte[] data, CancellationToken cancellation)
    {
        var import = new KeeperImport();
        try
        {
            var offset = data.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
            using var document = JsonDocument.Parse(data.AsMemory(offset));
            var root = document.RootElement;
            if (root.Field("records") is not { ValueKind: JsonValueKind.Array } records
                || records.GetArrayLength() is 0 or > 10000) throw new VaultInputException();
            var byUid = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var record in records.EnumerateArray())
            {
                cancellation.ThrowIfCancellationRequested();
                if (record.ValueKind != JsonValueKind.Object) throw new VaultInputException();
                if (record.Text("uid") is { Length: > 0 } uid && !byUid.TryAdd(uid, record))
                    throw new VaultInputException();
            }
            foreach (var folder in root.Array("shared_folders"))
            {
                cancellation.ThrowIfCancellationRequested();
                import.EnsureFolder(KeeperFolderPath(folder.Text("path"), null));
            }

            foreach (var record in records.EnumerateArray())
            {
                cancellation.ThrowIfCancellationRequested();
                var fields = new KeeperFields();
                var custom = record.Field("custom_fields");
                if (custom.ValueKind == JsonValueKind.Object)
                    fields.AddJsonFields(custom, cancellation);
                else if (custom.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                    throw new VaultInputException();

                if (record.Field("references") is { ValueKind: JsonValueKind.Object } references)
                    foreach (var reference in references.EnumerateObject())
                    {
                        foreach (var target in KeeperValues(reference.Value))
                        {
                            cancellation.ThrowIfCancellationRequested();
                            if (target.ValueKind != JsonValueKind.String || target.GetString() is not { Length: > 0 } id) continue;
                            var label = NormalizeKeeperKey(reference.Name).TrimStart('$').Split(':', 2)[0];
                            if (label.EndsWith("Ref", StringComparison.Ordinal)) label = label[..^3];
                            var linked = byUid.GetValueOrDefault(id);
                            var value = KeeperReference(linked, label);
                            fields.Add($"Keeper reference ({label})", value ?? linked.Text("title") ?? id, hidden: true);
                        }
                    }
                var folders = record.Array("folders").Select(folder => KeeperFolderPath(folder.Text("folder"), folder.Text("shared_folder")));
                import.Append(record.Text("$type"), record.Text("title"), record.Text("login"), record.Text("password"),
                    record.Text("login_url"), record.Text("notes"), fields, folders);
            }
        }
        catch (JsonException) { throw new VaultInputException(); }
        return import.Finish();
    }

    private static IEnumerable<JsonElement> KeeperValues(JsonElement value) => value.ValueKind == JsonValueKind.Array
        ? value.EnumerateArray() : [value];

    private static string? KeeperReference(JsonElement record, string kind)
    {
        if (record.Field("custom_fields") is not { ValueKind: JsonValueKind.Object } fields) return null;
        var path = "$" + kind;
        foreach (var field in fields.EnumerateObject())
        {
            var key = NormalizeKeeperKey(field.Name);
            if (key != path && !key.StartsWith(path + ":", StringComparison.Ordinal)) continue;
            foreach (var value in KeeperValues(field.Value))
            {
                if (kind == "address" && value.ValueKind == JsonValueKind.Object)
                {
                    var parts = new[] { "street1", "street2", "city", "state", "zip", "country" }
                        .Select(part => value.Text(part)).Where(part => !string.IsNullOrWhiteSpace(part));
                    var address = string.Join(", ", parts);
                    if (address.Length != 0) return address;
                }
                else if (value.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null))
                    return value.ValueKind == JsonValueKind.String ? value.GetString() : value.GetRawText();
            }
        }
        return null;
    }

    private static string NormalizeKeeperKey(string key)
    {
        if (!key.StartsWith('$')) return key;
        var separator = key.LastIndexOf(':');
        return separator > 0 && separator < key.Length - 1 && !key.AsSpan(separator + 1).ContainsAnyExceptInRange('0', '9')
            ? key[..separator].TrimEnd(':') : key;
    }

    private static string KeeperFolderPath(string? folder, string? shared)
    {
        var child = Normalize(folder);
        var parent = Normalize(shared);
        if (parent.Length == 0) return child;
        if (child.Length == 0 || child == parent) return parent;
        return child.StartsWith(parent + "/", StringComparison.Ordinal) ? child : $"{parent}/{child}";

        static string Normalize(string? path)
        {
            if (path is null) return "";
            var pieces = new List<string>();
            var part = new StringBuilder();
            void FinishPiece()
            {
                var value = part.ToString().Trim();
                if (value.Length > 0) pieces.Add(value);
                part.Clear();
            }

            for (var i = 0; i < path.Length; i++)
            {
                var character = path[i];
                if (character == '\\')
                {
                    if (i + 1 == path.Length || path[i + 1] != '\\') FinishPiece();
                    else { part.Append('-'); i++; }
                }
                else part.Append(character == '/' ? '-' : character);
            }
            FinishPiece();
            return string.Join('/', pieces);
        }
    }

    private sealed class KeeperImport
    {
        private readonly JsonArray _items = new();
        private readonly JsonArray _folders = new();
        private readonly Dictionary<string, Guid> _folderIds = new(StringComparer.Ordinal);

        internal Guid? EnsureFolder(string name)
        {
            if (name.Length == 0) return null;
            if (_folderIds.TryGetValue(name, out var id)) return id;
            if (_folderIds.Count >= 2000 || Encoding.UTF8.GetByteCount(name) > MaxFolderNameLength)
                throw new VaultInputException();
            id = Guid.NewGuid();
            _folderIds.Add(name, id);
            _folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = name });
            return id;
        }

        internal void Append(string? kind, string? title, string? username, string? password, string? url, string? notes,
            KeeperFields fields, IEnumerable<string> folders)
        {
            var paths = folders.Where(path => path.Length != 0).Distinct(StringComparer.Ordinal).Take(2001).ToArray();
            if (paths.Length > 2000) throw new VaultInputException();
            foreach (var path in paths.Skip(1)) fields.Add("Keeper folder", path);
            var folderId = EnsureFolder(paths.FirstOrDefault() ?? "");
            var login = new JsonObject
            {
                ["username"] = Present(username) ?? fields.Take("$login"),
                ["password"] = Present(password) ?? fields.Take("$password"),
                ["totp"] = fields.Take("$oneTimeCode", "TFC:Keeper"),
            };
            var urls = new List<string>();
            if (Present(url) is { } primary) urls.Add(primary);
            while (fields.TakeType("$url") is { } next) urls.Add(next);
            var uniqueUrls = urls.Where(value => !string.IsNullOrWhiteSpace(value)).Select(value => value.Trim())
                .Distinct(StringComparer.Ordinal).ToArray();
            if (uniqueUrls.Length > 100) throw new VaultInputException();
            var hasLogin = uniqueUrls.Length != 0 || login.Any(field => field.Value is not null);
            if (!hasLogin && string.IsNullOrWhiteSpace(title) && string.IsNullOrWhiteSpace(notes) && fields.Count == 0)
                throw new VaultInputException();
            var type = kind switch
            {
                "bankCard" => 3, "ssnCard" or "identity" or "contact" or "address" => 4, "sshKeys" => 5,
                "bankAccount" => 6, "driverLicense" => 7, "passport" => 8,
                "secureNote" or "note" => 2, _ => hasLogin ? 1 : 2,
            };

            JsonObject? content = type switch
            {
                1 => login, 2 => new JsonObject { ["type"] = 0 }, 3 => KeeperCard(fields),
                4 => KeeperIdentity(fields), 5 => KeeperSshKey(fields, login["password"]?.GetValue<string>()),
                6 => KeeperBank(fields), 7 or 8 => KeeperDocument(fields, passport: type == 8), _ => null,
            };
            if (content is null)
            {
                content = new JsonObject { ["type"] = 0 };
                type = 2;
            }
            if (uniqueUrls.Length > 0)
                login["uris"] = new JsonArray(uniqueUrls.Select(value => (JsonNode?)new JsonObject { ["uri"] = value }).ToArray());
            if (type == 6 && hasLogin)
                AddItem(1, login, customFields: null);
            else if (type != 1)
            {
                fields.Add("Username", login["username"]?.GetValue<string>());
                fields.Add("Password", login["password"]?.GetValue<string>(), hidden: true);
                fields.Add("TOTP", login["totp"]?.GetValue<string>(), hidden: true);
                foreach (var uri in uniqueUrls) fields.Add("URL", uri);
            }

            if (type is 1 or 2 && kind is { Length: > 0 } && kind is not ("login" or "note" or "secureNote"))
                fields.Add("Keeper record type", kind);
            AddItem(type, content, fields.Count == 0 ? null : fields.ToCustomFields());

            void AddItem(int itemType, JsonObject data, JsonArray? customFields)
            {
                if (_items.Count >= 10000) throw new VaultInputException();
                var item = new JsonObject
                {
                    ["type"] = itemType, ["name"] = string.IsNullOrWhiteSpace(title) ? "--" : title, ["notes"] = Present(notes),
                    [TypeNames[itemType - 1]] = data, ["folderId"] = folderId,
                };
                if (customFields is not null) item["fields"] = customFields;
                _items.Add((JsonNode)item);
            }
        }

        internal JsonObject Finish() => _items.Count == 0 ? throw new VaultInputException()
            : new JsonObject { ["folders"] = _folders, ["items"] = _items };

        private static string? Present(string? value) => value?.Length > 0 ? value : null;
    }

    private static JsonObject KeeperCard(KeeperFields fields)
    {
        var number = fields.Take("$paymentCard/cardNumber");
        var card = new JsonObject
        {
            ["cardholderName"] = fields.Take("$text:cardholderName"), ["number"] = number,
            ["code"] = fields.Take("$paymentCard/cardSecurityCode"), ["brand"] = InferImportedCardBrand(number),
        };
        if (fields.Take("$paymentCard/cardExpirationDate") is { } expires)
        {
            var parts = expires.Split('/');
            if (parts.Length == 2 && int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var month)
                && month is >= 1 and <= 12 && parts[1].Length is 2 or 4 && parts[1].All(char.IsAsciiDigit))
            {
                card["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
                card["expYear"] = parts[1].Length == 2 ? "20" + parts[1] : parts[1];
            }
            else fields.Add("Card expiration", expires);
        }
        return card;
    }

    private static JsonObject KeeperIdentity(KeeperFields fields)
    {
        var identity = new JsonObject
        {
            ["ssn"] = fields.Take("$accountNumber:identityNumber"), ["email"] = fields.TakeType("$email"),
            ["address1"] = fields.Take("$address/street1"), ["address2"] = fields.Take("$address/street2"),
            ["city"] = fields.Take("$address/city"), ["state"] = fields.Take("$address/state"),
            ["postalCode"] = fields.Take("$address/zip"), ["country"] = fields.Take("$address/country"),
        };
        KeeperName(identity, fields, passport: false);
        return identity;
    }

    private static JsonObject? KeeperSshKey(KeeperFields fields, string? passphrase)
    {
        if (fields.Take("$keyPair/privateKey") is not { } source) return null;
        try
        {
            var key = VaultSshKey.Import(source, passphrase);
            _ = fields.Take("$keyPair/publicKey");
            return new JsonObject { ["privateKey"] = key.PrivateKey, ["publicKey"] = key.PublicKey, ["keyFingerprint"] = key.Fingerprint };
        }
        catch (SshKeyImportException)
        {
            fields.Add("Private key", source, hidden: true);
            return null;
        }
    }

    private static JsonObject KeeperBank(KeeperFields fields)
    {
        var type = fields.Take("$bankAccount/accountType");
        var number = fields.Take("$bankAccount/accountNumber");
        var routing = fields.Take("$bankAccount/routingNumber");
        if (fields.Take("Bank Account") is { } csv)
        {
            var parts = csv.Split(" | ", StringSplitOptions.None);
            if (parts.Length == 3) (type, number, routing) = (parts[0], parts[1], parts[2]);
            else fields.Add("Bank account", csv, hidden: true);
        }
        var names = new[] { fields.Take("$name/first"), fields.Take("$name/middle"), fields.Take("$name/last") };
        var owner = fields.Take("Name") ?? string.Join(' ', names.OfType<string>());
        var normalized = type is null ? null : NormalizeImportedBankType(type, fallback: "");
        if (normalized == "") fields.Add("Account type", type);
        return new JsonObject
        {
            ["nameOnAccount"] = owner, ["accountType"] = normalized, ["accountNumber"] = number,
            ["routingNumber"] = routing, ["bankName"] = fields.Take("$text:bankName", "Bank Name"),
        };
    }

    private static JsonObject KeeperDocument(KeeperFields fields, bool passport)
    {
        var document = new JsonObject
        {
            [passport ? "passportNumber" : "licenseNumber"] = passport
                ? fields.Take("$accountNumber:passportNumber", "Passport Number")
                : fields.Take("$accountNumber:dlNumber", "Driver's License Number"),
            ["dateOfBirth"] = KeeperDate(fields, "Date of Birth", "$birthDate"),
            ["expirationDate"] = KeeperDate(fields, "Date", "$expirationDate"),
            ["issueDate"] = KeeperDate(fields, "Date Issued", "$date:dateIssued"),
        };
        KeeperName(document, fields, passport);
        return document;
    }

    private static void KeeperName(JsonObject item, KeeperFields fields, bool passport) =>
        AddImportedNameParts(item, fields.Take("Name"),
            fields.Take("$name/first"), fields.Take("$name/middle"), fields.Take("$name/last"), passport);

    private static string? KeeperDate(KeeperFields fields, string csvName, string jsonName)
    {
        var unix = fields.Take(jsonName);
        if ((unix ?? fields.Take(csvName)) is not { } date) return null;
        if (unix is not null && long.TryParse(unix, NumberStyles.Integer, CultureInfo.InvariantCulture, out var milliseconds)
            && milliseconds is >= -62135596800000 and <= 253402300799999)
            return DateTimeOffset.FromUnixTimeMilliseconds(milliseconds).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (DateOnly.TryParseExact(date, ["M/d/yyyy", "yyyy-MM-dd"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
            return parsed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        fields.Add(csvName, date, hidden: true);
        return null;
    }

    private sealed class KeeperFields
    {
        private sealed record Entry(string Key, string Value, bool Hidden);
        private static readonly string[] SecretMarkers = ["password", "passphrase", "secret", "token", "recovery", "pin", "totp",
            "onetimecode", "private", "answer", "securitycode", "cardnumber", "accountnumber", "routingnumber", "key", "backup code"];
        private readonly List<Entry> _fields = [];
        internal int Count => _fields.Count;
        internal bool Has(string key) => _fields.Any(field => field.Key.Equals(key, StringComparison.OrdinalIgnoreCase));

        internal void Add(string? key, string? value, bool hidden = false)
        {
            if (string.IsNullOrEmpty(value)) return;
            if (_fields.Count >= 1000) throw new VaultInputException();
            var name = string.IsNullOrWhiteSpace(key) ? "Field" : key.Trim();
            _fields.Add(new(name, value, hidden || SecretField(name)));
        }

        internal string? Take(params string[] keys) => TakeMatching(name => keys.Contains(name, StringComparer.OrdinalIgnoreCase));

        internal string? TakeType(string type) => TakeMatching(name => name.Equals(type, StringComparison.OrdinalIgnoreCase)
            || name.StartsWith(type + ":", StringComparison.OrdinalIgnoreCase));

        private string? TakeMatching(Predicate<string> match)
        {
            var index = _fields.FindIndex(field => match(field.Key));
            if (index < 0) return null;
            var field = _fields[index];
            _fields.RemoveAt(index);
            return field.Value;
        }

        internal void AddJsonFields(JsonElement custom, CancellationToken cancellation)
        {
            var objects = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var field in custom.EnumerateObject())
            {
                var key = NormalizeKeeperKey(field.Name);
                foreach (var value in KeeperValues(field.Value))
                {
                    var path = key;
                    // Keep complete card, account and identity groups together. A missing
                    // property in the first group must not be filled from a different record.
                    if (value.ValueKind == JsonValueKind.Object)
                    {
                        var group = objects.GetValueOrDefault(key) + 1;
                        objects[key] = group;
                        if (group > 1) path = $"{key} [{group}]";
                    }
                    AddJson(path, value, cancellation);
                }
            }
        }

        private void AddJson(string path, JsonElement value, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            switch (value.ValueKind)
            {
                case JsonValueKind.Array:
                    foreach (var entry in value.EnumerateArray()) AddJson(path, entry, cancellation);
                    break;
                case JsonValueKind.Object:
                    foreach (var entry in value.EnumerateObject()) AddJson(path + "/" + entry.Name, entry.Value, cancellation);
                    break;
                case JsonValueKind.String:
                    Add(path, value.GetString());
                    break;
                case JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False:
                    Add(path, value.GetRawText());
                    break;
            }
        }

        internal JsonArray ToCustomFields()
        {
            var fields = new JsonArray();
            foreach (var field in _fields)
            {
                var label = field.Key switch
                {
                    "$securityQuestion/question" => "Security question",
                    "$securityQuestion/answer" => "Security question answer",
                    "$keyPair/privateKey" => "Private key",
                    "$keyPair/publicKey" => "Public key",
                    "$host/hostName" => "Hostname",
                    "$host/port" => "Port",
                    _ => field.Key.TrimStart('$'),
                };
                AddImportedField(fields, label, field.Value, field.Hidden);
            }
            return fields;
        }

        private static bool SecretField(string name) =>
            !name.EndsWith("/publicKey", StringComparison.OrdinalIgnoreCase)
            && SecretMarkers.Any(marker => name.Contains(marker, StringComparison.OrdinalIgnoreCase));
    }
}
