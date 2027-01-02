using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static readonly (string Source, string Target)[] ProtonIdentityFields =
    [
        ("email", "email"), ("phoneNumber", "phone"), ("company", "company"), ("socialSecurityNumber", "ssn"),
        ("passportNumber", "passportNumber"), ("licenseNumber", "licenseNumber"), ("organization", "address1"),
        ("streetAddress", "address2"), ("city", "city"), ("stateOrProvince", "state"), ("zipOrPostalCode", "postalCode"),
        ("countryOrRegion", "country"),
    ];

    private static readonly (string Source, string Target)[] ProtonBankFields =
    [
        ("Bank Name", "bankName"), ("Account Number", "accountNumber"), ("Routing Number", "routingNumber"),
        ("Account Type", "accountType"), ("IBAN", "iban"), ("SWIFT/BIC", "swiftCode"), ("Holder Name", "nameOnAccount"),
    ];

    private static readonly (string Source, string Target)[] ProtonLicenseFields =
    [
        ("License Number", "licenseNumber"), ("Issuing State/Country", "issuingState"),
        ("Expiry Date", "expirationDate"), ("Date of Birth", "dateOfBirth"), ("Class", "licenseClass"),
    ];

    private static readonly (string Source, string Target)[] ProtonPassportFields =
    [
        ("Passport Number", "passportNumber"), ("Country", "issuingCountry"),
        ("Expiry Date", "expirationDate"), ("Date of Birth", "dateOfBirth"), ("Issuing Authority", "issuingAuthority"),
    ];

    private static JsonObject ParseProtonPass(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var document = ReadImportArchive(data, "data.json", "Proton Pass/data.json", cancellation);
            if (document["encrypted"]?.GetValue<bool>() == true || document["vaults"] is not JsonObject vaults)
                throw new VaultInputException();

            var items = new JsonArray();
            var folders = new JsonArray();
            var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
            foreach (var (_, node) in vaults)
            {
                cancellation.ThrowIfCancellationRequested();
                if (node is not JsonObject vault || vault["items"] is not JsonArray entries)
                    throw new VaultInputException();
                var folder = ProtonText(vault, "name");
                var folderPaths = ReadProtonFolderPaths(vault, folder, cancellation);
                if (folderPaths.Count > 0 && folder is not null) AddFolderPath(folder);
                foreach (var entryNode in entries)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (entryNode is not JsonObject entry) throw new VaultInputException();
                    if (entry["state"]?.GetValue<int>() == 2) continue;
                    if (items.Count >= 10000) throw new VaultInputException();
                    var item = ConvertProtonPassItem(entry);
                    var path = ProtonText(entry, "folderId") is { } sourceFolder
                        ? folderPaths.GetValueOrDefault(sourceFolder) ?? throw new VaultInputException() : folder;
                    if (path is not null) item["folderId"] = AddFolderPath(path);
                    items.Add((JsonNode)item);
                }
                foreach (var path in folderPaths.Values) AddFolderPath(path);
            }
            return new JsonObject { ["items"] = items, ["folders"] = folders };

            Guid AddFolderPath(string path)
            {
                if (folderIds.TryGetValue(path, out var id)) return id;
                if (folders.Count >= 10000) throw new VaultInputException();
                id = Guid.NewGuid();
                folderIds.Add(path, id);
                folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = path });
                return id;
            }
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or InvalidDataException
            or NotSupportedException or JsonException or IOException)
        {
            throw new VaultInputException();
        }
    }

    private static Dictionary<string, string> ReadProtonFolderPaths(JsonObject vault, string? vaultName, CancellationToken cancellation)
    {
        var paths = new Dictionary<string, string>(StringComparer.Ordinal);
        if (vault["folders"] is null) return paths;
        if (vault["folders"] is not JsonArray folders || folders.Count > 10000) throw new VaultInputException();
        var sources = new Dictionary<string, (string Name, string? Parent)>(StringComparer.Ordinal);
        foreach (var node in folders)
        {
            if (node is not JsonObject folder || ProtonText(folder, "folderId") is not { } id
                || ProtonText(folder, "name") is not { } name
                || !sources.TryAdd(id, (name, ProtonText(folder, "parentFolderId"))))
                throw new VaultInputException();
        }
        foreach (var id in sources.Keys)
        {
            cancellation.ThrowIfCancellationRequested();
            Resolve(id, 0);
        }
        return paths;

        string Resolve(string id, int depth)
        {
            if (paths.TryGetValue(id, out var path)) return path;
            if (depth >= 32 || !sources.TryGetValue(id, out var folder)) throw new VaultInputException();
            var parent = folder.Parent is { } parentId ? Resolve(parentId, depth + 1) : vaultName;
            paths[id] = path = parent is null ? folder.Name : $"{parent}/{folder.Name}";
            return path;
        }
    }

    private static JsonObject ConvertProtonPassItem(JsonObject entry)
    {
        if (entry["data"] is not JsonObject model || model["metadata"] is not JsonObject metadata ||
            ProtonText(model, "type") is not { } kind)
            throw new VaultInputException();

        var content = model["content"] as JsonObject ?? new JsonObject();
        var fields = new JsonArray();
        var extra = ProtonExtraFields(model["extraFields"]).ToLookup(field => field.Name, StringComparer.Ordinal);
        var section = new JsonObject();
        var mapped = new HashSet<string>(StringComparer.Ordinal);
        var type = kind switch { "login" or "alias" => 1, "creditCard" => 3, "identity" => 4, "sshKey" => 5, _ => 2 };

        switch (kind)
        {
            case "login":
                var username = ProtonText(content, "itemUsername") ?? ProtonText(content, "username");
                var email = ProtonText(content, "itemEmail");
                section["username"] = username ?? email;
                section["password"] = ProtonText(content, "password", allowWhitespace: true);
                section["totp"] = ProtonText(content, "totpUri");
                section["uris"] = ReadProtonWebsites(content, fields);
                if (username is not null && email != username) AddImportedField(fields, "email", email);
                break;
            case "alias":
                section["username"] = ProtonText(entry, "aliasEmail");
                break;
            case "creditCard":
                section["cardholderName"] = ProtonText(content, "cardholderName");
                var number = ProtonText(content, "number");
                section["number"] = number;
                section["code"] = ProtonText(content, "verificationNumber");
                section["brand"] = InferImportedCardBrand(number);
                if (ProtonText(content, "expirationDate") is { } expiry)
                {
                    if (expiry.Length == 7 && expiry[4] == '-' && expiry[..4].All(char.IsAsciiDigit) &&
                        int.TryParse(expiry.AsSpan(5), NumberStyles.None, CultureInfo.InvariantCulture, out var month) && month is >= 1 and <= 12)
                    {
                        section["expYear"] = expiry[..4];
                        section["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
                    }
                    else AddImportedField(fields, "Expiration date", expiry);
                }
                AddImportedField(fields, "PIN", ProtonText(content, "pin"), hidden: true);
                break;
            case "identity":
                foreach (var (source, target) in ProtonIdentityFields)
                {
                    section[target] = ProtonText(content, source);
                    mapped.Add(source);
                }
                AddImportedNameParts(section, ProtonText(content, "fullName"), ProtonText(content, "firstName"),
                    ProtonText(content, "middleName"), ProtonText(content, "lastName"));
                var address = string.Join(' ', new[] { ProtonText(content, "floor"), ProtonText(content, "county") }
                    .OfType<string>());
                if (address.Length != 0) section["address3"] = address;
                mapped.UnionWith(["fullName", "firstName", "middleName", "lastName", "floor", "county",
                    "extraPersonalDetails", "extraAddressDetails", "extraContactDetails", "extraWorkDetails", "extraSections", "sections"]);
                AddUnknownProtonFields(content, mapped, fields, hidden: true);
                foreach (var property in new[] { "extraPersonalDetails", "extraAddressDetails", "extraContactDetails", "extraWorkDetails" })
                    foreach (var field in ProtonExtraFields(content[property]))
                        AddImportedField(fields, field.Name, field.Value, field.Hidden);
                AddProtonSections(content["extraSections"], fields);
                mapped.Clear();
                break;
            case "sshKey":
                section["privateKey"] = ProtonText(content, "privateKey") ?? "";
                section["publicKey"] = ProtonText(content, "publicKey") ?? "";
                section["keyFingerprint"] = ProtonText(content, "fingerprint") ?? "";
                break;
            case "wifi":
                AddImportedField(fields, "SSID", ProtonText(content, "ssid"));
                AddImportedField(fields, "Password", ProtonText(content, "password", allowWhitespace: true), hidden: true);
                var security = content["security"]?.ToString();
                AddImportedField(fields, "Security", security switch { "1" => "WPA", "2" => "WPA2", "3" => "WPA3", "4" => "WEP", _ => security });
                break;
            case "custom":
                var fieldMap = extra.Contains("Bank Name") && extra.Contains("Account Number") ? ProtonBankFields
                    : extra.Contains("Passport Number") ? ProtonPassportFields
                    : extra.Contains("License Number") ? ProtonLicenseFields : null;
                if (fieldMap is not null)
                {
                    type = fieldMap == ProtonBankFields ? 6 : fieldMap == ProtonLicenseFields ? 7 : 8;
                    foreach (var (source, target) in fieldMap)
                    {
                        var value = extra[source].FirstOrDefault().Value;
                        if (value is null) continue;
                        if (target is "dateOfBirth" or "expirationDate" && !IsValidItemDate(value)) continue;
                        section[target] = target == "accountType" ? NormalizeImportedBankType(value) : value;
                        mapped.Add(source);
                    }
                    if (type is 7 or 8 && extra["Full Name"].FirstOrDefault().Value is { } fullName)
                    {
                        AddImportedNameParts(section, fullName, passport: type == 8);
                        mapped.Add("Full Name");
                    }
                }
                break;
            case "note":
                if (ProtonText(content, "text", allowWhitespace: true) is { } note)
                    AddImportedField(fields, "Content", note, hidden: true);
                break;
            default:
                AddUnknownProtonFields(content, new HashSet<string>(["sections"], StringComparer.Ordinal), fields, hidden: true);
                break;
        }

        foreach (var group in extra)
            foreach (var field in mapped.Contains(group.Key) ? group.Skip(1) : group)
                AddImportedField(fields, field.Name, field.Value, field.Hidden);
        AddProtonSections(content["sections"], fields);
        if (type == 2) section["type"] = 0;
        return new JsonObject
        {
            ["name"] = ProtonText(metadata, "name") ?? "--", ["notes"] = ProtonText(metadata, "note", allowWhitespace: true),
            ["type"] = type, ["favorite"] = entry["pinned"]?.GetValue<bool>() == true,
            [TypeNames[type - 1]] = section, ["fields"] = fields,
        };
    }

    private static JsonArray ReadProtonWebsites(JsonObject content, JsonArray fields)
    {
        if (content["autofillUrls"] is not JsonArray { Count: > 0 } websites)
        {
            return new JsonArray((content["urls"] as JsonArray ?? new JsonArray()).Select(site => site?.GetValue<string>())
                .Where(site => !string.IsNullOrWhiteSpace(site))
                .Select(site => (JsonNode)new JsonObject { ["uri"] = site }).ToArray());
        }
        var result = new JsonArray();
        foreach (var node in websites)
        {
            if (node is not JsonObject site || ProtonText(site, "url") is not { } url) throw new VaultInputException();
            var mode = site["mode"]?.ToString() ?? "0";
            int? match = mode switch
            {
                "0" or "Default" => null,
                "1" or "Exact" => 3,
                "2" or "Never" => 5,
                "3" or "StartWith" => 2,
                "5" or "RegularExpression" => 4,
                _ => 5,
            };
            if (mode is not ("0" or "Default" or "1" or "Exact" or "2" or "Never" or "3" or "StartWith" or "5" or "RegularExpression"))
                AddImportedField(fields, "Proton Pass URL match mode", $"{mode}: {url}", hidden: true);
            result.Add((JsonNode)new JsonObject { ["uri"] = url, ["match"] = match });
        }
        return result;
    }

    private static string? ProtonText(JsonObject value, string property, bool allowWhitespace = false) =>
        value[property] is JsonValue field && field.TryGetValue<string>(out var text)
        && (allowWhitespace ? text.Length > 0 : !string.IsNullOrWhiteSpace(text)) ? text : null;

    private static IEnumerable<(string Name, string? Value, bool Hidden)> ProtonExtraFields(JsonNode? node)
    {
        if (node is null) yield break;
        if (node is not JsonArray fields) throw new VaultInputException();
        foreach (var field in fields)
        {
            if (field is not JsonObject entry || ProtonText(entry, "fieldName") is not { } name || entry["data"] is not JsonObject data)
                throw new VaultInputException();
            var kind = ProtonText(entry, "type");
            var key = kind switch { "totp" => "totpUri", "timestamp" => "timestamp", _ => "content" };
            string? value = ProtonText(data, key, allowWhitespace: true);
            if (value is null && kind is not ("text" or "hidden" or "totp" or "timestamp")) value = data.ToJsonString();
            yield return (name, value, kind is not ("text" or "timestamp"));
        }
    }

    private static void AddProtonSections(JsonNode? node, JsonArray fields)
    {
        if (node is null) return;
        if (node is not JsonArray sections) throw new VaultInputException();
        foreach (var section in sections)
        {
            if (section is not JsonObject entry) throw new VaultInputException();
            foreach (var field in ProtonExtraFields(entry["sectionFields"]))
                AddImportedField(fields, field.Name, field.Value, field.Hidden);
        }
    }

    private static void AddUnknownProtonFields(JsonObject content, HashSet<string> mapped, JsonArray fields, bool hidden)
    {
        foreach (var (key, value) in content)
            if (!mapped.Contains(key) && value is not null)
                AddImportedField(fields, key, value is JsonValue scalar && scalar.TryGetValue<string>(out var text)
                    ? text : value.ToJsonString(), hidden);
    }
}
