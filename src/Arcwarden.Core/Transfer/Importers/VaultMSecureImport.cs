using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.VisualBasic.FileIO;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private sealed record MSecureField(string Label, string Value, int? Type);

    private static readonly HashSet<string> MSecureLegacyTemplates = new(StringComparer.OrdinalIgnoreCase)
    {
        "Bank Account", "Calling Card", "Combination", "Credit Card", "Drivers License", "Driver's License",
        "Email Account", "Frequent Flyer", "Identity", "Insurance Information", "Login", "Membership",
        "Outdoor License", "Passport", "Prescription", "Registration Code", "Reward Program", "Secure Note",
        "Software License", "Vehicle Information", "Voice Mail", "Web Logins", "Wireless Network", "Wi-Fi",
    };

    private static JsonObject ParseMSecureCsv(TextFieldParser csv, CancellationToken cancellation)
    {
        var row = csv.ReadFields() ?? throw new VaultInputException();
        var versionSix = row.Length == 1 && row[0].Trim().Equals("mSecure6 CSV export file", StringComparison.OrdinalIgnoreCase);
        if (versionSix) row = csv.ReadFields() ?? throw new VaultInputException();
        var titleFirst = versionSix || MSecureIdSuffix(row[0]) >= 0
            || row.Skip(4).Count(cell => ReadMSecureField(cell) is not null) >= 2;
        // Without a marker, require a recognized legacy template to distinguish unrelated CSV files.
        if (!titleFirst && (row.Length < 4 || !MSecureLegacyTemplates.Contains(row[1].Trim())))
            throw new VaultInputException();
        var folders = new JsonArray();
        var items = new JsonArray();
        var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);

        while (row is not null)
        {
            cancellation.ThrowIfCancellationRequested();
            if (row.Length is < 4 or > 1000 || items.Count >= 10000 || string.IsNullOrWhiteSpace(row[1]))
                throw new VaultInputException();
            var template = row[1].Trim();
            var title = row[titleFirst ? 0 : 2];
            if (titleFirst && MSecureIdSuffix(title) is >= 0 and var suffix) title = title[..suffix];
            if (string.IsNullOrWhiteSpace(title)) throw new VaultInputException();

            var group = row[titleFirst ? 2 : 0].Trim();
            var tags = versionSix || titleFirst && group.Contains(',');
            var notes = titleFirst && !versionSix ? row[3].Replace("\\n", "\n", StringComparison.Ordinal) : row[3];
            var item = ImportMSecureItem(title, template, notes, row.AsSpan(4), titleFirst, versionSix, tags ? group : null);
            if (!tags && group.Length > 0 && !group.Equals("Unassigned", StringComparison.OrdinalIgnoreCase))
            {
                if (!folderIds.TryGetValue(group, out var id))
                {
                    folderIds.Add(group, id = Guid.NewGuid());
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = group });
                }
                item["folderId"] = id;
            }
            items.Add((JsonNode)item);
            row = csv.EndOfData ? null : csv.ReadFields() ?? throw new VaultInputException();
        }

        return new JsonObject { ["items"] = items, ["folders"] = folders };
    }

    private static int MSecureIdSuffix(string title)
    {
        var separator = title.LastIndexOf('|');
        if (separator < 0) return -1;
        var id = title.AsSpan(separator + 1);
        return ulong.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out _) || Guid.TryParse(id, out _)
            ? separator : -1;
    }

    private static MSecureField? ReadMSecureField(string cell)
    {
        var first = cell.IndexOf('|');
        if (first < 1) return null;
        var second = cell.IndexOf('|', first + 1);
        return second > first + 1 && int.TryParse(cell.AsSpan(first + 1, second - first - 1), NumberStyles.None,
            CultureInfo.InvariantCulture, out var kind)
            ? new(cell[..first].Trim(), cell[(second + 1)..], kind) : null;
    }

    private static JsonObject ImportMSecureItem(string title, string template, string notes,
        ReadOnlySpan<string> cells, bool titleFirst, bool versionSix, string? tags)
    {
        var login = template.Equals("Login", StringComparison.OrdinalIgnoreCase)
            || template.Equals("Web Logins", StringComparison.OrdinalIgnoreCase);
        var card = template.Equals("Credit Card", StringComparison.OrdinalIgnoreCase);
        var defaultLabels = versionSix ? []
            : login ? new[] { "Website", "Username", "Password", "App Name", "Login URL" }
            : card ? MSecureCardLabels(cells, titleFirst) : [];
        var fields = new List<MSecureField>(cells.Length);
        for (var i = 0; i < cells.Length; i++)
        {
            var cell = cells[i];
            if (cell.Length == 0) continue;
            var fallback = i < defaultLabels.Length ? defaultLabels[i] : $"mSecure field {i + 1}";
            var field = (titleFirst ? ReadMSecureField(cell) : null) ?? new(fallback, cell, null);
            if (field.Value.Length != 0) fields.Add(field);
        }

        var item = new JsonObject { ["name"] = title, ["notes"] = notes };
        var custom = new JsonArray();
        AddImportedField(custom, "mSecure tags", tags);
        string? Take(Func<MSecureField, bool> matches)
        {
            var index = fields.FindIndex(field => matches(field));
            if (index < 0) return null;
            var value = fields[index].Value;
            fields.RemoveAt(index);
            return value;
        }
        string? Named(params string[] names) => Take(field => names.Contains(field.Label, StringComparer.OrdinalIgnoreCase));

        if (login)
        {
            var totp = Named("TOTP", "OTP", "One-Time Password", "Two-Factor Secret");
            var user = Named("Username", "User Name") ?? Take(field => field.Type == 7);
            var password = Named("Password") ?? (fields.Count(field => field.Type == 8) == 1
                ? Take(field => field.Type == 8) : null);
            if (totp is not null && !Totp.CanImportSecret(totp))
            {
                AddImportedField(custom, "TOTP", totp, hidden: true);
                totp = null;
            }
            var uris = new JsonArray();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var field in fields.ToArray())
            {
                if (field.Type != 2 && !(field.Type is null or 0
                    && (field.Label.Equals("Website", StringComparison.OrdinalIgnoreCase)
                        || field.Label.Equals("Login URL", StringComparison.OrdinalIgnoreCase)
                        || field.Label.Equals("URL", StringComparison.OrdinalIgnoreCase))))
                    continue;
                if (string.IsNullOrWhiteSpace(field.Value)) continue;
                if (seen.Add(field.Value.Trim())) uris.Add((JsonNode)new JsonObject { ["uri"] = field.Value.Trim() });
                fields.Remove(field);
            }
            item["type"] = 1;
            item["login"] = new JsonObject { ["username"] = user, ["password"] = password, ["totp"] = totp, ["uris"] = uris };
        }
        else if (card)
        {
            var number = Named("Card Number", "Credit Card Number", "Number");
            var expiration = Named("Expiration Date", "Expiry Date", "Expiration", "Expires");
            var details = new JsonObject
            {
                ["number"] = number,
                ["cardholderName"] = Named("Name on Card", "Cardholder Name", "Cardholder"),
                ["code"] = Named("Security Code", "CVV", "CVV2", "CVC", "CID"),
                ["brand"] = Named("Brand", "Card Type", "Card Brand", "Type") ?? InferImportedCardBrand(number),
            };
            if (expiration is not null && !TryReadImportedCardExpiration(expiration.Replace('-', '/'), details))
                AddImportedField(custom, "Expiration date", expiration);
            item["type"] = 3;
            item["card"] = details;
        }
        else
        {
            item["type"] = 2;
            item["secureNote"] = new JsonObject { ["type"] = 0 };
            if (!template.Equals("Secure Note", StringComparison.OrdinalIgnoreCase))
                AddImportedField(custom, "mSecure template", template);
        }

        // Preserve unmatched fields without showing unfamiliar or sensitive types as clear text.
        foreach (var field in fields)
            AddImportedField(custom, field.Label, field.Value, hidden: field.Type != 0);
        if (custom.Count > 0) item["fields"] = custom;
        return item;
    }

    private static string[] MSecureCardLabels(ReadOnlySpan<string> cells, bool titleFirst)
    {
        // The older mSecure guides show both a name-first and a security-code-first layout.
        // Preserve ambiguous cells as hidden custom fields rather than treating a PIN as a security code.
        if (!titleFirst && cells.Length >= 4)
        {
            if (cells[2].Any(char.IsLetter) && !cells[3].Any(char.IsLetter))
                return ["Card Number", "Expiration Date", "Name on Card", "PIN", "Issuing Bank", "Security Code"];
            var code = cells[2].Trim();
            if (code.Length is 3 or 4 && code.All(char.IsAsciiDigit) && cells[3].Any(char.IsLetter))
                return ["Card Number", "Expiration Date", "Security Code", "Name on Card", "PIN", "Issuing Bank",
                    "Phone Number", "Billing Address"];
        }
        return ["Card Number", "Expiration Date"];
    }
}
