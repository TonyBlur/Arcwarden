using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static string? RoboFormFolder(string? path) => path is null ? null :
        string.Join('/', path.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    private static JsonObject ImportRoboFormRecord(Func<string, string?> read, ReadOnlySpan<string> additionalFields)
    {
        string? Nonblank(string field) => read(field) is { } value && !string.IsNullOrWhiteSpace(value) ? value : null;

        var url = Nonblank("url")?.Trim();
        if (url is not null && !url.Contains("://", StringComparison.Ordinal) && url.Contains('.')) url = "http://" + url;
        var username = Nonblank("login");
        var password = Nonblank("pwd") ?? Nonblank("password");
        var legacy = Nonblank("rf_fields");
        var firstField = legacy ?? Nonblank("rffieldsv2");
        var fields = new JsonArray();
        var userCount = 0;
        var passwordCount = 0;
        string? totp = null;
        if (firstField is not null)
        {
            AddField(firstField);
            foreach (var value in additionalFields)
                if (!string.IsNullOrWhiteSpace(value)) AddField(value);
        }
        else if (additionalFields.Length > 0)
        {
            throw new VaultInputException();
        }

        var login = url is not null || username is not null || password is not null || totp is not null;
        return new JsonObject
        {
            ["type"] = login ? 1 : 2,
            ["name"] = Nonblank("name") ?? "--",
            ["notes"] = Nonblank("note"),
            ["fields"] = fields,
            [login ? "login" : "secureNote"] = login ? new JsonObject
            {
                ["username"] = username,
                ["password"] = password,
                ["totp"] = totp,
                ["uris"] = url is null ? null : new JsonArray(new JsonObject { ["uri"] = url }),
            } : new JsonObject { ["type"] = 0 },
        };

        void AddField(string field)
        {
            if (legacy is not null)
            {
                var parts = field.Split(':', 4);
                if (parts.Length == 4 && parts[2] == "rck")
                {
                    AddImportedField(fields, FieldName(parts[0]), parts[1]);
                    return;
                }
                if (parts.Length < 3) throw new VaultInputException();
                var value = parts.Length == 4 ? $"{parts[2]}:{parts[3]}" : parts[2];
                AddImportedField(fields, FieldName(parts[0]), value, hidden: parts[0] == "Password$" || parts[1] == "pwd");
                return;
            }

            // The CSV cell contains four metadata columns followed by the value.
            var columns = field.Split(',', 5);
            if (columns.Length != 5) throw new VaultInputException();
            var label = columns[0];
            var content = columns[4];
            if (string.IsNullOrWhiteSpace(content)) return;
            if (label == "TOTP KEY$" && totp is null)
            {
                totp = content;
                return;
            }
            if (label == "User ID$" && content == username || label == "Password$" && content == password) return;

            var name = label switch
            {
                "User ID$" => $"Alternate User ID {++userCount}",
                "Password$" => $"Alternate Password {++passwordCount}",
                _ => FieldName(label),
            };
            AddImportedField(fields, name, content, hidden: columns[3] == "pwd" || label is "Password$" or "TOTP KEY$");
        }

        static string FieldName(string label) => string.IsNullOrWhiteSpace(label) || label == "-no-name-" ? "Field" : label;
    }
}
