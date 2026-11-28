using System.Globalization;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParsePasswordSafeXml(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var root = ReadImportXml(data, LoadOptions.PreserveWhitespace).Root;
            if (root?.Name != "passwordsafe") throw new VaultInputException();
            var delimiter = (string?)root.Attribute("delimiter");
            var folders = new JsonArray();
            var items = new JsonArray();
            var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);

            Guid? AddFolder(string? group)
            {
                if (string.IsNullOrWhiteSpace(group)) return null;
                var path = group.Replace('.', '/');
                if (!folderIds.TryGetValue(path, out var id))
                {
                    if (folders.Count >= 10000) throw new VaultInputException();
                    folderIds.Add(path, id = Guid.NewGuid());
                    folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = path });
                }
                return id;
            }

            foreach (var group in root.Element("EmptyGroups")?.Elements("EGName") ?? [])
            {
                cancellation.ThrowIfCancellationRequested();
                AddFolder(group.Value);
            }
            foreach (var entry in root.Elements("entry"))
            {
                cancellation.ThrowIfCancellationRequested();
                if (items.Count >= 10000) throw new VaultInputException();
                var item = ReadPasswordSafeEntry(entry, delimiter);
                item["folderId"] = AddFolder((string?)entry.Element("group"));
                items.Add((JsonNode)item);
            }
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = folders };
        }
        catch (Exception error) when (error is XmlException or ArgumentException)
        {
            throw new VaultInputException();
        }
    }

    private static JsonObject ReadPasswordSafeEntry(XElement entry, string? delimiter)
    {
        var elements = entry.Elements().ToDictionary(field => field.Name);
        string? Read(string name) => elements.TryGetValue(name, out var value) ? value.Value : null;
        var password = Read("password") ?? throw new VaultInputException();
        var title = Read("title") ?? throw new VaultInputException();
        if (string.IsNullOrWhiteSpace(title)) title = "Password Safe entry";
        var notes = Read("notes");
        if (delimiter is { Length: 1 }) notes = notes?.Replace(delimiter, "\n", StringComparison.Ordinal);
        var username = Read("username");
        var url = Read("url");
        var fields = new JsonArray();

        AddImportedField(fields, "Email", Read("email"));
        // Imported automation and commands are stored as text only.
        AddImportedField(fields, "Auto-type", Read("autotype"), hidden: true);
        AddImportedField(fields, "Run command", Read("runcommand"), hidden: true);
        foreach (var field in entry.Element("custom_fields")?.Elements("custom_field") ?? [])
        {
            if ((string?)field.Element("name") is not { Length: > 0 } name
                || (string?)field.Element("value") is not { } value) throw new VaultInputException();
            AddImportedField(fields, name, value, hidden: field.Element("sensitive")?.Value.Trim() == "1");
        }

        var secret = Read("twofactorkey");
        var totp = PasswordSafeTotp(secret, Read("totpconfig"), Read("totptimestep"), Read("totplength"), Read("totpstarttime"));
        if (totp is null && !string.IsNullOrWhiteSpace(secret))
        {
            AddImportedField(fields, "TOTP key", secret, hidden: true);
            AddImportedField(fields, "TOTP configuration", Read("totpconfig"));
            AddImportedField(fields, "TOTP period", Read("totptimestep"));
            AddImportedField(fields, "TOTP digits", Read("totplength"));
            AddImportedField(fields, "TOTP start time", Read("totpstarttime"));
        }
        var history = new List<(string Password, DateTimeOffset Date)>();
        foreach (var record in entry.Element("pwhistory")?.Element("history_entries")?.Elements("history_entry") ?? [])
        {
            if ((string?)record.Element("oldpassword") is not { Length: > 0 } previous || previous == password) continue;
            var legacy = record.Element("changed");
            var when = (string?)record.Element("changedx") ??
                (legacy is null ? null : $"{(string?)legacy.Element("date")}T{(string?)legacy.Element("time")}");
            if (DateTimeOffset.TryParse(when, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
                history.Add((previous, date));
            else
                AddImportedField(fields, "Previous password", previous, hidden: true);
        }

        var isLogin = !string.IsNullOrEmpty(password) || !string.IsNullOrEmpty(username) || !string.IsNullOrWhiteSpace(url)
            || !string.IsNullOrWhiteSpace(secret) || history.Count != 0;
        var item = new JsonObject { ["name"] = title, ["type"] = isLogin ? 1 : 2, ["notes"] = notes, ["fields"] = fields };
        if (history.Count != 0)
            item["passwordHistory"] = new JsonArray(history.OrderByDescending(old => old.Date).DistinctBy(old => old.Password).Take(5)
                .Select(old => (JsonNode)new JsonObject { ["password"] = old.Password, ["lastUsedDate"] = old.Date.ToUniversalTime().ToString("O") })
                .ToArray());
        if (isLogin)
            item["login"] = new JsonObject
            {
                ["username"] = username,
                ["password"] = password,
                ["totp"] = totp,
                ["uris"] = string.IsNullOrWhiteSpace(url) ? null : new JsonArray(new JsonObject { ["uri"] = url }),
            };
        else
            item["secureNote"] = new JsonObject { ["type"] = 0 };
        return item;
    }

    private static string? PasswordSafeTotp(string? secret, string? config, string? step, string? length, string? start)
    {
        if (string.IsNullOrWhiteSpace(secret) || secret.Length > 1024
            || !ReadSetting(config, 0, 0, 0, out _)
            || !ReadSetting(step, 30, 1, byte.MaxValue, out var period)
            || !ReadSetting(length, 6, 5, 10, out var digits)
            || !string.IsNullOrWhiteSpace(start)
                && (!DateTimeOffset.TryParse(start, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var epoch)
                    || epoch != DateTimeOffset.UnixEpoch))
            return null;
        var normalized = string.Concat(secret.Where(character => !char.IsWhiteSpace(character) && character != '=')).ToUpperInvariant();
        if (normalized.Length < 2 || !normalized.All(character => character is >= 'A' and <= 'Z' or >= '2' and <= '7'))
            return null;
        var totp = period == 30 && digits == 6 ? normalized :
            FormattableString.Invariant($"otpauth://totp/Password%20Safe?secret={normalized}&period={period}&digits={digits}&algorithm=SHA1");
        return Totp.Generate(totp, DateTimeOffset.UnixEpoch) is null ? null : totp;

        static bool ReadSetting(string? text, int fallback, int min, int max, out int value)
        {
            value = fallback;
            return string.IsNullOrWhiteSpace(text)
                || int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= min && value <= max;
        }
    }
}
