using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseKeePassXml(byte[] data, CancellationToken cancellation)
    {
        using var input = new MemoryStream(data);
        using var reader = XmlReader.Create(input, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxTransferBytes,
        });
        return ConvertKeePassXml(XDocument.Load(reader), cancellation);
    }

    private static JsonObject ParseKeePassKdbx(byte[] data, string? password, byte[]? keyFile, CancellationToken cancellation)
    {
        try
        {
            XDocument document;
            try { document = KeePassKdbx.Read(data, password, keyFile, cancellation); }
            catch (KeePassCredentialsException) when (password is null)
            {
                // An explicitly empty password is a different key component from an omitted password.
                document = KeePassKdbx.Read(data, "", keyFile, cancellation);
            }
            return ConvertKeePassXml(document, cancellation);
        }
        catch (Exception error) when (error is XmlException or FormatException or ArgumentException or CryptographicException
            or IOException or InvalidDataException or Org.BouncyCastle.Crypto.CryptoException)
        { throw new VaultInputException(); }
    }

    private static JsonObject ConvertKeePassXml(XDocument xml, CancellationToken cancellation)
    {
        var root = xml.Root?.Element("Root") ?? throw new VaultInputException();
        if (xml.Root!.Name.LocalName != "KeePassFile") throw new VaultInputException();
        var recycle = xml.Root.Element("Meta")?.Element("RecycleBinUUID")?.Value;
        var folders = new JsonArray();
        var items = new JsonArray();
        foreach (var group in root.Elements("Group")) ParseGroup(group, "", 0);
        return new JsonObject { ["items"] = items, ["folders"] = folders };

        void ParseGroup(XElement group, string parent, int depth)
        {
            cancellation.ThrowIfCancellationRequested();
            if (depth > 32 || folders.Count >= 10000) throw new VaultInputException();
            if (!string.IsNullOrEmpty(recycle) && group.Element("UUID")?.Value == recycle) return;
            var segment = group.Element("Name")?.Value.Trim();
            var path = string.IsNullOrEmpty(segment) ? parent : parent.Length == 0 ? segment : $"{parent}/{segment}";
            var id = Guid.NewGuid();
            if (path.Length > 0)
                folders.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["name"] = path });
            foreach (var entry in group.Elements("Entry"))
            {
                cancellation.ThrowIfCancellationRequested();
                if (items.Count >= 10000) throw new VaultInputException();
                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var field in entry.Elements("String"))
                    if (field.Element("Key") is { } name && field.Element("Value") is { } value &&
                        !fields.TryAdd(name.Value, value.Value)) throw new VaultInputException();
                var title = fields.GetValueOrDefault("Title");
                if (string.IsNullOrWhiteSpace(title)) title = "KeePass entry";
                var url = fields.GetValueOrDefault("URL");
                var user = fields.GetValueOrDefault("UserName");
                var secret = fields.GetValueOrDefault("Password");
                var otp = KeePassTotp(fields, title);
                var type = new[] { url, user, secret, otp }.All(string.IsNullOrEmpty) ? 2 : 1;
                var item = new JsonObject
                {
                    ["name"] = title, ["type"] = type, ["notes"] = fields.GetValueOrDefault("Notes"),
                    ["folderId"] = path.Length > 0 ? JsonValue.Create(id.ToString()) : null,
                };
                if (type == 1)
                    item["login"] = new JsonObject
                    {
                        ["username"] = user, ["password"] = secret, ["totp"] = otp,
                        ["uris"] = string.IsNullOrEmpty(url) ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                    };
                else item["secureNote"] = new JsonObject { ["type"] = 0 };
                if (type == 1 && entry.Element("History") is { } history)
                {
                    var passwords = history.Elements("Entry").Reverse()
                        .Select(old => (Password: old.Elements("String").FirstOrDefault(field => (string?)field.Element("Key") == "Password")
                            ?.Element("Value")?.Value, Date: KeePassTimestamp((string?)old.Element("Times")?.Element("LastModificationTime"))))
                        .Where(old => !string.IsNullOrEmpty(old.Password) && old.Password != secret && old.Date is not null)
                        .OrderByDescending(old => old.Date).DistinctBy(old => old.Password).Take(5)
                        .Select(old => (JsonNode)new JsonObject { ["password"] = old.Password, ["lastUsedDate"] = old.Date!.Value.ToString("O") })
                        .ToArray();
                    if (passwords.Length != 0) item["passwordHistory"] = new JsonArray(passwords);
                }
                var custom = new JsonArray();
                foreach (var (name, value) in fields)
                    if (!KeePassStandardFields.Contains(name)
                        && !(otp is not null && name.StartsWith("TimeOtp-", StringComparison.OrdinalIgnoreCase)))
                        AddImportedField(custom, name, value, hidden: true);
                item["fields"] = custom;
                items.Add((JsonNode)item);
            }
            foreach (var child in group.Elements("Group")) ParseGroup(child, path, depth + 1);
        }
    }

    private static readonly HashSet<string> KeePassStandardFields = new(
        ["Title", "URL", "UserName", "Password", "Notes", "otp"], StringComparer.OrdinalIgnoreCase);

    private static string? KeePassTotp(Dictionary<string, string> fields, string title)
    {
        if (fields.GetValueOrDefault("otp") is { } direct && !string.IsNullOrWhiteSpace(direct)) return direct;
        string? secret = fields.GetValueOrDefault("TimeOtp-Secret-Base32");
        if (string.IsNullOrWhiteSpace(secret))
        {
            byte[]? bytes = null;
            try
            {
                if (fields.GetValueOrDefault("TimeOtp-Secret-Base64") is { Length: > 0 } base64) bytes = Convert.FromBase64String(base64);
                else if (fields.GetValueOrDefault("TimeOtp-Secret-Hex") is { Length: > 0 } hex) bytes = Convert.FromHexString(hex.Trim());
                else if (fields.GetValueOrDefault("TimeOtp-Secret") is { Length: > 0 } plain) bytes = Encoding.UTF8.GetBytes(plain);
                secret = bytes is { Length: > 0 and <= 1024 } ? Totp.EncodeBase32(bytes) : null;
            }
            catch (FormatException) { return null; }
            finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
        }
        else
        {
            secret = string.Concat(secret.Where(character => !char.IsWhiteSpace(character) && character != '=')).ToUpperInvariant();
            if (secret.Length is < 2 or > 1639 || !secret.All(character => character is >= 'A' and <= 'Z' or >= '2' and <= '7'))
                return null;
        }
        if (secret is null) return null;
        var algorithm = fields.GetValueOrDefault("TimeOtp-Algorithm")?.Trim().ToUpperInvariant() switch
        {
            null or "" or "HMAC-SHA-1" => "SHA1",
            "HMAC-SHA-256" => "SHA256",
            "HMAC-SHA-512" => "SHA512",
            _ => null,
        };
        if (algorithm is null || !ReadSetting("TimeOtp-Period", 30, 1, int.MaxValue, out var period)
            || !ReadSetting("TimeOtp-Length", 6, 5, 10, out var digits)) return null;
        return period == 30 && digits == 6 && algorithm == "SHA1" ? secret :
            FormattableString.Invariant($"otpauth://totp/{Uri.EscapeDataString(title)}?secret={secret}&period={period}&digits={digits}&algorithm={algorithm}");

        bool ReadSetting(string name, int fallback, int min, int max, out int value)
        {
            value = fallback;
            var text = fields.GetValueOrDefault(name);
            return string.IsNullOrWhiteSpace(text) ||
                int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= min && value <= max;
        }
    }

    private static DateTimeOffset? KeePassTimestamp(string? text)
    {
        if (text is null) return null;
        if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date)) return date;
        Span<byte> bytes = stackalloc byte[8];
        if (!Convert.TryFromBase64String(text, bytes, out var size) || size != 8) return null;
        var seconds = BinaryPrimitives.ReadInt64LittleEndian(bytes);
        return seconds is >= 0 and <= 315537897599 ? DateTimeOffset.MinValue.AddTicks(seconds * TimeSpan.TicksPerSecond) : null;
    }
}
