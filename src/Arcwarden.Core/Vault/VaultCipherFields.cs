using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static readonly string[] SecretParts = ["login", "card", "identity", "sshKey", "bankAccount", "driversLicense", "passport", "fields", "passwordHistory"];

    private static void TransformItem(JsonObject item, byte[] key, bool encrypt)
    {
        foreach (var property in new[] { "name", "notes" })
            if (Property(item, property) is JsonValue value && value.TryGetValue<string>(out var text))
                SetProperty(item, property, ConvertText(text, key, encrypt));
        foreach (var property in SecretParts)
            if (Property(item, property) is { } data) TransformFields(data, key, encrypt,
                property == "passwordHistory" ? "lastUsedDate" : null, property == "login");
    }

    private static void TransformFields(JsonNode node, byte[] key, bool encrypt, string? plainTimestamp = null, bool login = false)
    {
        if (node is JsonArray array)
        {
            foreach (var child in array)
                if (child is not null) TransformFields(child, key, encrypt, plainTimestamp);
            return;
        }
        if (node is not JsonObject entry) return;
        var uri = encrypt && entry.All(pair => pair.Key.ToLowerInvariant() is "uri" or "match" or "urichecksum") &&
            Property(entry, "uri") is JsonValue address &&
            address.TryGetValue<string>(out var clearAddress) ? clearAddress : null;
        foreach (var (property, value) in entry.ToArray())
        {
            // Only known history/passkey timestamps are public metadata. A
            // similarly named field in another section remains encrypted.
            if (property.Equals(plainTimestamp, StringComparison.OrdinalIgnoreCase)) continue;
            if (login && property.Equals("passwordRevisionDate", StringComparison.OrdinalIgnoreCase))
            {
                if (value is not null && (value is not JsonValue date || !date.TryGetValue<string>(out var timestamp)
                    || ItemDate(timestamp) is null)) throw new VaultInputException();
                continue;
            }
            if (property.Equals("uriChecksum", StringComparison.OrdinalIgnoreCase)) { entry.Remove(property); continue; }
            if (encrypt && plainTimestamp == "creationDate" && property.Equals("counter", StringComparison.OrdinalIgnoreCase)
                && value is JsonValue count && count.TryGetValue<ulong>(out var number))
                entry[property] = EncryptVaultText(number.ToString(System.Globalization.CultureInfo.InvariantCulture), key);
            else if (value is JsonValue stringValue && stringValue.TryGetValue<string>(out var text))
                entry[property] = ConvertText(text, key, encrypt);
            else if (value is JsonArray or JsonObject)
                TransformFields(value, key, encrypt, login && property.Equals("fido2Credentials", StringComparison.OrdinalIgnoreCase)
                    ? "creationDate" : null);
        }
        if (uri is not null)
            entry["uriChecksum"] = EncryptVaultText(Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(uri))), key);
    }

    private static string? ConvertText(string value, byte[] key, bool encrypt) =>
        encrypt ? EncryptVaultText(value, key) : BitwardenCrypto.DecryptText(value, key);
}
