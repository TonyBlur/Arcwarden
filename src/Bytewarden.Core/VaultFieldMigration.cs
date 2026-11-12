using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject MigrateLegacyContent(JsonElement cipher, byte[] key, int type,
        bool includeHistoryAndPasskeys = true, bool requireUriChecksum = true)
    {
        var legacy = new CipherContent(cipher, key, null, null);
        var blob = DecodeLegacyStrings(cipher, key, ["name", "notes"]);
        var source = legacy.TypeData(type);
        var fields = TypeFields[type - 1];
        var data = DecodeLegacyStrings(source, key, fields);
        data["type"] = TypeNames[type - 1];
        blob["typeData"] = data;

        switch (type)
        {
            case 1:
                data["passwordRevisionDate"] = LegacyTimestamp(source, "passwordRevisionDate");
                foreach (var flag in new[] { "autofillOnPageLoad", "httpAuthenticationEnabled" })
                    if (source.Field(flag) is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } value)
                        data[flag] = value.ValueKind is JsonValueKind.True or JsonValueKind.False
                            ? value.GetBoolean() : throw new VaultInputException();

                data["uris"] = new JsonArray(ReadLegacyRecords(source, "uris")
                    .Select(entry => (Address: legacy.ReadUri(entry, requireUriChecksum), Match: OptionalNumber(entry, "match")))
                    .Where(entry => entry.Address is not null)
                    .Select(entry => (JsonNode)new JsonObject
                    {
                        ["uri"] = entry.Address,
                        ["match"] = entry.Match is null or <= 5 ? entry.Match : throw new VaultInputException(),
                    }).ToArray());
                if (includeHistoryAndPasskeys)
                    data["fido2Credentials"] = new JsonArray(ReadLegacyRecords(source, "fido2Credentials")
                        .Select(entry => (JsonNode)MigrateLegacyPasskey(entry, key)).ToArray());
                break;
            case 2:
                if (source.Field("type").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
                    && source.Number("type") != 0) throw new VaultInputException();
                data["secureNoteType"] = 0;
                break;
            case 5:
                data["privateKey"] = RequiredLegacyString(source, "privateKey", key);
                data["publicKey"] ??= "";
                var fingerprint = DecodeLegacyStrings(source, key, ["fingerprint"])["fingerprint"];
                data["fingerprint"] = fingerprint?.DeepClone() ?? data["keyFingerprint"]?.DeepClone() ?? JsonValue.Create("");
                data.Remove("keyFingerprint");
                break;
        }

        // Keep additional authenticated scalar fields in the blob. Structured
        // extensions need an explicit format so an edit cannot silently erase them.
        if (source.ValueKind == JsonValueKind.Object)
        {
            string[] structural = type switch
            {
                1 => ["uri", "uris", "passwordRevisionDate", "fido2Credentials", "autofillOnPageLoad", "httpAuthenticationEnabled"],
                2 => ["type"],
                5 => ["fingerprint"],
                _ => [],
            };
            foreach (var property in source.EnumerateObject())
            {
                if (fields.Contains(property.Name, StringComparer.OrdinalIgnoreCase)
                    || structural.Contains(property.Name, StringComparer.OrdinalIgnoreCase)) continue;
                if (property.Name.Equals("type", StringComparison.OrdinalIgnoreCase)) throw new VaultInputException();
                data[property.Name] = property.Value.ValueKind switch
                {
                    JsonValueKind.Null => null,
                    JsonValueKind.String => BitwardenCrypto.DecryptText(property.Value.GetString(), key),
                    JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => JsonNode.Parse(property.Value.GetRawText()),
                    _ => throw new VaultInputException(),
                };
            }
        }

        blob["fields"] = new JsonArray(ReadLegacyRecords(cipher, "fields").Select(entry =>
        {
            var field = DecodeLegacyStrings(entry, key, ["name", "value"]);
            field["type"] = entry.Number("type") is >= 0 and <= 3 ? entry.Number("type") : throw new VaultInputException();
            if (entry.Field("linkedId").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                field["linkedId"] = entry.Number("linkedId") is 100 or 101 or >= 300 and <= 305 or >= 400 and <= 418
                    ? entry.Number("linkedId") : throw new VaultInputException();
            return (JsonNode)field;
        }).ToArray());
        if (includeHistoryAndPasskeys)
            blob["passwordHistory"] = new JsonArray(ReadLegacyRecords(cipher, "passwordHistory").Select(entry => (JsonNode)new JsonObject
            {
                ["password"] = RequiredLegacyString(entry, "password", key),
                ["lastUsedDate"] = LegacyTimestamp(entry, "lastUsedDate") ?? throw new VaultInputException(),
            }).ToArray());
        return blob;
    }

    private static JsonObject MigrateLegacyPasskey(JsonElement source, byte[] key)
    {
        var result = DecodeLegacyStrings(source, key, ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue",
            "rpId", "userHandle", "userName", "rpName", "userDisplayName"]);
        if (new[] { "credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId" }.Any(field => result[field] is null))
            throw new VaultInputException();
        result["counter"] = ulong.TryParse(RequiredLegacyString(source, "counter", key), NumberStyles.None, CultureInfo.InvariantCulture,
            out var counter) ? counter : throw new VaultInputException();
        result["discoverable"] = bool.TryParse(RequiredLegacyString(source, "discoverable", key), out var discoverable)
            ? discoverable : throw new VaultInputException();
        result["creationDate"] = LegacyTimestamp(source, "creationDate") ?? throw new VaultInputException();
        return result;
    }

    private static JsonObject DecodeLegacyStrings(JsonElement source, byte[] key, IEnumerable<string> fields)
    {
        var result = new JsonObject();
        foreach (var field in fields)
            if (source.Field(field).ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                result[field] = RequiredLegacyString(source, field, key);
        return result;
    }

    private static string RequiredLegacyString(JsonElement source, string field, byte[] key) =>
        BitwardenCrypto.DecryptText(source.Text(field), key) ?? throw new VaultInputException();

    private static string? LegacyTimestamp(JsonElement source, string field) =>
        source.Field(field).ValueKind is JsonValueKind.Null or JsonValueKind.Undefined ? null
            : ItemDate(source.Text(field))?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)
                ?? throw new VaultInputException();

    private static IEnumerable<JsonElement> ReadLegacyRecords(JsonElement source, string field)
    {
        var records = source.Field(field);
        if (records.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) yield break;
        if (records.ValueKind != JsonValueKind.Array) throw new VaultInputException();
        foreach (var record in records.EnumerateArray())
        {
            if (record.ValueKind != JsonValueKind.Object) throw new VaultInputException();
            yield return record;
        }
    }

    private static JsonObject RewrapAttachmentMetadata(JsonElement attachment, byte[] previousKey, byte[] nextKey)
    {
        var result = new JsonObject
        {
            ["fileName"] = EncryptVaultText(RequiredLegacyString(attachment, "fileName", previousKey), nextKey),
        };
        if (attachment.Field("key").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return result;
        var wrapped = attachment.Text("key") ?? throw new VaultInputException();
        var key = BitwardenCrypto.UnwrapSymmetricKey(wrapped, previousKey);
        try { result["key"] = BitwardenCrypto.WrapSymmetricKey(key, nextKey); }
        finally { CryptographicOperations.ZeroMemory(key); }
        return result;
    }
}
