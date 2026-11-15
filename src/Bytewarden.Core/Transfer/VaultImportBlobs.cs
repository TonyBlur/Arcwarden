using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject OpenRestrictedImportItem(JsonObject item, int type, byte[] userKey, bool useBlob)
    {
        using var document = JsonDocument.Parse(item.ToJsonString());
        var cipher = document.RootElement;
        var itemKey = cipher.Text("key") is { } wrapped ? BitwardenCrypto.UnwrapSymmetricKey(wrapped, userKey) : null;
        var key = itemKey ?? userKey;
        try
        {
            if (BitwardenCipherBlob.IsPresent(cipher))
            {
                using var blob = BitwardenCipherBlob.Open(cipher.Text("data")!, key, TypeNames[type - 1]);
                var clear = blob.CloneContent();
                if (useBlob) return clear;
                var legacy = new JsonObject { ["type"] = type };
                foreach (var field in new[] { "favorite", "reprompt", "archivedDate" })
                    if (Property(item, field) is { } value) legacy[field] = value.DeepClone();
                WritePlainBlobContent(legacy, clear, type);
                return legacy;
            }

            if (useBlob)
            {
                if (key.Length == 32) throw new VaultInputException();
                return MigrateLegacyContent(cipher, key, type);
            }

            var content = CopyImportItem(item);
            TransformItem(content, key, encrypt: false);
            return content;
        }
        finally { if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey); }
    }

    private static JsonObject ReadPlainImportBlob(JsonObject item, int type)
    {
        var content = new JsonObject();
        foreach (var field in new[] { "name", "notes", "fields", "passwordHistory" })
            if (Property(item, field) is { } value) content[field] = value.DeepClone();
        var section = Property(item, TypeNames[type - 1]);
        var data = section is JsonObject fields ? (JsonObject)fields.DeepClone()
            : type == 2 && section is null ? new JsonObject() : throw new VaultInputException();
        var noteType = TakeImportProperty(data, "type");
        data["type"] = TypeNames[type - 1];
        switch (type)
        {
            case 1:
                NormalizeImportedLogin(data);
                break;
            case 2:
                if (noteType is not null && noteType.GetValue<int>() != 0) throw new VaultInputException();
                data["secureNoteType"] = 0;
                break;
            case 5:
                data["fingerprint"] = TakeImportProperty(data, "keyFingerprint") ?? data["fingerprint"]?.DeepClone() ?? JsonValue.Create("");
                data["publicKey"] ??= "";
                data["privateKey"] ??= "";
                break;
        }
        content["typeData"] = data;
        return content;
    }

    private static void NormalizeImportedLogin(JsonObject login)
    {
        var legacyUri = TakeImportProperty(login, "uri");
        var uris = TakeImportProperty(login, "uris");
        if (uris is not null and not JsonArray) throw new VaultInputException();
        var websites = (JsonArray?)uris ?? new JsonArray();
        if (websites.Count == 0 && legacyUri?.GetValue<string>() is { Length: > 0 } address)
            websites.Add((JsonNode)new JsonObject { ["uri"] = address });
        foreach (var node in websites)
        {
            if (node is not JsonObject uri || Property(uri, "uri") is not JsonValue value || !value.TryGetValue<string>(out _)
                || Property(uri, "match") is { } match && match.GetValue<int>() is < 0 or > 5) throw new VaultInputException();
            TakeImportProperty(uri, "uriChecksum");
        }
        if (uris is not null || websites.Count > 0) login["uris"] = websites;

        var credentials = TakeImportProperty(login, "fido2Credentials");
        if (credentials is null) return;
        if (credentials is not JsonArray passkeys) throw new VaultInputException();
        foreach (var node in passkeys)
        {
            if (node is not JsonObject passkey
                || new[] { "credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId" }
                    .Any(field => Property(passkey, field)?.GetValue<string>() is not { Length: > 0 })
                || !ulong.TryParse(TakeImportProperty(passkey, "counter")?.ToString(),
                    NumberStyles.None, CultureInfo.InvariantCulture, out var counter)
                || !bool.TryParse(TakeImportProperty(passkey, "discoverable")?.ToString(), out var discoverable)
                || ItemDate(Property(passkey, "creationDate")?.GetValue<string>()) is null)
                throw new VaultInputException();
            passkey["counter"] = counter;
            passkey["discoverable"] = discoverable;
        }
        login["fido2Credentials"] = passkeys;
    }

    private static JsonNode? TakeImportProperty(JsonObject source, string property)
    {
        var name = source.Select(pair => pair.Key).FirstOrDefault(key => key.Equals(property, StringComparison.OrdinalIgnoreCase));
        return name is not null && source.Remove(name, out var value) ? value : null;
    }
}
