using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParsePassky(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var root = ParseJson(data);
            if (root["encrypted"] is not JsonValue marker || !marker.TryGetValue<bool>(out var encrypted) || encrypted
                || root["passwords"] is not JsonArray { Count: > 0 and <= 10000 } records)
                throw new VaultInputException();

            var items = new JsonArray();
            foreach (var entry in records)
            {
                cancellation.ThrowIfCancellationRequested();
                if (entry is not JsonObject record) throw new VaultInputException();
                var website = NonBlank(ReadText(record, "website"));
                var username = ReadText(record, "username");
                var password = ReadText(record, "password");
                var note = ReadText(record, "message");
                var hasLogin = website is not null || NonBlank(username) is not null || NonBlank(password) is not null;
                if (!hasLogin && NonBlank(note) is null) throw new VaultInputException();
                var item = new JsonObject { ["name"] = website ?? "--", ["type"] = hasLogin ? 1 : 2, ["notes"] = note };
                if (hasLogin)
                    item["login"] = new JsonObject
                    {
                        ["username"] = username, ["password"] = password,
                        ["uris"] = website is null ? null : new JsonArray(new JsonObject { ["uri"] = website.Trim() }),
                    };
                else
                    item["secureNote"] = new JsonObject { ["type"] = 0 };
                items.Add((JsonNode)item);
            }
            return new JsonObject { ["items"] = items };
        }
        catch (Exception error) when (error is JsonException or ArgumentException)
        {
            throw new VaultInputException();
        }

        static string? ReadText(JsonObject record, string field)
        {
            if (record[field] is not { } value) return null;
            return value is JsonValue text && text.TryGetValue<string>(out var result) ? result : throw new VaultInputException();
        }
    }
}
