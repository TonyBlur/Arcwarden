using System.Text.Json.Nodes;

internal static class SendServerAuth
{
    public static void Apply(JsonObject current, JsonObject request, bool legacy, int revision)
    {
        var requested = request["authType"]?.GetValue<int>();
        var password = request["password"]?.GetValue<string>();
        var emails = request["emails"]?.GetValue<string>();
        var existing = current["authType"]?.GetValue<int>();
        if (legacy)
        {
            if (password is not null) current["password"] = $"fixture-hash-{revision}";
            return;
        }
        if (requested == 1 && existing == 1 && current["password"] is not null) return;
        if (password is not null)
        {
            current["password"] = $"fixture-hash-{revision}";
            current.Remove("emails");
            current["authType"] = 1;
        }
        else if (requested == 0 && emails is not null)
        {
            current["emails"] = emails;
            current.Remove("password");
            current["authType"] = 0;
        }
        else if (requested == 2)
        {
            current.Remove("password");
            current.Remove("emails");
            current["authType"] = 2;
        }
    }
}
