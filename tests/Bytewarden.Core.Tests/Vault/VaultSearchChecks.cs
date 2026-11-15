using Bytewarden.Core;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class VaultSearchChecks
{
    public static void Run()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        string Encrypt(string text) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(text), key);
        var ids = new[]
        {
            Guid.Parse("a1b2c3d4-1234-4567-89ab-012345678901"),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
        };
        JsonObject Item(int index, int type, string name, string notes, int reprompt = 0) => new()
        {
            ["id"] = ids[index], ["type"] = type, ["name"] = Encrypt(name), ["notes"] = Encrypt(notes), ["reprompt"] = reprompt,
        };

        var work = Item(0, 1, "Café Work Mail", "季度报告 Blue Pine");
        work["login"] = new JsonObject
        {
            ["username"] = Encrypt("alicia@example.test"), ["password"] = Encrypt("uniquePassword"),
            ["uris"] = new JsonArray(
                new JsonObject { ["uri"] = Encrypt("https://primary.example.test/path-only-marker") },
                new JsonObject { ["uri"] = Encrypt("secondary.example.test:9443/login") },
                new JsonObject { ["uri"] = Encrypt("https://regular-expression.example.test"), ["match"] = 4 }),
        };
        work["fields"] = new JsonArray(new JsonObject { ["name"] = Encrypt("Private field"), ["type"] = 1, ["value"] = Encrypt("uniqueHidden") });
        var protectedItem = Item(1, 1, "Re-prompt Login", "unavailable-notes", reprompt: 1);
        protectedItem["login"] = new JsonObject { ["uri"] = Encrypt("https://guarded-host.example.test") };
        var card = Item(2, 3, "Travel card", "");
        card["card"] = new JsonObject { ["brand"] = Encrypt("Amex"), ["number"] = Encrypt("371234567809876") };
        var identity = Item(3, 4, "Identity", "");
        identity["identity"] = new JsonObject { ["firstName"] = Encrypt("Zoë"), ["lastName"] = Encrypt("Lee") };
        var legacy = Item(4, 1, "Legacy login", "");
        legacy["login"] = new JsonObject { ["uri"] = Encrypt("https://legacy.example.test/old") };
        var malformed = Item(5, 2, "Corrupt notes remain listed", "");
        malformed["notes"] = "2.invalid";
        var denied = Item(6, 2, "Restricted item", "not-searchable");
        denied["viewPassword"] = false;
        var user = Guid.NewGuid();
        var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://fixture.invalid");
        var snapshot = JsonSerializer.SerializeToElement(new JsonObject
        {
            ["profile"] = new JsonObject { ["id"] = user },
            ["ciphers"] = new JsonArray(work, protectedItem, card, identity, legacy, malformed, denied),
        });
        using var session = new VaultSession(new BitwardenClient(), account, "fixture", null, new(user, snapshot), key, "");
        var vault = session.ReadItems(includeSearchFields: true);
        Guid[] Search(string text)
        {
            var query = new VaultBasicSearch(text);
            return vault.Items.Where(item => query.Matches(item, vault.SearchFields)).Select(item => item.Id).ToArray();
        }
        void Only(string text, int index) => Check(Search(text).SequenceEqual(new[] { ids[index] }), text);
        Only("pine\tALICIA  Cafe", 0);
        Only("aliCia 季度", 0);
        Only("secondary Café", 0);
        Only("a1b2c3d4", 0);
        Only(ids[0].ToString().ToUpperInvariant(), 0);
        Only("amex 09876", 2);
        Only("lee zoe", 3);
        Only("legacy.example.test", 4);
        Only("corrupt listed", 5);
        Only("Re-prompt", 1);
        foreach (var query in new[] { "Pine Lee", "path-only-marker", "regular-expression.example.test", "a1b2c3d",
            "371234567809876", "uniquePassword", "uniqueHidden", "unavailable-notes", "guarded-host", "not-searchable" })
            Check(Search(query).Length == 0, query);
        Check(Search(" \t ").Length == ids.Length && vault.Unavailable == 0, "empty search and corrupt optional notes");
        Check(!vault.SearchFields.ContainsKey(ids[1]) && !vault.SearchFields.ContainsKey(ids[6]), "restricted records cannot reveal content");
        Check(session.ReadItems().SearchFields.Count == 0, "regular list reads should not decrypt the search projection");
        session.Lock();
        var locked = session.ReadItems(includeSearchFields: true);
        Check(locked.Items.Count == 0 && locked.SearchFields.Count == 0, "locked vault");
        Console.WriteLine("PASS: scoped basic search terms, normalization, URI hosts, IDs, notes, subtitles, and secret exclusions.");
    }

    private static void Check(bool condition, string scenario)
    {
        if (!condition) throw new InvalidOperationException("Search check failed: " + scenario);
    }
}
