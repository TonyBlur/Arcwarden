using Arcwarden.Core;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

internal static class VaultSearchChecks
{
    public static async Task RunAsync()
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
                new JsonObject { ["uri"] = Encrypt("https://primary.example.test/path-only-marker?token=uriquerysecret#urifragmentsecret") },
                new JsonObject { ["uri"] = Encrypt("secondary.example.test:9443/login") },
                new JsonObject { ["uri"] = Encrypt("https://regular-expression.example.test"), ["match"] = 4 }),
        };
        work["fields"] = new JsonArray(
            new JsonObject { ["name"] = Encrypt("Private field"), ["type"] = 1, ["value"] = Encrypt("uniqueHidden") },
            new JsonObject { ["name"] = Encrypt("Office location"), ["type"] = 0, ["value"] = Encrypt("South Annex") });
        work["attachments"] = new JsonArray(new JsonObject
        {
            ["id"] = "fixture-map", ["fileName"] = Encrypt("office-map.pdf"), ["size"] = "100",
        });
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
        var vault = session.ReadItemsForDisplay();
        async Task<Guid[]> Search(string text) =>
            (await session.SearchItemsAsync(vault, vault.Items, text, CancellationToken.None)
                ?? throw new InvalidOperationException("The search fixture has an active list.")).Select(item => item.Id).ToArray();
        async Task Only(string text, int index) => Check((await Search(text)).SequenceEqual([ids[index]]), text);
        await Only("pine\tALICIA  Cafe", 0);
        await Only("aliCia 季度", 0);
        await Only("secondary Café", 0);
        await Only("a1b2c3d4", 0);
        await Only(ids[0].ToString().ToUpperInvariant(), 0);
        await Only("amex 09876", 2);
        await Only("lee zoe", 3);
        await Only("legacy.example.test", 4);
        await Only("corrupt listed", 5);
        await Only("Re-prompt", 1);
        foreach (var query in new[] { "Pine Lee", "path-only-marker", "regular-expression.example.test", "a1b2c3d",
            "371234567809876", "uniquePassword", "uniqueHidden", "unavailable-notes", "guarded-host", "not-searchable" })
            Check((await Search(query)).Length == 0, query);
        Check((await Search(" \t ")).Length == ids.Length && vault.Unavailable == 0, "empty search and corrupt optional notes");

        foreach (var query in new[] { ">NAME:café", ">+name:cafe +notes:pine -name:travel", ">login.username:*@example.test",
            ">login.uris:*path*", ">login.uris:9443", ">login.uris:*regular\\-expression*", ">shortid:a1b2c3d4",
            ">notes:*季度*", ">fields:*annex*", ">fields_joined:location", ">attachments:*map*", ">attachments_joined:map",
            ">name:cafe~1", ">+name:cafe^2 +notes:blue" })
            await Only(query, 0);
        await Only(">subtitle:09876", 2);
        await Only(">login.uris:*legacy*", 4);
        Check((await Search(">-name:travel")).Length == ids.Length - 1, "pure exclusions are applied to the current scope");
        Check((await Search(">-organizationid:*")).Length == ids.Length, "absence of an organization is searchable");
        foreach (var query in new[] { ">login.uris:*uriquerysecret*", ">login.uris:*urifragmentsecret*", ">notes:unavailable\\-notes",
            ">notes:unavailable*", ">notes:not\\-searchable", ">fields:uniqueHidden", ">notes:uniquePassword", ">subtitle:*371234567809876*",
            ">password:uniquePassword", ">name:", ">name:cafe~20" })
            Check((await Search(query)).Length == 0, query);
        Check(await session.SearchItemsAsync(vault, [vault.Items.Single(item => item.Id == ids[4])],
            ">login.uris:*path*", CancellationToken.None) is { Length: 0 }, "an advanced query stays inside the chosen scope");
        session.ClearAdvancedSearchIndex();
        await Only(">attachments:*office*", 0);
        Check(!new VaultBasicSearch("季度报告").Matches(vault.Items.Single(item => item.Id == ids[0])),
            "normal list summaries do not contain decrypted search-only notes");
        Check(await session.SearchItemsAsync(vault, [vault.Items.Single(item => item.Id == ids[4])], "季度报告", CancellationToken.None)
            is { Length: 0 }, "notes outside the active scope are excluded");
        using (var paused = new PausedScope(vault.Items))
        using (var cancelled = new CancellationTokenSource())
        {
            var pending = session.SearchItemsAsync(vault, paused, "季度报告", cancelled.Token);
            try
            {
                await paused.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
                cancelled.Cancel();
            }
            finally { paused.Continue.Set(); }
            try
            {
                await pending.WaitAsync(TimeSpan.FromSeconds(5));
                throw new InvalidOperationException("A cancelled search must stop.");
            }
            catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
        }
        var searchMatches = (await session.SearchItemsAsync(vault, vault.Items, "Café", CancellationToken.None))!;
        var matchingItem = searchMatches.Single(item => item.Id == ids[0]);
        var older = DateTimeOffset.Parse("2025-03-01T10:00:00Z");
        var newer = older.AddDays(1);
        var alpha = matchingItem with { Name = "Alpha", Modified = older, Created = newer };
        var beta = matchingItem with { Id = ids[1], Name = "Beta", Modified = newer, Created = older };
        var gamma = matchingItem with { Id = ids[2], Name = "Gamma", Modified = older, Created = older };
        var undated = matchingItem with { Id = ids[3], Name = "Undated", Modified = null, Created = null };
        VaultItem[] nameOrder = [alpha, beta, gamma, undated];
        Check(ReferenceEquals(new VaultItemSort(VaultSortField.Name, false).Apply(nameOrder), nameOrder), "default name order");
        Check(new VaultItemSort(VaultSortField.Name, true).Apply(nameOrder).SequenceEqual([undated, gamma, beta, alpha]), "descending name");
        Check(new VaultItemSort(VaultSortField.Modified, false).Apply(nameOrder).SequenceEqual([alpha, gamma, beta, undated]), "oldest modification first");
        Check(new VaultItemSort(VaultSortField.Modified, true).Apply(nameOrder).SequenceEqual([beta, alpha, gamma, undated]), "newest modification first");
        Check(new VaultItemSort(VaultSortField.Created, false).Apply(nameOrder).SequenceEqual([beta, gamma, alpha, undated]), "oldest creation first");
        Check(new VaultItemSort(VaultSortField.Created, true).Apply(nameOrder).SequenceEqual([alpha, beta, gamma, undated]), "newest creation first");
        Check(nameOrder.SequenceEqual([alpha, beta, gamma, undated]), "sorting does not mutate cached search order");

        session.Lock();
        Check(!session.IsCurrentSearchView(vault) && session.ReadItems().Items.Count == 0
            && await session.SearchItemsAsync(vault, vault.Items, "Café", CancellationToken.None) is null
            && await session.SearchItemsAsync(vault, vault.Items, ">notes:pine", CancellationToken.None) is null, "locked vault");
        Console.WriteLine("PASS: basic and advanced scoped search, query operators, URI privacy, fields, attachments, cancellation and lock invalidation.");
    }

    private sealed class PausedScope(IReadOnlyList<VaultItem> items) : IReadOnlyList<VaultItem>, IDisposable
    {
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal ManualResetEventSlim Continue { get; } = new();
        public int Count => items.Count;
        public VaultItem this[int index]
        {
            get
            {
                if (index == 0)
                {
                    Started.TrySetResult();
                    if (!Continue.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("Search fixture did not resume.");
                }
                return items[index];
            }
        }
        public IEnumerator<VaultItem> GetEnumerator() => items.GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
        public void Dispose() => Continue.Dispose();
    }

    private static void Check(bool condition, string scenario)
    {
        if (!condition) throw new InvalidOperationException("Search check failed: " + scenario);
    }
}
