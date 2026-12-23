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
                new JsonObject { ["uri"] = Encrypt("https://uriloginfixture:uripassfixture@primary.example.test/path-only-marker?token=uriquerysecret#urifragmentsecret") },
                new JsonObject { ["uri"] = Encrypt("https://xn--bcher-kva.example.test/caf%C3%A9/資料") },
                new JsonObject { ["uri"] = Encrypt("https://[2001:db8::1]:443/ip-path") },
                new JsonObject { ["uri"] = Encrypt("https://fixture-user:1150&extra@fixture-host.test:8444/portal") },
                new JsonObject { ["uri"] = Encrypt("https://no-port.example.test/faux:7137") },
                new JsonObject { ["uri"] = Encrypt("file://only-filehost.test/private-file-fixture") },
                new JsonObject { ["uri"] = Encrypt("data:2089") },
                new JsonObject { ["uri"] = Encrypt("secondary.example.test:9443/login") },
                new JsonObject { ["uri"] = Encrypt("https://regular-expression.example.test"), ["match"] = 4 }),
        };
        work["fields"] = new JsonArray(
            new JsonObject { ["name"] = Encrypt("Private field"), ["type"] = 1, ["value"] = Encrypt("uniqueHidden") },
            new JsonObject { ["name"] = Encrypt("Office location"), ["type"] = 0, ["value"] = Encrypt("South Annex") },
            new JsonObject { ["name"] = Encrypt("Référence"), ["type"] = 0, ["value"] = Encrypt("Étape 重要") });
        work["attachments"] = new JsonArray(new JsonObject
        {
            ["id"] = "fixture-map", ["fileName"] = Encrypt("office-map.pdf"), ["size"] = "100",
        }, new JsonObject
        {
            ["id"] = "fixture-resume", ["fileName"] = Encrypt("Résumé.txt"), ["size"] = "100",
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
        var snapshot = JsonElement.Parse(new JsonObject
        {
            ["profile"] = new JsonObject { ["id"] = user },
            ["ciphers"] = new JsonArray(work, protectedItem, card, identity, legacy, malformed, denied),
        }.ToJsonString());
        using var session = new VaultSession(new BitwardenClient(), account, "fixture", null, new(user, snapshot), key, "");
        var vault = session.ReadItemsForDisplay();
        async Task<Guid[]> Search(string text) =>
            (await session.SearchItemsAsync(vault, vault.Items, text, CancellationToken.None)
                ?? throw new InvalidOperationException("The search fixture has an active list.")).Select(item => item.Id).ToArray();
        async Task Only(string text, int index) => Check((await Search(text)).SequenceEqual([ids[index]]), text);
        await Only("pine\tALICIA  Cafe", 0);
        await Only("aliCia 季度", 0);
        await Only("alicia jdbg", 0);
        await Only("secondary Café", 0);
        Check(ChinesePinyin.ContainsInitials("支付宝", "zfb")
            && ChinesePinyin.ContainsInitials("微信", "wx")
            && ChinesePinyin.ContainsInitials("招商银行", "zsyh")
            && ChinesePinyin.ContainsInitials("招商银行", "zsyx")
            && ChinesePinyin.ContainsInitials("哔哩哔哩", "blbl")
            && !ChinesePinyin.ContainsInitials("支付宝", "wx")
            && !ChinesePinyin.ContainsInitials("English Only", "en"),
            "Chinese Pinyin initial search and polyphone matching");
        await Only("bücher.example.test", 0);
        await Only("xn--bcher-kva.example.test", 0);
        await Only("a1b2c3d4", 0);
        await Only(ids[0].ToString().ToUpperInvariant(), 0);
        await Only("amex 09876", 2);
        await Only("lee zoe", 3);
        await Only("legacy.example.test", 4);
        await Only("corrupt listed", 5);
        await Only("Re-prompt", 1);
        foreach (var query in new[] { "Pine Lee", "path-only-marker", "regular-expression.example.test", "a1b2c3d",
            "371234567809876", "uniquePassword", "uniqueHidden", "unavailable-notes", "guarded-host", "not-searchable",
            "uriloginfixture", "uripassfixture", "only-filehost.test" })
            Check((await Search(query)).Length == 0, query);
        Check((await Search(" \t ")).Length == ids.Length && vault.Unavailable == 0, "empty search and corrupt optional notes");

        foreach (var query in new[] { ">NAME:café", ">+name:cafe +notes:pine -name:travel", ">login.username:*@example.test",
            ">login.uris:*path*", ">login.uris:9443", ">login.uris:*regular\\-expression*", ">shortid:a1b2c3d4",
            ">notes:*季度*", ">fields:*annex*", ">fields_joined:location", ">attachments:*map*", ">attachments_joined:map",
            ">name:cafe~1", ">+name:cafe^2 +notes:blue", "  >fields:reference  ", ">fields:référence",
            ">fields_joined:etape", ">fields_joined:重要", ">attachments:resume.txt", ">attachments_joined:résumé",
            ">login.uris:bucher.example.test", ">login.uris:*xn\\-\\-bcher*", ">login.uris:*cafe/資料*",
            ">login.uris:443", ">login.uris:8444", ">login.uris:*ip\\-path*", ">login.uris:*faux*" })
            await Only(query, 0);
        Check((await Search(">name:cafe name:travel^100")).SequenceEqual([ids[2], ids[0]]),
            "a boosted title match comes before alphabetical order");
        Check((await Search(">name:cafe^100 name:travel")).SequenceEqual([ids[0], ids[2]]),
            "changing the boost changes advanced result order");
        Check((await Search(">-organizationid:*")).SequenceEqual(vault.Items.Select(item => item.Id)),
            "equal-scoring results retain their previous display order");
        var observed = new ObservedScope(vault.Items);
        _ = await session.SearchItemsAsync(vault, observed, ">name:cafe", CancellationToken.None);
        Check(observed.Reads == observed.Count, "advanced indexing reads each source row once");
        observed.Reads = 0;
        var ranked = await session.SearchItemsAsync(vault, observed, ">name:travel", CancellationToken.None);
        Check(ranked is [var match] && match.Id == ids[2] && observed.Reads == 0,
            "a cached advanced query resolves results from its own rows");
        var removed = vault.Items[0] with { Id = Guid.NewGuid(), Name = "unavailable placeholder" };
        var travelOnly = vault.Items.Single(item => item.Id == ids[2]);
        var partialScope = await session.SearchItemsAsync(vault, [removed, travelOnly], ">name:travel", CancellationToken.None);
        Check(partialScope is [var result] && ReferenceEquals(result, travelOnly),
            "index references resolve correctly after a row without an authenticated cipher");
        await Only(">subtitle:09876", 2);
        await Only(">login.uris:*legacy*", 4);
        Check((await Search(">-name:travel")).Length == ids.Length - 1, "pure exclusions are applied to the current scope");
        Check((await Search(">-organizationid:*")).Length == ids.Length, "absence of an organization is searchable");
        foreach (var query in new[] { ">login.uris:*uriquerysecret*", ">login.uris:*urifragmentsecret*", ">notes:unavailable\\-notes",
            ">notes:unavailable*", ">notes:not\\-searchable", ">fields:uniqueHidden", ">notes:uniquePassword", ">subtitle:*371234567809876*",
            ">password:uniquePassword", ">name:", ">name:cafe~20", ">login.uris:*uriloginfixture*",
            ">login.uris:*uripassfixture*", ">login.uris:1150", ">login.uris:7137", ">login.uris:*private\\-file\\-fixture*", ">login.uris:2089" })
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
        using (var shared = new PausedScope(vault.Items))
        using (var obsolete = new CancellationTokenSource())
        {
            var first = session.SearchItemsAsync(vault, shared, ">name:cafe", obsolete.Token);
            try
            {
                await shared.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
                obsolete.Cancel();
                try
                {
                    await first.WaitAsync(TimeSpan.FromSeconds(3));
                    throw new InvalidOperationException("An obsolete query kept waiting on its index.");
                }
                catch (OperationCanceledException) when (obsolete.IsCancellationRequested) { }

                var second = session.SearchItemsAsync(vault, shared, ">name:travel", CancellationToken.None);
                var third = session.SearchItemsAsync(vault, shared, ">name:identity", CancellationToken.None);
                shared.Continue.Set();
                Check(await second.WaitAsync(TimeSpan.FromSeconds(5)) is [var travel] && travel.Id == ids[2]
                    && await third.WaitAsync(TimeSpan.FromSeconds(5)) is [var identityMatch] && identityMatch.Id == ids[3]
                    && shared.FirstRowReads == 1, "replacement and concurrent searches share one index build");
            }
            finally { shared.Continue.Set(); }
        }

        using (var outdated = new PausedScope(vault.Items, pauseAfterScan: true))
        {
            var pending = session.SearchItemsAsync(vault, outdated, ">name:cafe", CancellationToken.None);
            try
            {
                await outdated.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
                session.ClearAdvancedSearchIndex();
            }
            finally { outdated.Continue.Set(); }
            Check(await pending.WaitAsync(TimeSpan.FromSeconds(5)) is null,
                "clearing the advanced scope discards a build still running");
        }
        var searchMatches = (await session.SearchItemsAsync(vault, vault.Items, "Café", CancellationToken.None))!;
        var matchingItem = searchMatches.Single(item => item.Id == ids[0]);
        var priorBasicSearch = new VaultSearchResult(vault.Items, "Café", session.Revision, searchMatches);
        var older = DateTimeOffset.Parse("2025-03-01T10:00:00Z");
        var newer = older.AddDays(1);
        var alpha = matchingItem with { Name = "Alpha", Modified = older, Created = newer };
        var beta = matchingItem with { Id = ids[1], Name = "Beta", Modified = newer, Created = older };
        var gamma = matchingItem with { Id = ids[2], Name = "Gamma", Modified = older, Created = older };
        var undated = matchingItem with { Id = ids[3], Name = "Undated", Modified = null, Created = null };
        VaultItem[] nameOrder = [alpha, beta, gamma, undated];
        Check(ReferenceEquals(new VaultItemSort(VaultSortField.Name, false).Apply(nameOrder), nameOrder), "default name order");
        VaultItem[] relevanceOrder = [gamma, undated, alpha, beta];
        Check(new VaultItemSort(VaultSortField.Name, false).Apply(relevanceOrder, alreadyInNameOrder: false).SequenceEqual(nameOrder)
            && relevanceOrder.SequenceEqual([gamma, undated, alpha, beta]), "explicit Name sort can override a ranked result");
        Check(new VaultItemSort(VaultSortField.Name, true).Apply(nameOrder).SequenceEqual([undated, gamma, beta, alpha]), "descending name");
        Check(new VaultItemSort(VaultSortField.Modified, false).Apply(nameOrder).SequenceEqual([alpha, gamma, beta, undated]), "oldest modification first");
        Check(new VaultItemSort(VaultSortField.Modified, true).Apply(nameOrder).SequenceEqual([beta, alpha, gamma, undated]), "newest modification first");
        Check(new VaultItemSort(VaultSortField.Created, false).Apply(nameOrder).SequenceEqual([beta, gamma, alpha, undated]), "oldest creation first");
        Check(new VaultItemSort(VaultSortField.Created, true).Apply(nameOrder).SequenceEqual([alpha, beta, gamma, undated]), "newest creation first");
        Check(nameOrder.SequenceEqual([alpha, beta, gamma, undated]), "sorting does not mutate cached search order");

        using (var locking = new PausedScope(vault.Items, pauseAfterScan: true))
        {
            var pending = session.SearchItemsAsync(vault, locking, ">name:cafe", CancellationToken.None);
            try
            {
                await locking.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
                session.Lock();
            }
            finally { locking.Continue.Set(); }
            Check(await pending.WaitAsync(TimeSpan.FromSeconds(5)) is null,
                "locking aborts the in-progress authenticated index");
        }
        Check(!session.IsCurrentSearchView(vault) && session.ReadItems().Items.Count == 0
            && await session.SearchItemsAsync(vault, vault.Items, "Café", CancellationToken.None, priorBasicSearch) is null
            && await session.SearchItemsAsync(vault, vault.Items, ">notes:pine", CancellationToken.None) is null, "locked vault");
        Console.WriteLine("PASS: basic and advanced scoped search, query ranking, shared builds, cached scope reads, URI privacy, fields, attachments, cancellation and lock invalidation.");
    }

    private sealed class ObservedScope(IReadOnlyList<VaultItem> items) : IReadOnlyList<VaultItem>
    {
        internal int Reads { get; set; }
        public int Count => items.Count;
        public VaultItem this[int index]
        {
            get
            {
                Reads++;
                return items[index];
            }
        }
        public IEnumerator<VaultItem> GetEnumerator()
        {
            for (var index = 0; index < Count; index++) yield return this[index];
        }
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class PausedScope(IReadOnlyList<VaultItem> items, bool pauseAfterScan = false) : IReadOnlyList<VaultItem>, IDisposable
    {
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal ManualResetEventSlim Continue { get; } = new();
        private bool _atEnd;
        internal int FirstRowReads { get; private set; }
        public int Count
        {
            get
            {
                if (pauseAfterScan && _atEnd && !Started.Task.IsCompleted) Pause();
                return items.Count;
            }
        }
        public VaultItem this[int index]
        {
            get
            {
                if (index == 0 && ++FirstRowReads == 1 && !pauseAfterScan) Pause();
                _atEnd = index == items.Count - 1;
                return items[index];
            }
        }
        private void Pause()
        {
            Started.TrySetResult();
            if (!Continue.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("Search fixture did not resume.");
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
