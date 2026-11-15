using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bytewarden.Core;

internal static class GeneratorOptionsChecks
{
    public static async Task RunAsync()
    {
        CheckClearHistory();
        var directory = Path.Combine(Path.GetTempPath(), "bytewarden-generator-" + Guid.NewGuid().ToString("N"));
        var store = new GeneratorOptionsStore(directory);
        var account = new AccountProfile(Guid.NewGuid(), "settings@example.invalid", AccountServer.SelfHosted, "https://settings.invalid");
        var other = account with { Id = Guid.NewGuid(), Email = "other@example.invalid" };
        var key = RandomNumberGenerator.GetBytes(64);
        var user = Guid.NewGuid();
        using var document = JsonDocument.Parse("{}");
        using var session = Open(account);
        using var otherSession = Open(other);
        var cancellation = CancellationToken.None;
        try
        {
            Assert(await store.LoadAsync(session, cancellation) is null, "An account without settings uses defaults");
            var first = new GeneratorOptions { PasswordLength = 29 };
            var latest = first with
            {
                StandaloneTab = 2, PasswordTab = 1, PasswordLength = 37, Uppercase = false, Digits = false,
                MinimumDigits = 3, MinimumSymbols = 4, AvoidSimilar = false,
                WordCount = 8, Separator = "_", CapitalizeWords = true, IncludePhraseNumber = true,
                UsernameType = 2, CapitalizeUsername = true, IncludeUsernameNumber = true,
                PlusEmail = "private-mailbox@example.invalid", CatchAllDomain = "private-domain.invalid",
                PlusWebsite = true, CatchAllWebsite = true, AliasProvider = AliasProvider.AddyIo,
            };
            var write = store.SaveAsync(session, first);
            var newest = store.SaveAsync(session, latest);
            Assert(ReferenceEquals(write, newest), "Rapid edits share one pending disk write");
            Assert(await store.LoadAsync(session, cancellation) == latest, "The next generator view sees the pending latest settings");
            Assert(await store.LoadAsync(otherSession, cancellation) is null, "Another account cannot see a pending save");
            session.Lock();
            await store.FlushAsync();
            var persisted = Directory.EnumerateFiles(directory, "*.generator").Single();
            var encrypted = await File.ReadAllTextAsync(persisted, cancellation);
            Assert(encrypted.StartsWith("2.", StringComparison.Ordinal)
                && !encrypted.Contains("private-mailbox", StringComparison.Ordinal)
                && !encrypted.Contains("private-domain", StringComparison.Ordinal),
                "Persisted generator settings are encrypted");
            try
            {
                await store.LoadAsync(session, cancellation);
                throw new InvalidOperationException("A locked session read stored generator settings");
            }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }

            var restarted = new GeneratorOptionsStore(directory);
            using var reopened = Open(account);
            Assert(await restarted.LoadAsync(reopened, cancellation) == latest,
                "The latest settings survive locking during the write and reopening with a new store");
            using var wrongUser = Open(account, Guid.NewGuid());
            await ExpectCrypto(() => restarted.LoadAsync(wrongUser, cancellation));
            var otherPath = Path.Combine(directory, VaultCacheStore.Binding(other) + ".generator");
            File.Copy(persisted, otherPath);
            await ExpectCrypto(() => restarted.LoadAsync(otherSession, cancellation));
            File.Delete(otherPath);

            var normalize = new GeneratorOptions
            {
                StandaloneTab = 9, PasswordTab = -1, PasswordLength = 1000, MinimumDigits = 500, MinimumSymbols = -1,
                WordCount = 1, Separator = "invalid", UsernameType = 9, PlusEmail = "bad\r\n", AliasProvider = (AliasProvider)100,
            };
            await restarted.SaveAsync(otherSession, normalize);
            Assert(await restarted.LoadAsync(otherSession, cancellation) is
                {
                    StandaloneTab: 0, PasswordTab: 0, PasswordLength: 128, MinimumDigits: 128, MinimumSymbols: 0,
                    WordCount: 3, Separator: "-", UsernameType: 0, PlusEmail: null, AliasProvider: AliasProvider.SimpleLogin,
                }, "Out-of-range options are normalized when saved and loaded");

            var queued = restarted.SaveAsync(reopened, latest with { PasswordLength = 48 });
            reopened.Lock();
            await restarted.DeleteAsync(account);
            await queued;
            using var signedInAgain = Open(account);
            Assert(await restarted.LoadAsync(signedInAgain, cancellation) is null && !File.Exists(persisted)
                && await restarted.LoadAsync(otherSession, cancellation) is not null,
                "Signing out wins over queued writes and removes only that account's generator options");

            // Provider keys written by earlier Bytewarden versions remain readable.
            var aliasDirectory = Path.Combine(directory, "legacy-alias");
            Directory.CreateDirectory(aliasDirectory);
            var binding = VaultCacheStore.Binding(account);
            var priorKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 64,
                "Bytewarden alias settings v1"u8.ToArray(), Encoding.UTF8.GetBytes($"{binding}:{user:D}:0"));
            var legacyPath = Path.Combine(aliasDirectory, binding + "-0.alias");
            try
            {
                const string priorJson = """{"version":1,"server":"https://app.simplelogin.io","domain":"","key":"synthetic-legacy-key","trusted":false}""";
                File.WriteAllText(legacyPath, BitwardenCrypto.EncryptMessage(Encoding.UTF8.GetBytes(priorJson), priorKey));
                var aliases = new AliasSettingsStore(aliasDirectory);
                Assert(await aliases.LoadAsync(signedInAgain, AliasProvider.SimpleLogin, cancellation)
                    is { ApiKey: "synthetic-legacy-key", Server: "https://app.simplelogin.io" },
                    "The shared encrypted file reader preserves pre-existing alias settings");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(priorKey);
                File.Delete(legacyPath);
                Directory.Delete(aliasDirectory);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (Directory.Exists(directory))
            {
                foreach (var file in Directory.EnumerateFiles(directory)) File.Delete(file);
                Directory.Delete(directory);
            }
        }
        Console.WriteLine("PASS: generator history clearing, encrypted settings, account isolation, coalesced writes, pending preview, lock/restart, logout and existing alias compatibility.");

        VaultSession Open(AccountProfile profile, Guid? id = null) => new(new BitwardenClient(), profile,
            "synthetic-token", null, new VaultSnapshot(id ?? user, document.RootElement), key.ToArray(), "synthetic");
    }

    private static void CheckClearHistory()
    {
        using var history = new GeneratorHistory();
        history.Add("first-generated-value");
        history.Add("second-generated-value");
        var recent = history.Read();
        Assert(recent.Length == 2 && history.ReadValue(recent[0].Id) == "second-generated-value",
            "Generated history can be read while available");

        history.Clear();
        Assert(history.Read().Length == 0 && recent.All(item => history.ReadValue(item.Id) is null),
            "Clearing history removes both the list and old entry references");
        history.Clear();

        history.Add("fresh-generated-value");
        var fresh = history.Read().Single();
        Assert(fresh.Value == "fresh-generated-value" && fresh.Id > recent[0].Id
            && recent.All(item => history.ReadValue(item.Id) is null), "New values cannot revive cleared entry references");
    }

    private static async Task ExpectCrypto(Func<Task> action)
    {
        try { await action(); }
        catch (CryptographicException) { return; }
        throw new InvalidOperationException("Unbound generator settings were accepted");
    }

    private static void Assert(bool condition, string detail)
    {
        if (!condition) throw new InvalidOperationException(detail);
    }
}
