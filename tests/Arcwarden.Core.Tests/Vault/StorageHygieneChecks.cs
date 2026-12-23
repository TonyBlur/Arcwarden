using Arcwarden.Core;

internal static class StorageHygieneChecks
{
    public static void Run()
    {
        var root = Path.Combine(Path.GetTempPath(), "arcwarden-hygiene-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var activeAvatar = Guid.NewGuid();
            var orphanAvatar = Guid.NewGuid();
            var active = new AccountProfile(Guid.NewGuid(), "active@example.invalid", AccountServer.UnitedStates, "https://vault.bitwarden.com")
            {
                AvatarId = activeAvatar,
            };
            var removed = new AccountProfile(Guid.NewGuid(), "removed@example.invalid", AccountServer.UnitedStates, "https://vault.bitwarden.com");

            var activeHash = VaultCacheStore.Binding(active);
            var removedHash = VaultCacheStore.Binding(removed);

            var vaults = Path.Combine(root, "vaults");
            var generator = Path.Combine(root, "generator");
            var aliases = Path.Combine(root, "aliases");
            var avatars = Path.Combine(root, "avatars");
            var hello = Path.Combine(root, "hello");
            var duoCache = Path.Combine(root, "DuoWebView", "EBWebView", "Default");
            Directory.CreateDirectory(vaults);
            Directory.CreateDirectory(generator);
            Directory.CreateDirectory(aliases);
            Directory.CreateDirectory(avatars);
            Directory.CreateDirectory(hello);
            Directory.CreateDirectory(duoCache);

            var now = DateTimeOffset.UtcNow;
            var staleTime = (now - TimeSpan.FromMinutes(10)).UtcDateTime;
            var freshTime = (now - TimeSpan.FromSeconds(15)).UtcDateTime;

            string Write(string path, DateTime? timestamp = null)
            {
                File.WriteAllText(path, "fixture");
                if (timestamp is { } dt) File.SetLastWriteTimeUtc(path, dt);
                return path;
            }

            // Active files (must be preserved)
            var activeVault = Write(Path.Combine(vaults, activeHash + ".vault"));
            var activeGen = Write(Path.Combine(generator, activeHash + ".generator"));
            var activeAlias = Write(Path.Combine(aliases, activeHash + "-0.alias"));
            var activeAvatarFile = Write(Path.Combine(avatars, $"{activeAvatar:N}.png"));
            var activeHelloFile = Write(Path.Combine(hello, activeHash + ".hello"));
            var userNote = Write(Path.Combine(root, "my-export-notes.tmp"), staleTime);
            var freshRootTemp = Write(Path.Combine(root, "preferences.json.1234.tmp"), freshTime);
            var freshVaultTemp = Write(Path.Combine(vaults, activeHash + ".vault.abcd.tmp"), freshTime);

            // Stale temp & orphaned account files (must be removed)
            var staleRootTemp = Write(Path.Combine(root, "preferences.json.deadbeef.tmp"), staleTime);
            var staleHostTemp = Write(Path.Combine(root, "browser-host.json.deadbeef.tmp"), staleTime);
            var staleVaultTemp = Write(Path.Combine(vaults, activeHash + ".vault.old.tmp"), staleTime);
            var orphanVault = Write(Path.Combine(vaults, removedHash + ".vault"));
            var orphanRevoked = Write(Path.Combine(vaults, removedHash + ".vault.revoked"));
            var orphanGen = Write(Path.Combine(generator, removedHash + ".generator"));
            var orphanAlias = Write(Path.Combine(aliases, removedHash + "-2.alias"));
            var orphanAvatarFile = Write(Path.Combine(avatars, $"{orphanAvatar:N}.png"));
            var orphanHelloFile = Write(Path.Combine(hello, removedHash + ".hello"));
            Write(Path.Combine(duoCache, "Local State"), staleTime);

            var report = StorageHygiene.PruneOrphans(root, [active], now: now);
            Check(report.RemovedTempFiles == 3 && report.RemovedOrphanFiles == 6 && report.RemovedCacheDirectories == 1,
                $"Expected 3 stale temp files, 6 orphan files, and 1 cache directory removed, got temp={report.RemovedTempFiles}, orphans={report.RemovedOrphanFiles}, caches={report.RemovedCacheDirectories}.");
            Check(!Directory.Exists(Path.Combine(root, "DuoWebView")), "Transient DuoWebView cache directory must be removed on startup.");

            foreach (var kept in new[] { activeVault, activeGen, activeAlias, activeAvatarFile, activeHelloFile, userNote, freshRootTemp, freshVaultTemp })
                Check(File.Exists(kept), $"Active or unrecognized file must be preserved: {Path.GetFileName(kept)}");
            foreach (var gone in new[] { staleRootTemp, staleHostTemp, staleVaultTemp, orphanVault, orphanRevoked, orphanGen, orphanAlias, orphanAvatarFile, orphanHelloFile })
                Check(!File.Exists(gone), $"Orphan or stale temp file must be removed: {Path.GetFileName(gone)}");

            // Removing all accounts cleans remaining account caches and removes now-empty optional subdirectories.
            var afterSignOut = StorageHygiene.PruneOrphans(root, [], now: now);
            Check(afterSignOut.RemovedOrphanFiles == 5 && !Directory.Exists(avatars) && !Directory.Exists(aliases) && !Directory.Exists(generator) && !Directory.Exists(hello),
                "Empty optional subdirectories must be pruned after their last orphan files are removed.");

            Console.WriteLine("PASS: startup storage hygiene prunes stale temp files and orphaned vault, generator, alias and avatar files while preserving active data.");
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
