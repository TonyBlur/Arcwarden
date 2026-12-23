using System.Globalization;

namespace Arcwarden.Core;

public readonly record struct StorageHygieneReport(int RemovedTempFiles, int RemovedOrphanFiles, int RemovedCacheDirectories = 0);

public static class StorageHygiene
{
    internal static readonly TimeSpan DefaultStaleTempAge = TimeSpan.FromMinutes(5);

    public static StorageHygieneReport PruneOrphans(
        string appDataDirectory,
        IReadOnlyList<AccountProfile> accounts,
        TimeSpan? staleTempAge = null,
        DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(appDataDirectory) || !Path.IsPathFullyQualified(appDataDirectory))
            return default;
        var root = Path.GetFullPath(appDataDirectory);
        if (!Directory.Exists(root)) return default;

        var activeBindings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var activeAvatars = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var account in accounts)
        {
            if (account is null || !account.IsValid()) continue;
            activeBindings.Add(VaultCacheStore.Binding(account));
            if (account.AvatarId is { } avatar && avatar != Guid.Empty)
                activeAvatars.Add(avatar.ToString("N", CultureInfo.InvariantCulture));
        }

        var cutoff = (now ?? DateTimeOffset.UtcNow) - (staleTempAge ?? DefaultStaleTempAge);
        var removedTemp = 0;
        var removedOrphans = 0;

        removedTemp += PruneStaleTempFiles(root, cutoff, knownPrefixOnly: true);
        PruneDirectory(Path.Combine(root, "vaults"), cutoff, fileName => IsOrphanVaultFile(fileName, activeBindings),
            ref removedTemp, ref removedOrphans, removeWhenEmpty: false);
        PruneDirectory(Path.Combine(root, "generator"), cutoff, fileName => IsOrphanGeneratorFile(fileName, activeBindings),
            ref removedTemp, ref removedOrphans, removeWhenEmpty: true);
        PruneDirectory(Path.Combine(root, "aliases"), cutoff, fileName => IsOrphanAliasFile(fileName, activeBindings),
            ref removedTemp, ref removedOrphans, removeWhenEmpty: true);
        PruneDirectory(Path.Combine(root, "avatars"), cutoff, fileName => IsOrphanAvatarFile(fileName, activeAvatars),
            ref removedTemp, ref removedOrphans, removeWhenEmpty: true);
        PruneDirectory(Path.Combine(root, "hello"), cutoff, fileName => IsOrphanHelloFile(fileName, activeBindings),
            ref removedTemp, ref removedOrphans, removeWhenEmpty: true);
        var removedCaches = TryDeleteTreeWithoutReparsePoints(Path.Combine(root, "DuoWebView")) ? 1 : 0;

        return new(removedTemp, removedOrphans, removedCaches);
    }

    private static int PruneStaleTempFiles(string directory, DateTimeOffset cutoff, bool knownPrefixOnly)
    {
        var removed = 0;
        foreach (var path in SafeEnumerateFiles(directory, "*.tmp"))
        {
            var name = Path.GetFileName(path);
            if (knownPrefixOnly && !IsKnownRootTempFile(name)) continue;
            if (!IsStale(path, cutoff)) continue;
            if (TryDeleteFile(path)) removed++;
        }
        return removed;
    }

    private static void PruneDirectory(string directory, DateTimeOffset cutoff, Func<string, bool> isOrphan,
        ref int removedTemp, ref int removedOrphans, bool removeWhenEmpty)
    {
        if (!Directory.Exists(directory)) return;
        foreach (var path in SafeEnumerateFiles(directory, "*"))
        {
            var name = Path.GetFileName(path);
            if (name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
            {
                if (IsStale(path, cutoff) && TryDeleteFile(path)) removedTemp++;
                continue;
            }
            if (isOrphan(name) && TryDeleteFile(path)) removedOrphans++;
        }
        if (removeWhenEmpty) TryDeleteEmptyDirectory(directory);
    }

    private static bool IsKnownRootTempFile(string name) =>
        (name.StartsWith("preferences.json.", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("browser-host.json.", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("firefox-host.json.", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("crash.log.", StringComparison.OrdinalIgnoreCase))
        && name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);

    private static bool IsOrphanVaultFile(string name, HashSet<string> activeBindings)
    {
        ReadOnlySpan<char> span = name;
        if (span.EndsWith(".vault.revoked", StringComparison.OrdinalIgnoreCase))
            span = span[..^".vault.revoked".Length];
        else if (span.EndsWith(".vault", StringComparison.OrdinalIgnoreCase))
            span = span[..^".vault".Length];
        else
            return false;
        return IsHexHash(span, 64) && !activeBindings.Contains(span.ToString());
    }

    private static bool IsOrphanGeneratorFile(string name, HashSet<string> activeBindings)
    {
        ReadOnlySpan<char> span = name;
        if (!span.EndsWith(".generator", StringComparison.OrdinalIgnoreCase)) return false;
        span = span[..^".generator".Length];
        return IsHexHash(span, 64) && !activeBindings.Contains(span.ToString());
    }

    private static bool IsOrphanAliasFile(string name, HashSet<string> activeBindings)
    {
        ReadOnlySpan<char> span = name;
        if (!span.EndsWith(".alias", StringComparison.OrdinalIgnoreCase)) return false;
        span = span[..^".alias".Length];
        var dash = span.IndexOf('-');
        if (dash != 64 || dash + 1 >= span.Length) return false;
        var binding = span[..64];
        var slot = span[(dash + 1)..];
        foreach (var ch in slot)
            if (!char.IsAsciiDigit(ch)) return false;
        return IsHexHash(binding, 64) && !activeBindings.Contains(binding.ToString());
    }

    private static bool IsOrphanAvatarFile(string name, HashSet<string> activeAvatars)
    {
        ReadOnlySpan<char> span = name;
        if (!span.EndsWith(".png", StringComparison.OrdinalIgnoreCase)) return false;
        span = span[..^".png".Length];
        return IsHexHash(span, 32) && !activeAvatars.Contains(span.ToString());
    }

    private static bool IsOrphanHelloFile(string name, HashSet<string> activeBindings)
    {
        ReadOnlySpan<char> span = name;
        if (!span.EndsWith(".hello", StringComparison.OrdinalIgnoreCase)) return false;
        span = span[..^".hello".Length];
        return IsHexHash(span, 64) && !activeBindings.Contains(span.ToString());
    }

    private static bool IsHexHash(ReadOnlySpan<char> value, int expectedLength)
    {
        if (value.Length != expectedLength) return false;
        foreach (var ch in value)
            if (!Uri.IsHexDigit(ch)) return false;
        return true;
    }

    private static bool IsStale(string path, DateTimeOffset cutoff)
    {
        try { return new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero) <= cutoff; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }

    private static IEnumerable<string> SafeEnumerateFiles(string directory, string pattern)
    {
        try { return Directory.GetFiles(directory, pattern, SearchOption.TopDirectoryOnly); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return []; }
    }

    private static bool TryDeleteFile(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
            File.Delete(path);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }

    private static void TryDeleteEmptyDirectory(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return;
            if (!Directory.EnumerateFileSystemEntries(path).Any()) Directory.Delete(path);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }

    public static bool TryDeleteTreeWithoutReparsePoints(string path)
    {
        if (!Directory.Exists(path)) return false;
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
            var allRemoved = true;
            foreach (var directory in Directory.GetDirectories(path))
            {
                if (!TryDeleteTreeWithoutReparsePoints(directory)) allRemoved = false;
            }
            foreach (var file in Directory.GetFiles(path))
            {
                if (!TryDeleteFile(file)) allRemoved = false;
            }
            if (!allRemoved) return false;
            Directory.Delete(path, recursive: false);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }
}
