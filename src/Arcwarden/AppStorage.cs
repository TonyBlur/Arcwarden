namespace Arcwarden;

internal static class AppStorage
{
    internal static string DefaultDirectory { get; } = ResolveDefaultDirectory();
    internal static string DirectoryPath { get; } = ResolveOverride() ?? DefaultDirectory;

    private static string ResolveDefaultDirectory()
    {
        var localData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var current = Path.Combine(localData, "Arcwarden");
        var legacy = Path.Combine(localData, "Bytewarden");
        // Use an existing profile in place to keep its encrypted data and browser registration.
        return !Directory.Exists(current) && Directory.Exists(legacy) ? legacy : current;
    }

    private static string? ResolveOverride()
    {
        foreach (var name in new[] { "ARCWARDEN_APPDATA_DIR", "BYTEWARDEN_APPDATA_DIR" })
        {
            var path = Environment.GetEnvironmentVariable(name);
            if (path is not null && Path.IsPathFullyQualified(path)) return Path.GetFullPath(path);
        }
        return null;
    }
}
