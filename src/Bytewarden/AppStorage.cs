namespace Bytewarden;

internal static class AppStorage
{
    internal static string DirectoryPath { get; } = Resolve();
    private static string Resolve()
    {
        var custom = Environment.GetEnvironmentVariable("BYTEWARDEN_APPDATA_DIR");
        return !string.IsNullOrWhiteSpace(custom) && Path.IsPathFullyQualified(custom)
            ? Path.GetFullPath(custom)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bytewarden");
    }
}
