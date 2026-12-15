using System.Runtime.InteropServices;
using Windows.Storage;

namespace Arcwarden;

internal static partial class AppStorage
{
    internal const string PreferencesFileName = "preferences.json";
    private const int ErrorInsufficientBuffer = 122;

    internal static bool IsPackaged { get; } = HasPackageIdentity();
    internal static string? PackageFamilyName { get; } = IsPackaged ? Windows.ApplicationModel.Package.Current.Id.FamilyName : null;
    internal static bool IsGitHubPackage { get; } = IsPackaged &&
        Windows.ApplicationModel.Package.Current.Id.Name == "TonyBlu.Arcwarden.GitHub";
    internal static string DefaultDirectory { get; } = IsPackaged
        ? ApplicationData.Current.LocalFolder.Path
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Arcwarden");
    internal static string DirectoryPath { get; } = IsPackaged ? DefaultDirectory : ResolveUnpackagedDirectory();

    private static bool HasPackageIdentity()
    {
        uint length = 0;
        return GetCurrentPackageFullName(ref length, 0) == ErrorInsufficientBuffer;
    }

    [LibraryImport("kernel32.dll")]
    private static partial int GetCurrentPackageFullName(ref uint length, nint packageFullName);

    private static string ResolveUnpackagedDirectory()
    {
        var path = Environment.GetEnvironmentVariable("ARCWARDEN_APPDATA_DIR");
        return path is not null && Path.IsPathFullyQualified(path) ? Path.GetFullPath(path) : DefaultDirectory;
    }
}
