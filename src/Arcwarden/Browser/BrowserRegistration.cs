using System.Security;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Arcwarden;

internal enum BrowserRegistration { Off, On, Repair, Conflict, Unavailable }
internal enum BrowserFamily { Chromium, Firefox }
internal readonly record struct BrowserRegistrations(BrowserRegistration Chromium, BrowserRegistration Firefox)
{
    public BrowserRegistration this[BrowserFamily family] => family == BrowserFamily.Firefox ? Firefox : Chromium;

    public BrowserRegistration Combined => Chromium == Firefox ? Chromium
        : Chromium == BrowserRegistration.Unavailable || Firefox == BrowserRegistration.Unavailable ? BrowserRegistration.Unavailable
        : BrowserRegistration.Repair;
}

internal static partial class BrowserBridge
{
    private const string ChromeOrigin = "chrome-extension://nngceckbapebfimnlniiiahkandclblb/";
    private const string EdgeOrigin = "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/";
    private const string FirefoxExtension = "{446900e4-71c2-419f-a6a7-df9c091e268b}";
    private const string HostName = "com.8bit.bitwarden";
    private const string ChromeKey = @"Software\Google\Chrome\NativeMessagingHosts\" + HostName;
    private const string EdgeKey = @"Software\Microsoft\Edge\NativeMessagingHosts\" + HostName;
    private const string ChromiumKey = @"Software\Chromium\NativeMessagingHosts\" + HostName;
    private const string FirefoxKey = @"Software\Mozilla\NativeMessagingHosts\" + HostName;
    private static readonly string ManifestDirectory = AppStorage.DefaultDirectory;

    // An execution alias activates the current package with identity and has a
    // stable path across MSIX upgrades. Browsers launch the host from outside the package.
    private static string? NativeHostPath => AppStorage.IsPackaged
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Microsoft", "WindowsApps", AppStorage.IsGitHubPackage
                ? "ArcwardenGitHubBrowserHost.exe" : "ArcwardenBrowserHost.exe")
        : Environment.ProcessPath;

    private sealed record RegistrationTarget(string ManifestPath, string[][] Routes, string AllowlistName, string[] AllowedExtensions);
    private static readonly RegistrationTarget Chromium = new(Path.Combine(ManifestDirectory, "browser-host.json"),
        [[ChromeKey], [EdgeKey, ChromiumKey, ChromeKey]], "allowed_origins", [ChromeOrigin, EdgeOrigin]);
    private static readonly RegistrationTarget Firefox = new(Path.Combine(ManifestDirectory, "firefox-host.json"),
        [[FirefoxKey]], "allowed_extensions", [FirefoxExtension]);

    private sealed record RegistryValue(object Value, RegistryValueKind Kind)
    {
        public string? Path => Value as string;
    }

    public static BrowserRegistrations Read() => new(Read(Chromium), Read(Firefox));

    private static RegistrationTarget Target(BrowserFamily family) => family == BrowserFamily.Firefox ? Firefox : Chromium;

    private static BrowserRegistration Read(RegistrationTarget target)
    {
        try
        {
            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            return Read(target, user);
        }
        catch (Exception error) when (RegistrationError(error)) { return BrowserRegistration.Unavailable; }
    }

    private static BrowserRegistration Read(RegistrationTarget target, RegistryKey user)
    {
        // The switch reflects Arcwarden's per-user registrations. A foreign
        // fallback only matters when Arcwarden is about to claim a route.
        var owned = target.Routes.Count(route => IsOwned(ReadValue(user, route[0]), target));
        if (owned == 0) return BrowserRegistration.Off;
        return owned == target.Routes.Length && IsLiveManifest(target.ManifestPath, target)
            ? BrowserRegistration.On : BrowserRegistration.Repair;
    }

    private static bool HasConflict(RegistrationTarget target, RegistryKey user)
    {
        foreach (var route in target.Routes)
        {
            var direct = ReadValue(user, route[0]);
            if (IsOwned(direct, target)) continue;

            // Edge checks its per-user Chromium and Chrome fallbacks before
            // looking at the 32-bit and 64-bit machine registrations.
            var effective = direct ?? route.Skip(1).Select(path => ReadValue(user, path)).FirstOrDefault(value => value is not null)
                ?? ReadMachineFallback(route);
            if (effective is not null && !IsOwned(effective, target)
                && (effective.Path is null || IsLiveManifest(effective.Path))) return true;
        }
        return false;
    }

    private static RegistryValue? ReadMachineFallback(string[] route)
    {
        foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            foreach (var path in route)
                if (ReadValue(machine, path) is { } value) return value;
        }
        return null;
    }

    private static bool IsOwned(RegistryValue? value, RegistrationTarget target) =>
        value is { Kind: RegistryValueKind.String } && StringComparer.OrdinalIgnoreCase.Equals(value.Path, target.ManifestPath);

    private static RegistryValue? ReadValue(RegistryKey root, string path)
    {
        using var key = root.OpenSubKey(path);
        var value = key?.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return value is null ? null : new(value, key!.GetValueKind(""));
    }

    // Unreadable or remote foreign entries require confirmation. Inspecting a
    // registration should not open a network share or launch the registered host.
    private static bool IsLiveManifest(string? path, RegistrationTarget? owned = null)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            if (!IsLocalPath(path)) return owned is null;
            using var file = File.OpenRead(path!);
            if (file.Length > 64 * 1024) return owned is null;
            using var document = JsonDocument.Parse(file);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || ReadString(root, "path") is not { Length: > 0 } executable
                || ReadString(root, "name") != HostName || ReadString(root, "type") != "stdio") return false;
            if (!Path.IsPathRooted(executable)) executable = Path.Combine(Path.GetDirectoryName(path!)!, executable);
            if (!IsLocalPath(executable)) return owned is null;
            if (owned is not null &&
                (!StringComparer.OrdinalIgnoreCase.Equals(executable, NativeHostPath)
                 || !root.TryGetProperty(owned.AllowlistName, out var ids) || ids.ValueKind != JsonValueKind.Array
                 || !ids.EnumerateArray().All(id => id.ValueKind == JsonValueKind.String)
                 || !ids.EnumerateArray().Select(id => id.GetString()).ToHashSet(StringComparer.Ordinal).SetEquals(owned.AllowedExtensions)))
                return false;
            return !File.GetAttributes(executable).HasFlag(FileAttributes.Directory);
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException or JsonException) { return false; }
        catch (Exception error) when (RegistrationError(error)) { return owned is null; }
    }

    private static string? ReadString(JsonElement root, string key) =>
        root.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool IsLocalPath(string? path) => path is { Length: >= 3 } && char.IsAsciiLetter(path[0])
        && path[1] == ':' && path[2] is '\\' or '/' && Path.IsPathFullyQualified(path)
        && new DriveInfo(path[..2]).DriveType is DriveType.Fixed or DriveType.Removable or DriveType.Ram;

    public static BrowserRegistration Set(bool enabled, bool replaceExisting = false)
    {
        try
        {
            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            return Set(user, [Chromium, Firefox], enabled, replaceExisting);
        }
        catch (Exception error) when (RegistrationError(error)) { return BrowserRegistration.Unavailable; }
    }

    private static BrowserRegistration Set(RegistryKey user, RegistrationTarget[] targets, bool enabled, bool replaceExisting)
    {
        var previous = targets.SelectMany(target => target.Routes.Select(route =>
            (Target: target, Key: route[0], Value: ReadValue(user, route[0])))).ToArray();
        if (enabled && !replaceExisting && targets.Any(target => HasConflict(target, user)))
            return BrowserRegistration.Conflict;
        if (enabled)
            foreach (var target in targets) WriteManifest(target);

        var changed = new List<(RegistrationTarget Target, string Key, RegistryValue? Value)>();
        try
        {
            foreach (var (target, path, value) in previous)
            {
                if (!enabled && !IsOwned(value, target)) continue;
                if (!SameValue(ReadValue(user, path), value)) throw new IOException("Browser registration changed during update.");
                if (enabled && IsOwned(value, target)) continue;
                if (enabled)
                {
                    using var key = user.CreateSubKey(path);
                    key.SetValue(null, target.ManifestPath, RegistryValueKind.String);
                }
                else
                {
                    for (var pass = 0; pass < 2; pass++)
                    {
                        using (var key = user.OpenSubKey(path, writable: true))
                            key?.DeleteValue("", throwOnMissingValue: false);
                        DeleteIfEmptySubKey(user, path);
                        if (!IsOwned(ReadValue(user, path), target)) break;
                    }
                }
                changed.Add((target, path, value));
            }

            var expected = enabled ? BrowserRegistration.On : BrowserRegistration.Off;
            if (targets.Any(target => Read(target, user) != expected))
                throw new IOException("Browser registration did not take effect.");
            if (!enabled)
            {
                foreach (var target in targets)
                {
                    try { File.Delete(target.ManifestPath); }
                    catch (Exception cleanup) when (RegistrationError(cleanup)) { }
                }
            }
            return expected;
        }
        catch (Exception error) when (RegistrationError(error))
        {
            foreach (var (target, path, value) in changed.AsEnumerable().Reverse())
            {
                try
                {
                    var current = ReadValue(user, path);
                    if (enabled ? !IsOwned(current, target) : current is not null) continue;
                    using var key = user.CreateSubKey(path);
                    if (value is null) key.DeleteValue("", throwOnMissingValue: false);
                    else key.SetValue(null, value.Value, value.Kind);
                }
                catch (Exception rollback) when (RegistrationError(rollback)) { }
            }
            return BrowserRegistration.Unavailable;
        }
    }

    private static bool SameValue(RegistryValue? current, RegistryValue? previous) =>
        current?.Kind == previous?.Kind && System.Collections.StructuralComparisons.StructuralEqualityComparer.Equals(current?.Value, previous?.Value);

    private static void WriteManifest(RegistrationTarget target)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(target.ManifestPath)!);
        var manifest = new JsonObject
        {
            ["name"] = HostName,
            ["description"] = "Arcwarden Windows Hello bridge",
            ["path"] = NativeHostPath ?? throw new IOException("Arcwarden executable path is unavailable."),
            ["type"] = "stdio",
            [target.AllowlistName] = new JsonArray(target.AllowedExtensions.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
        };
        var temporary = target.ManifestPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, manifest.ToJsonString());
            File.Move(temporary, target.ManifestPath, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    private static void DeleteIfEmptySubKey(RegistryKey root, string path)
    {
        try
        {
            using var key = root.OpenSubKey(path, writable: false);
            if (key is null || key.ValueCount != 0 || key.SubKeyCount != 0) return;
        }
        catch (Exception error) when (RegistrationError(error)) { return; }

        try { root.DeleteSubKey(path, throwOnMissingSubKey: false); }
        catch (Exception error) when (RegistrationError(error)) { }
    }

    private static bool RegistrationError(Exception error) =>
        error is IOException or UnauthorizedAccessException or SecurityException or ArgumentException or NotSupportedException;
}
