using System.Security;
using Microsoft.Win32;

namespace Arcwarden;

internal enum StartupState
{
    Off,
    On,
    OtherInstallation,
    Unavailable,
}

internal static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    // Reuse the existing Windows startup entry when replacing an installation.
    private const string EntryName = "Bytewarden.Desktop";
    private static readonly string Command = $"\"{Environment.ProcessPath}\"";

    public static StartupState Read()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey);
            return Inspect(key);
        }
        catch (Exception error) when (error is SecurityException or IOException or UnauthorizedAccessException)
        {
            return StartupState.Unavailable;
        }
    }

    public static StartupState Set(bool enabled)
    {
        try
        {
            using var key = enabled ? Registry.CurrentUser.CreateSubKey(RunKey) : Registry.CurrentUser.OpenSubKey(RunKey, writable: true);
            var state = Inspect(key);
            if (state is StartupState.OtherInstallation) return state;
            if (enabled)
            {
                if (key is null) return StartupState.Unavailable;
                key.SetValue(EntryName, Command, RegistryValueKind.String);
            }
            else if (state is StartupState.On)
            {
                key!.DeleteValue(EntryName, throwOnMissingValue: false);
            }
            return Inspect(key);
        }
        catch (Exception error) when (error is SecurityException or IOException or UnauthorizedAccessException)
        {
            return StartupState.Unavailable;
        }
    }

    private static StartupState Inspect(RegistryKey? key)
    {
        var existing = key?.GetValue(EntryName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return existing switch
        {
            null => StartupState.Off,
            string command when string.Equals(command, Command, StringComparison.OrdinalIgnoreCase) => StartupState.On,
            _ => StartupState.OtherInstallation,
        };
    }
}
