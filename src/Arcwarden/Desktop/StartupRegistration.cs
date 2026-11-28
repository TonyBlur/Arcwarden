using System.Runtime.InteropServices;
using System.Security;
using Microsoft.Win32;
using Windows.ApplicationModel;

namespace Arcwarden;

internal enum StartupState
{
    Off,
    On,
    OtherInstallation,
    WindowsManagedOff,
    WindowsManagedOn,
    Unavailable,
}

internal static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string EntryName = "Arcwarden.Desktop";
    private static readonly string Command = $"\"{Environment.ProcessPath}\"";

    private const string StartupTaskId = "ArcwardenStartup";

    public static Task<StartupState> ReadAsync() =>
        AppStorage.IsPackaged ? ReadPackagedAsync(null) : Task.FromResult(ReadRegistry());

    public static Task<StartupState> SetAsync(bool enabled) =>
        AppStorage.IsPackaged ? ReadPackagedAsync(enabled) : Task.FromResult(SetRegistry(enabled));

    private static async Task<StartupState> ReadPackagedAsync(bool? enabled)
    {
        try
        {
            var task = await StartupTask.GetAsync(StartupTaskId);
            var state = task.State;
            if (enabled == true && state == StartupTaskState.Disabled)
                state = await task.RequestEnableAsync();
            else if (enabled == false && state == StartupTaskState.Enabled)
            {
                task.Disable();
                state = task.State;
            }

            return state switch
            {
                StartupTaskState.Disabled => StartupState.Off,
                StartupTaskState.Enabled => StartupState.On,
                StartupTaskState.DisabledByUser or StartupTaskState.DisabledByPolicy => StartupState.WindowsManagedOff,
                StartupTaskState.EnabledByPolicy => StartupState.WindowsManagedOn,
                _ => StartupState.Unavailable,
            };
        }
        catch (Exception error) when (error is COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            return StartupState.Unavailable;
        }
    }

    private static StartupState ReadRegistry()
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

    private static StartupState SetRegistry(bool enabled)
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
