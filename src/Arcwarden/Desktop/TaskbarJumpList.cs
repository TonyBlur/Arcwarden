using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Text;
using Windows.UI.StartScreen;

namespace Arcwarden;

internal enum JumpListAction { NewLogin, Generator, Settings, LockAll }

internal static class TaskbarJumpList
{
    private const string ArgNewLogin = "--jump-new-login";
    private const string ArgGenerator = "--jump-generator";
    private const string ArgSettings = "--jump-settings";
    private const string ArgLockAll = "--jump-lock-all";

    private static string? _lastLanguage;

    public static JumpListAction? Parse(string[] args)
    {
        foreach (var arg in args)
        {
            if (TryParseToken(arg) is { } action) return action;
        }
        return null;
    }

    public static JumpListAction? TryParseToken(string? token) => token?.Trim() switch
    {
        ArgNewLogin => JumpListAction.NewLogin,
        ArgGenerator => JumpListAction.Generator,
        ArgSettings => JumpListAction.Settings,
        ArgLockAll => JumpListAction.LockAll,
        _ => null,
    };

    public static string ToArgument(JumpListAction action) => action switch
    {
        JumpListAction.NewLogin => ArgNewLogin,
        JumpListAction.Generator => ArgGenerator,
        JumpListAction.Settings => ArgSettings,
        JumpListAction.LockAll => ArgLockAll,
        _ => "",
    };

    public static void WriteCrossProcessAction(string mapName, JumpListAction action)
    {
        try
        {
            using var map = MemoryMappedFile.CreateOrOpen(mapName, 64);
            using var view = map.CreateViewAccessor(0, 64, MemoryMappedFileAccess.Write);
            var bytes = Encoding.ASCII.GetBytes(ToArgument(action));
            var length = Math.Min(bytes.Length, 60);
            view.WriteArray(4, bytes, 0, length);
            Thread.MemoryBarrier();
            view.Write(0, length);
        }
        catch (Exception error) when (error is FileNotFoundException or IOException or UnauthorizedAccessException) { }
    }

    public static JumpListAction? ReadAndClearCrossProcessAction(MemoryMappedFile? map)
    {
        if (map is null) return null;
        try
        {
            using var view = map.CreateViewAccessor(0, 64, MemoryMappedFileAccess.ReadWrite);
            var length = view.ReadInt32(0);
            if (length is <= 0 or > 60) return null;
            Thread.MemoryBarrier();
            var bytes = new byte[length];
            view.ReadArray(4, bytes, 0, length);
            view.Write(0, 0);
            return TryParseToken(Encoding.ASCII.GetString(bytes));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return null;
        }
    }

    public static void SyncForLanguage(UiText t, string languageKey)
    {
        if (!AppStorage.IsPackaged) return;
        if (string.Equals(_lastLanguage, languageKey, StringComparison.OrdinalIgnoreCase)) return;
        _lastLanguage = languageKey;
        var newLoginLabel = t.Get("Shortcuts.NewLogin");
        var generatorLabel = t.Get("Shortcuts.OpenGenerator");
        var settingsLabel = t.Get("Shortcuts.OpenSettings");
        var lockAllLabel = t.Get("Accounts.LockAllVaults");
        CrashGuard.Run("TaskbarJumpList.Sync", async () =>
        {
            try
            {
                if (!JumpList.IsSupported()) return;
                var jumpList = await JumpList.LoadCurrentAsync();
                jumpList.SystemGroupKind = JumpListSystemGroupKind.None;
                jumpList.Items.Clear();
                jumpList.Items.Add(CreateItem(ArgNewLogin, newLoginLabel, "ms-appx:///Assets/JumpList/NewLogin.png"));
                jumpList.Items.Add(CreateItem(ArgGenerator, generatorLabel, "ms-appx:///Assets/JumpList/Generator.png"));
                jumpList.Items.Add(CreateItem(ArgSettings, settingsLabel, "ms-appx:///Assets/JumpList/Settings.png"));
                jumpList.Items.Add(CreateItem(ArgLockAll, lockAllLabel, "ms-appx:///Assets/JumpList/LockAll.png"));
                await jumpList.SaveAsync();
            }
            catch (Exception error) when (error is COMException or UnauthorizedAccessException or IOException or FileNotFoundException) { }
        });
    }

    private static JumpListItem CreateItem(string arguments, string displayName, string logoUri)
    {
        var item = JumpListItem.CreateWithArguments(arguments, displayName);
        item.Description = displayName;
        item.Logo = new Uri(logoUri);
        return item;
    }
}
