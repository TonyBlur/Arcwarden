using System.IO.MemoryMappedFiles;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hosting.Persistence;

namespace Arcwarden;

internal static class Program
{
    private static readonly string InstanceName = AppStorage.PackageFamilyName is { } family
        ? $@"Local\Arcwarden.Desktop.{family}" : @"Local\Arcwarden.Desktop.120bd8599c7440a0";
    private static readonly string ActionMapName = InstanceName + ".Action";
    private static MemoryMappedFile? _actionChannel;
    private static JumpListAction? _initialJumpAction;

    internal static EventWaitHandle ActivationRequest { get; private set; } = null!;

    internal static bool PasskeyActivation { get; private set; }

    internal static JumpListAction? ConsumePendingJumpAction()
    {
        var initial = _initialJumpAction;
        if (initial is not null)
        {
            _initialJumpAction = null;
            return initial;
        }
        return TaskbarJumpList.ReadAndClearCrossProcessAction(_actionChannel);
    }

    [STAThread]
    private static void Main(string[] args)
    {
        if (BrowserBridge.TryRunNativeHost(args)) return;
        PasskeyActivation = AppStorage.IsPackaged && args.Contains(WindowsPasskeyRegistration.ActivationArgument, StringComparer.Ordinal);
        var requestedAction = TaskbarJumpList.Parse(args);
        using var instance = new Mutex(initiallyOwned: true, InstanceName, out var isPrimary);
        using var activation = new EventWaitHandle(false, EventResetMode.AutoReset, InstanceName + ".Activate");
        if (!isPrimary)
        {
            if (requestedAction is { } action)
                TaskbarJumpList.WriteCrossProcessAction(ActionMapName, action);
            if (!PasskeyActivation) activation.Set();
            return;
        }

        _initialJumpAction = requestedAction;
        try { _actionChannel = MemoryMappedFile.CreateOrOpen(ActionMapName, 64); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }

        ActivationRequest = activation;
        CrashGuard.Install(AppStorage.DirectoryPath);
        if (AppStorage.IsPackaged || !StringComparer.OrdinalIgnoreCase.Equals(AppStorage.DirectoryPath, AppStorage.DefaultDirectory))
            ReactorApp.WindowPersistenceStore = new JsonFileStore(Path.Combine(AppStorage.DirectoryPath, "reactor-windows.json"));
        ReactorApp.WindowOpened += static (_, window) =>
        {
            // Custom WinUI behaviors attach Composition visuals, clips, and event lifetimes
            // directly to native controls; disable Reactor's cross-unmount control pool so
            // recycled controls never leak visuals or handlers onto reused slots.
            window.Host.Reconciler.Pool.Enabled = false;
            window.Host.Reconciler.Pool.Clear();
        };
        try
        {
            ReactorApp.Run(_ =>
            {
                CrashGuard.AttachWinUI();
                var preferences = Preferences.Load(out var loadedFromDisk);
                if (loadedFromDisk)
                    Task.Run(() => Arcwarden.Core.StorageHygiene.PruneOrphans(AppStorage.DirectoryPath, preferences.Accounts));
                ReactorApp.OpenWindow(new WindowSpec
                {
                    Title = "Arcwarden",
                    Width = 1140,
                    Height = 740,
                    MinWidth = 420,
                    MinHeight = 500,
                    ActivateOnOpen = false,
                    Backdrop = BackdropChoice.Of(preferences.WindowBackdrop),
                    Icon = WindowIcon.FromPath(AssetPath("Arcwarden.ico")),
                }.WithPersistence("Arcwarden.MainWindow"), () => new VaultWindow(preferences));
            });
        }
        finally
        {
            _actionChannel?.Dispose();
            _actionChannel = null;
        }
    }

    internal static string AssetPath(string name) => Path.Combine(AppContext.BaseDirectory, "Assets", name);
}
