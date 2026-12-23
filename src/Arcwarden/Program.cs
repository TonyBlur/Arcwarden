using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hosting.Persistence;

namespace Arcwarden;

internal static class Program
{
    private static readonly string InstanceName = AppStorage.PackageFamilyName is { } family
        ? $@"Local\Arcwarden.Desktop.{family}" : @"Local\Arcwarden.Desktop.120bd8599c7440a0";
    internal static EventWaitHandle ActivationRequest { get; private set; } = null!;

    internal static bool PasskeyActivation { get; private set; }

    [STAThread]
    private static void Main(string[] args)
    {
        if (BrowserBridge.TryRunNativeHost(args)) return;
        PasskeyActivation = AppStorage.IsPackaged && args.Contains(WindowsPasskeyRegistration.ActivationArgument, StringComparer.Ordinal);
        using var instance = new Mutex(initiallyOwned: true, InstanceName, out var isPrimary);
        using var activation = new EventWaitHandle(false, EventResetMode.AutoReset, InstanceName + ".Activate");
        if (!isPrimary)
        {
            if (!PasskeyActivation) activation.Set();
            return;
        }

        ActivationRequest = activation;
        CrashGuard.Install(AppStorage.DirectoryPath);
        if (AppStorage.IsPackaged || !StringComparer.OrdinalIgnoreCase.Equals(AppStorage.DirectoryPath, AppStorage.DefaultDirectory))
            ReactorApp.WindowPersistenceStore = new JsonFileStore(Path.Combine(AppStorage.DirectoryPath, "reactor-windows.json"));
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
                MinWidth = 870,
                MinHeight = 560,
                ActivateOnOpen = false,
                Backdrop = BackdropChoice.Of(preferences.WindowBackdrop),
                Icon = WindowIcon.FromPath(AssetPath("Arcwarden.ico")),
            }.WithPersistence("Arcwarden.MainWindow"), () => new VaultWindow(preferences));
        });
    }

    internal static string AssetPath(string name) => Path.Combine(AppContext.BaseDirectory, "Assets", name);
}
