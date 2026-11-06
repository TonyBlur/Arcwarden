using Microsoft.UI.Reactor;

namespace Bytewarden;

internal static class Program
{
    private const string InstanceName = @"Local\Bytewarden.Desktop.120bd8599c7440a0";
    internal static EventWaitHandle ActivationRequest { get; private set; } = null!;

    [STAThread]
    private static void Main(string[] args)
    {
        if (BrowserBridge.TryRunNativeHost(args)) return;
        using var instance = new Mutex(initiallyOwned: true, InstanceName, out var isPrimary);
        using var activation = new EventWaitHandle(false, EventResetMode.AutoReset, InstanceName + ".Activate");
        if (!isPrimary)
        {
            activation.Set();
            return;
        }

        ActivationRequest = activation;
        ReactorApp.Run<VaultWindow>(new WindowSpec
        {
            Title = "Bytewarden",
            Width = 1140,
            Height = 740,
            MinWidth = 870,
            MinHeight = 560,
            Icon = WindowIcon.FromPath(AssetPath("Bytewarden.ico")),
        }.WithPersistence("Bytewarden.MainWindow"));
    }

    internal static string AssetPath(string name) => Path.Combine(AppContext.BaseDirectory, "Assets", name);
}
