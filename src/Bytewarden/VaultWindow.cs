using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow : Component
{
    private const string Vault = "vault";
    private const string Accounts = "accounts";
    private const string Settings = "settings";
    private const string Login = "login";
    private const double Radius = 8;
    private static readonly WindowIcon TrayIcon = WindowIcon.FromPath(Program.AssetPath("Bytewarden.ico"));
    private static readonly string Logo = new Uri(Program.AssetPath("Bytewarden.png")).AbsoluteUri;
    private readonly WindowsClipboard _clipboard = new();
    private readonly StartupState _initialStartup = StartupRegistration.Read();
    private Preferences _preferences = Preferences.Load();
    private bool _exitRequested;

    public override Element Render()
    {
        var window = UseWindow();
        var (_, renderPreferences) = UseState(_preferences);
        var preferences = _preferences;
        var tray = UseTrayIcon(new TrayIconSpec(TrayIcon, "Bytewarden", WindowKey.Of("bytewarden-tray"),
            IsVisible: !preferences.HideTrayIcon));
        var (startup, setStartup) = UseState(_initialStartup);
        var (page, setPage) = UseState(Vault);
        var (status, setStatus) = UseState("");
        var systemDark = UseIsDarkTheme();
        var wideSettings = UseBreakpoint(preferences.PaneOpen ? 1060 : 930);
        var t = new UiText(preferences.Language);
        var account = preferences.Accounts.FirstOrDefault(profile => profile.Id == preferences.ActiveAccountId);

        void SavePreferences(Preferences next)
        {
            if (next == _preferences) return;
            _preferences = next;
            renderPreferences(next);
            var text = new UiText(next.Language);
            setStatus(next.TrySave() ? "" : text.Choose("更改已应用，无法保存到此设备。", "Change applied. Could not save it to this device."));
        }

        void Navigate(string? nextPage)
        {
            if (nextPage is null || nextPage == page) return;
            setPage(nextPage);
            setStatus("");
        }

        Task LockVaultAsync()
        {
            setStatus("");
            return _clipboard.ClearIfOwnedAsync();
        }

        void Lock()
        {
            _ = LockVaultAsync();
            setPage(Vault);
        }

        void SelectAccount(Guid id)
        {
            Lock();
            SavePreferences(_preferences with { ActiveAccountId = id });
        }

        void AddAccount(string email, AccountServer server, string url)
        {
            var current = _preferences;
            if (current.Accounts.FirstOrDefault(profile => profile.Matches(email, url)) is { } existing)
            {
                SelectAccount(existing.Id);
                return;
            }
            var profile = new AccountProfile(Guid.NewGuid(), email, server, url);
            Lock();
            SavePreferences(current with { Accounts = [.. current.Accounts, profile], ActiveAccountId = profile.Id });
        }

        void RemoveAccount(Guid id)
        {
            var current = _preferences;
            var accounts = current.Accounts.Where(profile => profile.Id != id).ToArray();
            var active = current.ActiveAccountId;
            if (active == id)
            {
                _ = LockVaultAsync();
                active = accounts.FirstOrDefault()?.Id;
            }
            SavePreferences(current with { Accounts = accounts, ActiveAccountId = active });
        }

        void ChangeStartup(bool enabled)
        {
            var result = StartupRegistration.Set(enabled);
            setStartup(result);
            setStatus(result switch
            {
                StartupState.On => t.Choose("已启用登录 Windows 时启动。", "Bytewarden will start when you sign in to Windows."),
                StartupState.Off => t.Choose("已关闭登录 Windows 时启动。", "Startup at Windows sign-in is off."),
                StartupState.OtherInstallation => t.Choose("启动项指向另一份 Bytewarden。", "The startup entry points to another Bytewarden installation."),
                _ => t.Choose("无法修改 Windows 启动项。", "Could not update the Windows startup entry."),
            });
        }

        async void Exit()
        {
            if (_exitRequested || window is null) return;
            _exitRequested = true;
            await LockVaultAsync();
            window.Close();
        }

        UseEffect(() =>
        {
            if (window is not null) window.NativeWindow.SystemBackdrop = preferences.CreateBackdrop();
        }, window ?? (object)"no-window", preferences.Material);

        UseEffect(() =>
        {
            if (window is null || !AppWindowTitleBar.IsCustomizationSupported()) return;
            var dark = preferences.Appearance == Appearance.Dark || (preferences.Appearance == Appearance.System && systemDark);
            window.AppWindow.TitleBar.PreferredTheme = dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
        }, window ?? (object)"no-window", preferences.Appearance, systemDark);

        UseEffect(() =>
        {
            if (window is null) return () => { };
            var trayMenu = new TrayContextMenu();
            var dispatcher = window.NativeWindow.DispatcherQueue;

            void OpenWindow()
            {
                if (_exitRequested) return;
                window.Show();
                window.Activate();
            }

            void ShowMenu(object? sender, EventArgs args)
            {
                if (!_exitRequested) trayMenu.Show(_preferences, OpenWindow, Lock, Exit);
            }

            void OnClick(object? sender, EventArgs args) => OpenWindow();

            void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
            {
                if (_exitRequested) return;
                args.Cancel = true;
                trayMenu.Dismiss();
                if (!_preferences.RunsInTray || tray?.IsVisible != true)
                {
                    dispatcher.TryEnqueue(Exit);
                    return;
                }

                window.SavePlacement();
                Lock();
                window.Hide();
            }

            if (tray is not null)
            {
                tray.Click += OnClick;
                tray.RightClick += ShowMenu;
            }
            window.AppWindow.Closing += OnClosing;
            var activationWait = ThreadPool.RegisterWaitForSingleObject(Program.ActivationRequest,
                (_, _) => dispatcher.TryEnqueue(OpenWindow), null, Timeout.Infinite, executeOnlyOnce: false);
            return () =>
            {
                activationWait.Unregister(null);
                if (tray is not null)
                {
                    tray.Click -= OnClick;
                    tray.RightClick -= ShowMenu;
                }
                window.AppWindow.Closing -= OnClosing;
                trayMenu.Dispose();
            };
        }, tray ?? (object)"no-tray", window ?? (object)"no-window");

        Element content = page switch
        {
            Settings => SettingsPage(t, preferences, wideSettings, SavePreferences, startup, ChangeStartup),
            Login => new ComponentElement(typeof(LoginPage), new LoginProps(t, AddAccount, () => Navigate(Accounts))),
            Accounts => AccountsPage(t, preferences, () => Navigate(Login), SelectAccount, RemoveAccount),
            _ => VaultPage(t, account, () => Navigate(Login), () => Navigate(Accounts)),
        };

        var navigation = NavigationView(
            [
                NavItem(t.Choose("保险库", "Vault"), "\uE72E", Vault),
                NavItem(t.Choose("账户", "Accounts"), "\uE77B", Accounts),
            ], content)
            .PaneDisplayMode(NavigationViewPaneDisplayMode.Left)
            .CompactPaneLength(48).OpenPaneLength(192)
            .PaneTitle(t.Choose("菜单", "Navigation"))
            .TitleBarAutoPadding(false).AlwaysShowHeader(false).BackButtonVisible(false)
            .FooterMenuItems([NavItem(t.Choose("设置", "Settings"), "\uE713", Settings)])
            .IsPaneOpen(preferences.PaneOpen, open => SavePreferences(_preferences with { PaneOpen = open }))
            .ItemInvoked(Navigate);
        navigation = navigation with { IsSettingsVisible = false, SelectedTag = page == Login ? Accounts : page };

        var shell = Border(Grid(
            columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star(), GridSize.Auto],
            Header(t, account, preferences.Accounts, () => Navigate(Login), () => Navigate(Accounts), SelectAccount)
                .Grid(row: 0, column: 0),
            navigation.Grid(row: 1, column: 0),
            StatusBar(t, status).Grid(row: 2, column: 0)))
            .RequestedTheme(preferences.Theme);
        return shell.Background(Theme.Ref(preferences.Material == Material.Solid
            ? "SolidBackgroundFillColorBaseBrush" : "SubtleFillColorTransparentBrush"));
    }

    private static Element Header(UiText t, AccountProfile? account, AccountProfile[] profiles,
        Action login, Action manage, Action<Guid> select)
    {
        Element accountButton = IconButton(t.Choose("登录", "Sign in"), "\uE77B", login);
        if (account is { } active)
        {
            var switchLabel = t.Choose("切换账户", "Switch account");
            accountButton = MenuFlyout(
                Button(HStack(8, Glyph("\uE77B"),
                    TextBlock(active.Email).MaxWidth(230).TextTrimming(TextTrimming.CharacterEllipsis), Glyph("\uE70D", 11)))
                    .CornerRadius(Radius).AutomationName($"{switchLabel}, {active.Email}"),
                [
                    .. profiles.Select(profile => RadioMenuItem($"{profile.Email} · {ServerLabel(t, profile)}",
                        "accounts", profile.Id == active.Id, () => select(profile.Id), "\uE77B")),
                    MenuSeparator(),
                    MenuItem(t.Choose("添加账户", "Add account"), login, "\uE710"),
                    MenuItem(t.Choose("管理账户", "Manage accounts"), manage, "\uE713"),
                ]);
        }

        return Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            HStack(11, Image(Logo).AccessibilityHidden().Width(34).Height(34),
                TextBlock("Bytewarden").FontSize(20).SemiBold().VAlign(VerticalAlignment.Center))
                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            accountButton.Grid(row: 0, column: 1)))
            .Padding(20, 10, 20, 10);
    }

    private static Element StatusBar(UiText t, string status) => Border(HStack(8,
        Glyph("\uE946", 14), Caption(status.Length == 0
            ? t.Choose("保险库已锁定", "Vault locked") : status)
            .Foreground(Theme.SecondaryText).TextWrapping()))
        .Padding(20, 8, 20, 8);

    private static ButtonElement IconButton(string label, string glyph, Action action) =>
        Button(HStack(7, Glyph(glyph), TextBlock(label)), action).AutomationName(label).CornerRadius(Radius);

    private static Element Tile(string glyph, double size) => Border(Glyph(glyph, size < 45 ? 16 : 23)
        .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
        .Width(size).Height(size).CornerRadius(Radius).Background(Theme.ControlFillSecondary);

    private static Element Glyph(string glyph, double size = 16) => Icon(FontIcon(glyph, "Segoe Fluent Icons", size));

    private static TextBlockElement Description(string text) => Body(text).TextWrapping().Foreground(Theme.SecondaryText);

    private static Element Surface(Element content, double padding = 20) => Border(content)
        .Padding(padding).CornerRadius(Radius).Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));
}
