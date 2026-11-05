using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private static string ServerLabel(UiText t, AccountProfile profile) => profile.Server switch
    {
        AccountServer.UnitedStates => t.Choose("Bitwarden 美国", "Bitwarden US"),
        AccountServer.Europe => t.Choose("Bitwarden 欧洲", "Bitwarden EU"),
        _ => profile.ServerUrl,
    };

    private static Element VaultPage(UiText t, AccountProfile? account, Action login, Action manage) =>
        ScrollView(Surface(VStack(15,
            Tile("\uE72E", 48).HAlign(HorizontalAlignment.Left),
            Title(t.Choose("保险库", "Vault")),
            account is null
                ? Description(t.Choose("添加一个 Bitwarden 或自托管账户以设置保险库连接。",
                    "Add a Bitwarden or self-hosted account to set up your vault connection."))
                : VStack(5, BodyStrong(account.Email).TextWrapping(), Description(ServerLabel(t, account)),
                    Description(t.Choose("登录服务尚未接入，保险库当前无法解锁。",
                        "The sign-in service is pending. The vault is currently locked."))),
            account is null
                ? IconButton(t.Choose("登录或添加账户", "Sign in or add an account"), "\uE710", login)
                    .AccentButton().HAlign(HorizontalAlignment.Left)
                : IconButton(t.Choose("管理账户", "Manage accounts"), "\uE77B", manage).HAlign(HorizontalAlignment.Left)))
            .Width(520).Margin(24).HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Top));

    private static Element AccountsPage(UiText t, Preferences preferences, Action add,
        Action<Guid> select, Action<Guid> remove)
    {
        var heading = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            Title(t.Choose("账户", "Accounts")).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            IconButton(t.Choose("添加账户", "Add account"), "\uE710", add).AccentButton().Grid(row: 0, column: 1));
        var accounts = preferences.Accounts.Select(profile =>
        {
            var active = profile.Id == preferences.ActiveAccountId;
            var card = Surface(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                VStack(4, BodyStrong(profile.Email).TextWrapping(), Description(ServerLabel(t, profile)))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                HStack(8,
                    active ? Caption(t.Choose("当前账户", "Current account")).VAlign(VerticalAlignment.Center)
                        : Button(t.Choose("切换", "Switch"), () => select(profile.Id)).CornerRadius(Radius)
                            .AutomationName(t.Choose($"切换到 {profile.Email}", $"Switch to {profile.Email}")),
                    IconButton(t.Choose("移除", "Remove"), "\uE74D", () => remove(profile.Id)).SubtleButton()
                        .AutomationName(t.Choose($"移除 {profile.Email} 的本机配置", $"Remove the local profile for {profile.Email}")))
                    .Margin(12, 0, 0, 0).Grid(row: 0, column: 1)));
            return card.WithKey(profile.Id.ToString());
        }).ToArray();

        return ScrollView(VStack(16, heading,
            Description(t.Choose("账户配置保存在此设备。你可以在这里管理配置，或使用窗口右上角的菜单切换账户。",
                "Account profiles are stored on this device. Manage them here or switch accounts from the menu in the upper right.")),
            accounts.Length == 0
                ? Surface(Description(t.Choose("尚未添加账户。", "No accounts added.")))
                : VStack(10, accounts))
            .Padding(24));
    }

    private sealed record LoginProps(UiText Text, Action<string, AccountServer, string> Save, Action Back);

    private sealed class LoginPage : Component<LoginProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var (email, setEmail) = UseState("");
            var (server, setServer) = UseState(AccountServer.UnitedStates);
            var (selfHosted, setSelfHosted) = UseState("");
            var (error, setError) = UseState("");

            void Save()
            {
                if (!AccountProfile.IsEmailValid(email))
                {
                    setError(t.Choose("请输入有效的电子邮箱地址。", "Enter a valid email address."));
                    return;
                }
                if (AccountProfile.GetServerUrl(server, selfHosted) is not { } url)
                {
                    setError(t.Choose("请输入有效的 HTTPS 服务器地址。", "Enter a valid HTTPS server address."));
                    return;
                }
                Props.Save(email.Trim(), server, url);
            }

            return ScrollView(Surface(VStack(14,
                IconButton(t.Choose("返回账户", "Back to accounts"), "\uE72B", Props.Back).SubtleButton()
                    .HAlign(HorizontalAlignment.Left),
                Title(t.Choose("登录", "Sign in")),
                Description(t.Choose("选择你的 Bitwarden 服务器并填写账户邮箱。", "Choose your Bitwarden server and enter your account email.")),
                InfoBar(t.Choose("服务器登录尚未接入", "Server sign-in is pending"),
                    t.Choose("现在可以保存和切换本机账户配置。", "You can save and switch local account profiles.")) with { IsOpen = true, IsClosable = false },
                ComboBox([t.Choose("Bitwarden 美国", "Bitwarden US"), t.Choose("Bitwarden 欧洲", "Bitwarden EU"),
                    t.Choose("自托管", "Self-hosted")], (int)server, index =>
                    {
                        if (Enum.IsDefined((AccountServer)index)) setServer((AccountServer)index);
                    })
                    .Header(t.Choose("登录服务器", "Sign-in server")).CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch),
                server == AccountServer.SelfHosted
                    ? TextBox(selfHosted, setSelfHosted, "https://", t.Choose("服务器地址", "Server address"))
                        .AutomationName(t.Choose("服务器地址", "Server address")).CornerRadius(Radius)
                        .Set(control => control.MaxLength = 2048)
                    : null,
                TextBox(email, setEmail, header: t.Choose("电子邮箱", "Email address")).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = 254; control.IsSpellCheckEnabled = false; }),
                error.Length == 0 ? null : InfoBar(message: error).Error() with { IsOpen = true, IsClosable = false },
                IconButton(t.Choose("保存账户配置", "Save account profile"), "\uE74E", Save).AccentButton()
                    .HAlign(HorizontalAlignment.Left)))
                .Margin(24).Width(560).HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Top));
        }
    }
}
