using Bytewarden.Core;
using System.Security.Cryptography;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private const string Favorites = "vault:favorites";
    private const string Archive = "vault:archive";
    private const string Trash = "vault:trash";
    private const string FolderGroup = "vault:folders";
    private const string FolderPrefix = "vault:folder:";
    private const string TypePrefix = "vault:type:";

    private static NavigationViewItemData[] VaultNavigation(UiText t, IReadOnlyList<VaultFolder> folders)
    {
        var items = new List<NavigationViewItemData>
        {
            NavItemHeader(t.Choose("密码库", "Vault")),
            NavItem(t.Choose("所有项目", "All items"), "\uE8FD", Vault),
            NavItem(t.Choose("收藏", "Favorites"), "\uE734", Favorites),
        };
        foreach (var type in new[] { 1, 3, 4, 2, 5 })
            items.Add(NavItem(ItemType(t, type), ItemGlyph(type), TypePrefix + type));
        if (folders.Count > 0)
            items.Add(NavItem(t.Choose("文件夹", "Folders"), "\uE8B7", FolderGroup) with
            {
                Children = folders.Select(folder => NavItem(folder.Name, "\uE8B7", FolderPrefix + folder.Id.ToString("N"))).ToArray(),
            });
        items.Add(NavItem(t.Choose("归档", "Archive"), "\uE7B8", Archive));
        items.Add(NavItem(t.Choose("回收站", "Trash"), "\uE74D", Trash));
        items.Add(NavItemHeader(t.Choose("工具", "Tools")));
        items.Add(NavItem("Send", "\uE724", Send));
        items.Add(GeneratorNavigation(t));
        items.Add(NavItem(t.Choose("导入与导出", "Import and export"), "\uE8B5", Transfer));
        return items.ToArray();
    }

    private static NavigationViewItemData GeneratorNavigation(UiText t) =>
        NavItem(t.Choose("生成器", "Generator"), "\uE72C", Generator);

    private sealed record VaultProps(UiText Text, VaultSession Session, AccountProfile Account, string Filter,
        bool Busy, bool Syncing, Action Lock, Action Sync, Action<Guid> CopyPassword, Action<string> Copy,
        Action<Guid, VaultMutation> Mutate, Action<VaultEditDraft, Action> Update, Action<string, InfoBarSeverity> Notify);

    private sealed class UnlockedVault : Component<VaultProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var (search, setSearch) = UseState("");
            var (selectedId, select) = UseState<Guid?>(null);
            var (draft, edit) = UseState<VaultEditDraft?>(null);
            var vault = UseMemo(() => Props.Session.ReadItems(), Props.Session.Revision);
            if (draft is not null)
                return new ComponentElement(typeof(VaultEditor), new EditorProps(t, draft, Props.Busy,
                    value => Props.Update(value, () => edit(null)), () => edit(null))).WithKey(draft.Id.ToString("N"));
            var filter = Props.Filter;
            var term = search.Trim();
            var filtered = vault.Items.Where(item => MatchesFilter(item, filter) &&
                (item.Name.Contains(term, StringComparison.CurrentCultureIgnoreCase)
                || item.UserName?.Contains(term, StringComparison.OrdinalIgnoreCase) == true
                || item.Website?.Contains(term, StringComparison.OrdinalIgnoreCase) == true)).ToArray();
            var selected = filtered.FirstOrDefault(item => item.Id == selectedId);

            var syncLabel = Props.Syncing ? t.Choose("正在同步…", "Syncing…") : t.Choose("同步", "Sync");
            var title = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Title(FilterTitle(t, vault, filter)).TextTrimming(TextTrimming.CharacterEllipsis)
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                HStack(8,
                    Button(HStack(7, Props.Syncing ? BusyRing() : Glyph("\uE895"), Body(syncLabel)), Props.Sync)
                        .AutomationName(syncLabel).CornerRadius(Radius).IsEnabled(!Props.Busy),
                    IconButton(t.Choose("锁定", "Lock"), "\uE72E", Props.Lock)).Grid(row: 0, column: 1));
            var itemList = filtered.Length == 0
                ? Surface(Description(t.Choose("没有符合条件的条目。", "No matching items."))).VAlign(VerticalAlignment.Top)
                : LazyVStack(filtered, item => item.Id.ToString(),
                    (item, _) => Row(t, item, item.Id == selectedId, () => select(item.Id), () => OpenEditor(item.Id)));
            var content = Grid(columns: selected is null ? [GridSize.Star()] : [GridSize.Star(1.18), GridSize.Star()],
                rows: [GridSize.Star()],
                Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                    Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        Caption(t.Choose("名称", "Name")).Foreground(Theme.SecondaryText).Grid(row: 0, column: 0),
                        Caption(t.Choose("操作", "Actions")).Foreground(Theme.SecondaryText).Grid(row: 0, column: 1))
                        .Padding(12, 4, 12, 8).Grid(row: 0, column: 0),
                    itemList.Grid(row: 1, column: 0)).Grid(row: 0, column: 0),
                selected is null ? null : ScrollView(Details(t, selected, vault, () => select(null)))
                    .Grid(row: 0, column: 1)) with { ColumnSpacing = 16 };

            return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star()],
                VStack(12, title,
                    AutoSuggestBox(search, value => { setSearch(value); select(null); },
                        _ => { if (filtered.Length > 0) select(filtered[0].Id); })
                        .QueryIcon(SymbolIcon("Find"))
                        .PlaceholderText(t.Choose("搜索密码库", "Search vault"))
                        .AutomationName(t.Choose("搜索密码库", "Search vault")).CornerRadius(Radius),
                    vault.Unavailable > 0
                        ? Description(t.Choose($"有 {vault.Unavailable} 条记录暂时无法显示。", $"{vault.Unavailable} items are unavailable in this version."))
                        : null).Grid(row: 0, column: 0),
                content.Margin(0, 12, 0, 0).Grid(row: 1, column: 0))
                .Padding(24);

            void OpenEditor(Guid id)
            {
                if (Props.Busy) return;
                try
                {
                    if (Props.Session.ReadEditDraft(id) is { } editable) { edit(editable); return; }
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                Props.Notify(t.Choose("无法编辑此条目。", "This item cannot be edited."), InfoBarSeverity.Error);
            }
        }

        private Element Row(UiText t, VaultItem item, bool selected, Action view, Action edit)
        {
            var website = item.IsDeleted ? null : WebsiteUri(item.Website);
            var copyLabel = item.CanCopyPassword ? t.Choose("复制密码", "Copy password") : t.Choose("复制用户名", "Copy username");
            var name = Button(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    IconFor(item, 32).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    VStack(3, BodyStrong(item.Name).TextTrimming(TextTrimming.CharacterEllipsis),
                        Caption(item.UserName ?? ItemType(t, item.Type)).Foreground(Theme.SecondaryText)
                            .TextTrimming(TextTrimming.CharacterEllipsis))
                        .Margin(10, 0, 0, 0).Grid(row: 0, column: 1)), view)
                .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                .AutomationName(item.Name).CornerRadius(Radius).SubtleButton().Padding(8);

            var actions = new List<VaultAction?> { new(t.Choose("查看详情", "View details"), "\uE946", view) };
            if (item.CanModify && !Props.Busy)
            {
                actions.Add(null);
                if (item.IsDeleted)
                    actions.Add(new(t.Choose("恢复", "Restore"), "\uE777", () => Props.Mutate(item.Id, VaultMutation.Restore)));
                else
                {
                    actions.Add(new(item.Favorite ? t.Choose("取消收藏", "Remove from favorites") : t.Choose("收藏", "Favorite"),
                        item.Favorite ? "\uE735" : "\uE734", () => Props.Mutate(item.Id, VaultMutation.Favorite)));
                    if (item.Editable) actions.Add(new(t.Choose("编辑", "Edit"), "\uE70F", edit));
                    actions.Add(new(item.IsArchived ? t.Choose("取消归档", "Unarchive") : t.Choose("归档", "Archive"), "\uE7B8",
                        () => Props.Mutate(item.Id, item.IsArchived ? VaultMutation.Unarchive : VaultMutation.Archive)));
                    actions.Add(new(t.Choose("删除到回收站", "Move to trash"), "\uE74D", () => Props.Mutate(item.Id, VaultMutation.Trash)));
                }
            }
            if (!item.IsDeleted && item.UserName is { Length: > 0 } user)
                actions.Add(new(t.Choose("复制用户名", "Copy username"), "\uE8C8", () => Props.Copy(user)));
            if (item.CanCopyPassword)
                actions.Add(new(t.Choose("复制密码", "Copy password"), "\uE8C8", () => Props.CopyPassword(item.Id)));
            if (website is not null)
            {
                actions.Add(new(t.Choose("打开网站", "Open website"), "\uE8A7", () => OpenWebsite(website)));
                actions.Add(new(t.Choose("复制网址", "Copy website"), "\uE8C8", () => Props.Copy(website.AbsoluteUri)));
            }
            var row = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                name.Grid(row: 0, column: 0),
                HStack(2,
                    ActionGlyph(t.Choose("打开网站", "Open website"), "\uE8A7", () => OpenWebsite(website))
                        .IsEnabled(website is not null),
                    ActionGlyph(copyLabel, "\uE8C8", () =>
                    {
                        if (item.CanCopyPassword) Props.CopyPassword(item.Id);
                        else if (!item.IsDeleted && item.UserName is { Length: > 0 } username) Props.Copy(username);
                    }).IsEnabled(!item.IsDeleted && (item.CanCopyPassword || !string.IsNullOrEmpty(item.UserName))),
                    ActionGlyph(t.Choose("更多操作", "More actions"), "\uE712")
                        .Set(control => VaultActionMenu.Bind(control, actions)))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1));
            return Border(row).CornerRadius(Radius).Margin(0, 0, 2, 4).Background(selected
                ? Theme.Ref("SubtleFillColorSecondaryBrush") : Theme.Ref("SubtleFillColorTransparentBrush"));
        }

        private Element Details(UiText t, VaultItem item, VaultItems vault, Action close)
        {
            var website = item.IsDeleted ? null : WebsiteUri(item.Website);
            var folder = vault.Folders.FirstOrDefault(value => value.Id == item.FolderId)?.Name;
            return VStack(12,
                Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    Subtitle(t.Choose("条目详情", "Item details")).Grid(row: 0, column: 0),
                    ActionGlyph(t.Choose("关闭详情", "Close details"), "\uE711", close).Grid(row: 0, column: 1)),
                Surface(HStack(12, IconFor(item, 44), VStack(5, BodyStrong(item.Name).TextWrapping(),
                    Description(folder ?? ItemType(t, item.Type))))),
                item.UserName is null && !item.CanCopyPassword ? null : Surface(VStack(12,
                    Caption(t.Choose("登录凭据", "Login credentials")).Foreground(Theme.SecondaryText),
                    item.UserName is null ? null : DetailField(t.Choose("用户名", "Username"), item.UserName,
                        item.IsDeleted ? null : ActionGlyph(t.Choose("复制用户名", "Copy username"), "\uE8C8",
                            () => Props.Copy(item.UserName))),
                    item.CanCopyPassword ? DetailField(t.Choose("密码", "Password"), "••••••••",
                        ActionGlyph(t.Choose("复制密码", "Copy password"), "\uE8C8", () => Props.CopyPassword(item.Id))) : null)),
                item.HasTotp ? new ComponentElement(typeof(VaultTotp), new TotpProps(t, Props.Session, item.Id, Props.Copy))
                    .WithKey(item.Id.ToString("N")) : null,
                item.Website is null ? null : Surface(DetailField(t.Choose("网站", "Website"), item.Website,
                    website is null ? null : HStack(2,
                        ActionGlyph(t.Choose("打开网站", "Open website"), "\uE8A7", () => OpenWebsite(website)),
                        ActionGlyph(t.Choose("复制网址", "Copy website"), "\uE8C8", () => Props.Copy(website.AbsoluteUri))))));
        }

        private Element IconFor(VaultItem item, double size)
        {
            var uri = item.Type == 1 && !item.IsDeleted ? WebsiteIconUri(Props.Account, item.Website) : null;
            return uri is null ? Tile(ItemGlyph(item.Type), size) :
                new ComponentElement(typeof(WebsiteIcon), new IconProps(uri, size)).WithKey(uri);
        }
    }

    private sealed record TotpProps(UiText Text, VaultSession Session, Guid Item, Action<string> Copy);

    private sealed class VaultTotp : Component<TotpProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var (now, setNow) = UseState(DateTimeOffset.UtcNow);
            UseEffect(() =>
            {
                var timer = DispatcherQueue.GetForCurrentThread().CreateTimer();
                timer.Interval = TimeSpan.FromSeconds(1);
                timer.Tick += (_, _) => setNow(DateTimeOffset.UtcNow);
                timer.Start();
                return timer.Stop;
            });

            TotpCode? Read(DateTimeOffset time)
            {
                try { return props.Session.ReadTotp(props.Item, time); }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                { return null; }
            }

            var label = t.Choose("动态验证码（TOTP）", "Verification code (TOTP)");
            if (Read(now) is not { } code)
                return Surface(VStack(8, BodyStrong(label), Description(t.Choose("无法读取验证码。", "Verification code is unavailable."))));
            return Surface(VStack(8, DetailField(label, code.Value,
                ActionGlyph(t.Choose("复制验证码", "Copy verification code"), "\uE8C8", () =>
                {
                    if (Read(DateTimeOffset.UtcNow) is { } current) props.Copy(current.Value);
                })), Description(t.Choose($"{code.SecondsRemaining} 秒后更新", $"Refreshes in {code.SecondsRemaining}s"))));
        }
    }

    private sealed record IconProps(string Uri, double Size);

    private sealed class WebsiteIcon : Component<IconProps>
    {
        public override Element Render()
        {
            var fallback = this.UseElementRef<Border>();
            void SetFallback(Visibility visibility)
            {
                if (fallback.Current is { XamlRoot: not null } element) element.Visibility = visibility;
            }
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                Border(Glyph("\uE774").HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center))
                    .CornerRadius(Radius).Background(Theme.ControlFillSecondary).Ref(fallback),
                Image(Props.Uri).Width(Props.Size - 8).Height(Props.Size - 8)
                    .HAlign(HorizontalAlignment.Center).VAlign(VerticalAlignment.Center)
                    .ImageOpened(() => SetFallback(Visibility.Collapsed))
                    .ImageFailed(_ => SetFallback(Visibility.Visible)))
                .Width(Props.Size).Height(Props.Size).AccessibilityHidden();
        }
    }

    private static Element DetailField(string label, string value, Element? actions) =>
        Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            VStack(4, Caption(label).Foreground(Theme.SecondaryText), Body(value).TextWrapping()).Grid(row: 0, column: 0),
            actions?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1));

    private static ButtonElement ActionGlyph(string label, string glyph, Action? action = null) =>
        Button(Glyph(glyph), action).Width(32).Height(32).Padding(4).SubtleButton()
            .CornerRadius(Radius).AutomationName(label).ToolTip(label);

    private static bool MatchesFilter(VaultItem item, string filter)
    {
        if (filter == Trash) return item.IsDeleted;
        if (item.IsDeleted) return false;
        if (filter == Archive) return item.IsArchived;
        if (item.IsArchived) return false;
        if (filter == Favorites) return item.Favorite;
        if (filter.StartsWith(TypePrefix, StringComparison.Ordinal) && int.TryParse(filter[TypePrefix.Length..], out var type))
            return item.Type == type;
        if (filter.StartsWith(FolderPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[FolderPrefix.Length..], out var folder))
            return item.FolderId == folder;
        return true;
    }

    private static string FilterTitle(UiText t, VaultItems vault, string filter)
    {
        if (filter == Archive) return t.Choose("归档", "Archive");
        if (filter == Trash) return t.Choose("回收站", "Trash");
        if (filter == Favorites) return t.Choose("收藏", "Favorites");
        if (filter.StartsWith(TypePrefix, StringComparison.Ordinal) && int.TryParse(filter[TypePrefix.Length..], out var type))
            return ItemType(t, type);
        if (filter.StartsWith(FolderPrefix, StringComparison.Ordinal) && Guid.TryParse(filter[FolderPrefix.Length..], out var folder)
            && vault.Folders.FirstOrDefault(item => item.Id == folder) is { } match)
            return match.Name;
        return t.Choose("所有项目", "All items");
    }

    private static string ItemType(UiText t, int type) => type switch
    {
        1 => t.Choose("登录项", "Logins"),
        2 => t.Choose("安全笔记", "Secure notes"),
        3 => t.Choose("支付卡", "Cards"),
        4 => t.Choose("身份", "Identities"),
        5 => t.Choose("SSH 密钥", "SSH keys"),
        _ => t.Choose("条目", "Item"),
    };

    private static string ItemGlyph(int type) => type switch
    {
        1 => "\uE774", 2 => "\uE70B", 3 => "\uE8C7", 4 => "\uE779", 5 => "\uE192", _ => "\uE8B7",
    };

    private static Uri? WebsiteUri(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var candidate = value.Trim();
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri) &&
            (!candidate.Contains('.') || !Uri.TryCreate("https://" + candidate, UriKind.Absolute, out uri)))
            return null;
        return uri.Scheme is "https" or "http" && uri.Host.Length > 0 && uri.UserInfo.Length == 0 ? uri : null;
    }

    private static string? WebsiteIconUri(AccountProfile account, string? website)
    {
        if (WebsiteUri(website) is not { HostNameType: UriHostNameType.Dns, IsLoopback: false } uri) return null;
        var host = uri.IdnHost.TrimEnd('.');
        if (!host.Contains('.') || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase))
            return null;
        var server = account.Server == AccountServer.SelfHosted ? account.ServerUrl + "/icons" : "https://icons.bitwarden.net";
        return $"{server}/{Uri.EscapeDataString(host)}/icon.png";
    }

    private static async void OpenWebsite(Uri? website)
    {
        if (website is not null) await Windows.System.Launcher.LaunchUriAsync(website);
    }
}
