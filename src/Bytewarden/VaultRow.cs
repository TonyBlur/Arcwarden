using System.Security.Cryptography;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record VaultRowProps(VaultProps Vault, VaultItem Item, bool Selected, bool Editing, bool Checked,
        Action View, Action Edit, Action CloneItem, Action Delete, Action Attachments, Action<bool> Check);

    private sealed class VaultRow : Component<VaultRowProps>
    {
        public override Element Render()
        {
            var p = Props;
            var vault = p.Vault;
            var t = vault.Text;
            var item = p.Item;
            var more = this.UseElementRef<Button>();
            var (hovered, setHovered) = UseState(false);
            var website = WebsiteUri(item.Website);
            var name = RowLabel(Button(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    IconFor(vault.Account, item, 32).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    VStack(3, BodyStrong(item.Name).TextTrimming(TextTrimming.CharacterEllipsis),
                        Caption(item.UserName ?? ItemType(t, item.Type)).Foreground(Theme.SecondaryText)
                            .TextTrimming(TextTrimming.CharacterEllipsis)).Margin(10, 0, 0, 0).Grid(row: 0, column: 1)), p.View)
                .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                .AutomationName(item.Name).CornerRadius(Radius).Padding(8).IsEnabled(!p.Editing));

            var actions = new List<VaultAction>
            {
                new(t.Choose($"查看{ItemKind(t, item.Type)}", $"View {ItemKind(t, item.Type).ToLowerInvariant()}"), "\uE946", p.View),
            };
            if (item.CanModify && !vault.Busy)
            {
                if (item.IsDeleted)
                {
                    if (item.Editable) actions.Add(new(t.Choose("编辑", "Edit"), "\uE70F", p.Edit));
                    if (item.CanRead) actions.Add(new(t.Choose("附件", "Attachments"), "\uE723", p.Attachments));
                    actions.Add(new(t.Choose("恢复", "Restore"), "\uE777", () => vault.Mutate(item.Id, VaultMutation.Restore)));
                    actions.Add(new(DeleteLabel(t, permanent: true), "\uE74D", p.Delete, Destructive: true));
                }
                else
                {
                    actions.Add(new(item.Favorite ? t.Choose("取消收藏", "Remove from favorites") : t.Choose("收藏", "Favorite"),
                        item.Favorite ? "\uE735" : "\uE734", () => vault.Mutate(item.Id, VaultMutation.Favorite)));
                    if (item.Editable) actions.Add(new(t.Choose("编辑", "Edit"), "\uE70F", p.Edit));
                    if (item.CanRead) actions.Add(new(t.Choose("附件", "Attachments"), "\uE723", p.Attachments));
                    if (item.Editable) actions.Add(new(t.Choose("克隆", "Clone"), "\uE8C8", p.CloneItem));
                    actions.Add(new(item.IsArchived ? t.Choose("取消归档", "Unarchive") : t.Choose("归档", "Archive"), "\uE7B8",
                        () => vault.Mutate(item.Id, item.IsArchived ? VaultMutation.Unarchive : VaultMutation.Archive)));
                    actions.Add(new(t.Choose("删除", "Delete"), "\uE74D", p.Delete, Destructive: true));
                }
            }
            else if (item.CanRead) actions.Add(new(t.Choose("附件", "Attachments"), "\uE723", p.Attachments));

            var copy = new List<VaultAction>();
            if (item.UserName is { Length: > 0 } user)
                copy.Add(new(t.Choose("复制用户名", "Copy username"), "\uE77B", () => vault.Copy(user)));
            if (item.CanCopyPassword)
                copy.Add(new(t.Choose("复制密码", "Copy password"), "\uE192", () => vault.CopyPassword(item.Id)));
            if (item.Website is { Length: > 0 } address)
                copy.Add(new(t.Choose("复制网址", "Copy website"), "\uE774", () => vault.Copy(address)));
            if (item.HasTotp)
                copy.Add(new(t.Choose("复制验证码", "Copy verification code"), "\uE916", () =>
                {
                    try
                    {
                        if (vault.Session.ReadTotp(item.Id, DateTimeOffset.UtcNow) is { } code)
                        {
                            vault.Copy(code.Value);
                            return;
                        }
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                    vault.Notify(t.Choose("无法读取验证码。", "Verification code is unavailable."), InfoBarSeverity.Error);
                }));

            var row = Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                CheckBox(p.Checked, p.Check).MinWidth(30).Width(30).VAlign(VerticalAlignment.Center)
                    .Margin(0, 0, 4, 0)
                    .AutomationName(t.Choose($"选择 {item.Name}", $"Select {item.Name}"))
                    .IsEnabled(!p.Editing && !vault.Busy && item.CanModify).Grid(row: 0, column: 0),
                name.Grid(row: 0, column: 1),
                HStack(2,
                    ActionGlyph(t.Choose("打开网站", "Open website"), "\uE8A7", () => OpenWebsite(website))
                        .IsEnabled(!p.Editing && website is not null),
                    ActionMenu(ActionGlyph(t.Choose("复制", "Copy"), "\uE8C8").IsEnabled(!p.Editing && copy.Count > 0), copy),
                    ActionMenu(ActionGlyph(t.Choose("更多操作", "More actions"), "\uE712").IsEnabled(!p.Editing), actions, more))
                    .Margin(6, 0, 0, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2));
            return Border(row).Padding(10, 0).CornerRadius(Radius).Margin(0, 0, 2, 4).Background(p.Selected || hovered
                ? Theme.Ref("SubtleFillColorSecondaryBrush") : Theme.Ref("SubtleFillColorTransparentBrush"))
                .OnPointerEntered((_, _) => setHovered(true)).OnPointerExited((_, _) => setHovered(false))
                .OnRightTapped((sender, args) =>
                {
                    if (!p.Editing && more.Current is { IsEnabled: true } button && sender is UIElement target)
                        args.Handled = VaultActionMenu.ShowContext(button, target, args.GetPosition(target));
                });
        }
    }

    private static ButtonElement RowLabel(ButtonElement button) => button.SubtleButton().Set(control =>
    {
        if (control.Resources.ContainsKey("SubtleButtonBackgroundPointerOver")) return;
        var transparent = new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        control.Resources["SubtleButtonBackgroundPointerOver"] = transparent;
        control.Resources["SubtleButtonBorderBrushPointerOver"] = transparent;
        control.Resources["SubtleButtonBackgroundPressed"] = transparent;
        control.Resources["SubtleButtonBorderBrushPressed"] = transparent;
    });
}
