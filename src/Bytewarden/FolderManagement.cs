using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record FolderDialogState(Guid AccountId, VaultFolder Folder, string Name, bool ConfirmingDelete = false);

    private static Element FolderDialog(UiText t, FolderDialogState state, ElementTheme theme,
        Action<FolderDialogState?> change, Action<Guid, string> save, Action<Guid> delete)
    {
        var folder = state.Folder;
        if (state.ConfirmingDelete)
        {
            return (ContentDialog(t.Get("Vault.DeleteFolder"), Description(t.Format("Vault.ConfirmDeleteFolder", folder.Name)),
                t.Get("Common.Delete")).Closed(result =>
                {
                    change(result == ContentDialogResult.Primary ? null : state with { ConfirmingDelete = false });
                    if (result == ContentDialogResult.Primary) delete(folder.Id);
                }) with
                {
                    IsOpen = true,
                    CloseButtonText = t.Get("Common.Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                }).Set((ContentDialog dialog) =>
                {
                    dialog.RequestedTheme = theme;
                    dialog.PrimaryButtonStyle = CriticalActionStyle.Value;
                }).WithKey("folder-delete");
        }

        var existing = folder.Id != Guid.Empty;
        var name = state.Name.Trim();
        var valid = name.Length != 0 && System.Text.Encoding.UTF8.GetByteCount(name) <= VaultSession.MaxFolderNameLength;
        var fields = VStack(8,
            TextBox(state.Name, value => change(state with { Name = value }), header: t.Get("Vault.FolderName"))
                .AutomationName(t.Get("Vault.FolderName")).CornerRadius(Radius)
                .Set(control => control.MaxLength = VaultSession.MaxFolderNameLength),
            Caption(t.Get("Vault.FolderNestingHint")).Foreground(Theme.SecondaryText));
        return (ContentDialog(t.Get(existing ? "Vault.EditFolder" : "Vault.NewFolder"), fields, t.Get("Common.Save"))
            .Closed(result =>
            {
                change(result == ContentDialogResult.Secondary && existing ? state with { ConfirmingDelete = true } : null);
                if (result == ContentDialogResult.Primary && valid) save(folder.Id, name);
            }) with
            {
                IsOpen = true,
                IsPrimaryButtonEnabled = valid,
                SecondaryButtonText = existing ? t.Get("Vault.DeleteFolder") : "",
                CloseButtonText = t.Get("Common.Cancel"),
                DefaultButton = ContentDialogButton.Primary,
            }).Set((ContentDialog dialog) => dialog.RequestedTheme = theme).WithKey("folder-editor");
    }

    private static readonly Lazy<Style> SidebarFolderButtonStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button"
               BasedOn="{StaticResource SubtleButtonStyle}">
            <Setter Property="CornerRadius" Value="6" />
            <Setter Property="Padding" Value="4" />
            <Setter Property="MinWidth" Value="28" />
            <Setter Property="MinHeight" Value="28" />
        </Style>
        """));

    private sealed class SidebarFolderContent : Grid
    {
        public TextBlock Label { get; } = new()
        {
            VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis,
        };
        public Button Edit { get; } = new()
        {
            Style = SidebarFolderButtonStyle.Value, Content = WindowsIcons.Create("\uE70F"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        public Action? OpenEditor { get; set; }

        public SidebarFolderContent()
        {
            ColumnSpacing = 4;
            ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            SetColumn(Edit, 1);
            Children.Add(Label);
            Children.Add(Edit);
            Edit.Click += (_, _) => OpenEditor?.Invoke();
            Edit.Tapped += (_, args) => args.Handled = true;
        }
    }

    private static void UpdateSidebarFolderEditor(NavigationViewItem item, string tag, UiText t,
        bool showEdit, bool busy, Action<Guid> edit)
    {
        if (!tag.StartsWith(FolderPrefix, StringComparison.Ordinal)
            || !Guid.TryParse(tag[FolderPrefix.Length..], out var id)) return;

        if (!showEdit)
        {
            if (item.Content is SidebarFolderContent previous) item.Content = previous.Label.Text;
            return;
        }

        var content = item.Content as SidebarFolderContent;
        if (content is null)
        {
            if (item.Content is not string label) return;
            content = new SidebarFolderContent();
            content.Label.Text = label;
            AutomationProperties.SetName(item, label);
            item.Content = content;
        }
        var tooltip = t.Get("Vault.EditFolder");
        ToolTipService.SetToolTip(content.Edit, tooltip);
        AutomationProperties.SetName(content.Edit, t.Format("Vault.EditNamedFolder", content.Label.Text));
        content.Edit.IsEnabled = !busy;
        content.OpenEditor = () => edit(id);
    }
}
