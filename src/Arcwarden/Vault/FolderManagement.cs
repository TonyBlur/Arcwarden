using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record FolderDialogState(Guid AccountId, VaultFolder Folder, string Name, bool ConfirmingDelete = false, string? NewFolderPrefix = null);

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
        var valid = name.Length != 0 && name != state.NewFolderPrefix
            && System.Text.Encoding.UTF8.GetByteCount(name) <= VaultSession.MaxFolderNameLength;
        var fields = VStack(8,
            TextBox(state.Name, value => change(state with { Name = value }), header: t.Get("Vault.FolderName"))
                .AutomationName(t.Get("Vault.FolderName")).CornerRadius(Radius)
                .Set(control => control.MaxLength = VaultSession.MaxFolderNameLength)
                .OnMountAdd(control =>
                {
                    if (!existing && control is TextBox input) input.SelectionStart = input.Text.Length;
                }),
            Caption(t.Get("Vault.FolderNestingHint")).Foreground(Theme.SecondaryText));
        return (DialogChrome.Create(t, t.Get(existing ? "Vault.EditFolder" : "Vault.NewFolder"), fields, theme, t.Get("Common.Save"))
            .Closed(result =>
            {
                change(result == ContentDialogResult.Secondary && existing ? state with { ConfirmingDelete = true } : null);
                if (result == ContentDialogResult.Primary && valid) save(folder.Id, name);
            }) with
            {
                IsPrimaryButtonEnabled = valid,
                SecondaryButtonText = existing ? t.Get("Vault.DeleteFolder") : "",
                DefaultButton = ContentDialogButton.Primary,
            }).WithKey("folder-editor");
    }
}
