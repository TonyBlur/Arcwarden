using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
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
}
