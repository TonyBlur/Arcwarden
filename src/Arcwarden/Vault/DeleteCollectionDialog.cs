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
    private sealed record DeleteCollectionState(Guid AccountId, VaultCollection[] Folders, string Organization);

    private static Element ConfirmSharedFolderDeletion(UiText t, DeleteCollectionState pending, ElementTheme theme,
        Action close, Action<VaultCollection[]> remove)
    {
        var folders = pending.Folders;
        var bulk = folders.Length > 1;
        var title = t.Get(bulk ? "Vault.DeleteSharedFolders" : "Vault.DeleteSharedFolder");
        var summary = bulk
            ? t.Format("Vault.ConfirmDeleteSharedFolders", folders.Length, pending.Organization)
            : t.Format("Vault.ConfirmDeleteSharedFolder", folders[0].Name);
        Element body = bulk
            ? VStack(10, Description(summary).TextWrapping(),
                LazyVStack(folders, folder => folder.Id.ToString("N"), (folder, _) =>
                    Body(folder.Name).TextWrapping().Margin(0, 2, 0, 2)).MaxHeight(184))
            : Description(summary).TextWrapping();
        return (ContentDialog(title, body, t.Get("Common.Delete")).Closed(result =>
            {
                close();
                if (result == ContentDialogResult.Primary) remove(folders);
            }) with
            {
                IsOpen = true,
                CloseButtonText = t.Get("Common.Cancel"),
                DefaultButton = ContentDialogButton.Close,
            }).Set((ContentDialog dialog) =>
            {
                dialog.RequestedTheme = theme;
                dialog.PrimaryButtonStyle = CriticalActionStyle.Value;
            }).WithKey("shared-folder-delete");
    }
}
