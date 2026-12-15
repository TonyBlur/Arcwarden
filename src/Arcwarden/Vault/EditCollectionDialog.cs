using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record EditCollectionState(Guid AccountId, VaultCollection Folder);

    private sealed record EditCollectionProps(UiText Text, VaultItems Vault, VaultCollection Folder, ElementTheme Theme,
        Action Close, Action<VaultCollection, string, bool, VaultCollection?> Save);

    private sealed class EditCollectionDialog : Component<EditCollectionProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var folder = Props.Folder;
            var currentParent = VaultSession.CollectionParentPath(folder.Name);
            var (name, setName) = UseState(currentParent is null ? folder.Name : folder.Name[(currentParent.Length + 1)..]);
            var (parentId, setParentId) = UseState<Guid?>(currentParent is null ? null : Guid.Empty);
            var destinations = UseMemo(() => Props.Vault.Collections.Where(candidate =>
                VaultSession.IsCollectionEditParent(folder, candidate) && candidate.Name != currentParent).ToArray(),
                Props.Vault.Collections, folder);

            var parentIds = new List<Guid?> { null };
            var parentNames = new List<string> { t.Get("Vault.OrganizationRoot") };
            if (currentParent is not null)
            {
                parentIds.Add(Guid.Empty);
                parentNames.Add(currentParent);
            }
            parentIds.AddRange(destinations.Select(destination => (Guid?)destination.Id));
            parentNames.AddRange(destinations.Select(destination => destination.Name));
            var index = parentIds.IndexOf(parentId);
            var keepParent = parentId == Guid.Empty;
            var parent = destinations.FirstOrDefault(destination => destination.Id == parentId);
            var parentName = keepParent ? currentParent : parent?.Name;
            var updatedName = VaultSession.CollectionPath(name.Trim(), parentName);
            var valid = index >= 0 && updatedName != folder.Name && VaultSession.IsValidNewCollectionName(name, parentName);
            var hasChildren = UseMemo(() => Props.Vault.Collections.Any(candidate => candidate.OrganizationId == folder.OrganizationId
                && candidate.Name.StartsWith(folder.Name + "/", StringComparison.Ordinal)), Props.Vault.Collections, folder);

            var fields = VStack(10,
                TextBox(name, setName, header: t.Get("Vault.FolderName")).AutomationName(t.Get("Vault.FolderName"))
                    .CornerRadius(Radius).Set(box => box.MaxLength = VaultSession.MaxFolderNameLength),
                Choice(t.Get("Vault.SharedFolderParent"), parentNames.ToArray(), index, selected =>
                {
                    if (selected >= 0 && selected < parentIds.Count) setParentId(parentIds[selected]);
                }).Header(t.Get("Vault.SharedFolderParent")).MinWidth(240),
                hasChildren ? Description(t.Get("Vault.SharedFolderNestedPathEffect")).TextWrapping() : null);
            return (DialogChrome.Create(t, t.Get("Vault.EditSharedFolder"), fields, Props.Theme, t.Get("Common.Save"))
                .Closed(result =>
                {
                    Props.Close();
                    if (result == ContentDialogResult.Primary && valid) Props.Save(folder, name.Trim(), keepParent, parent);
                }) with
                {
                    IsPrimaryButtonEnabled = valid,
                    DefaultButton = ContentDialogButton.Primary,
                }).WithKey("edit-shared-folder-dialog");
        }
    }
}
