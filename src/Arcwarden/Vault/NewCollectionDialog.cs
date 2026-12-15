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
    private sealed record NewCollectionState(Guid AccountId, Guid? Organization, Guid? Parent);


    private sealed record NewCollectionProps(UiText Text, VaultItems Vault, NewCollectionState Initial,
        ElementTheme Theme, Action Close, Action<Guid, VaultCollection?, string> Save);

    private sealed class NewCollectionDialog : Component<NewCollectionProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var organizations = UseMemo(() => Props.Vault.Organizations.Where(value => value.CanCreateCollections).ToArray(),
                Props.Vault.Organizations);
            var (organization, setOrganization) = UseState(Props.Initial.Organization ?? organizations.FirstOrDefault()?.Id);
            var (parent, setParent) = UseState(Props.Initial.Parent);
            var (name, setName) = UseState("");
            var orgIndex = Array.FindIndex(organizations, value => value.Id == organization);
            var parents = UseMemo(() => Props.Vault.Collections.Where(value => value.OrganizationId == organization && !value.IsDefault).ToArray(),
                Props.Vault.Collections, organization);
            var parentIndex = Array.FindIndex(parents, value => value.Id == parent);
            var selectedParent = parentIndex < 0 ? null : parents[parentIndex];
            var validParent = parent is null || selectedParent is not null;
            var valid = orgIndex >= 0 && validParent && VaultSession.IsValidNewCollectionName(name, selectedParent?.Name);

            var fields = VStack(10,
                Choice(t.Get("Ownership.Organization"), organizations.Select(value => value.Name).ToArray(), orgIndex, index =>
                {
                    if (index < 0 || index >= organizations.Length || organizations[index].Id == organization) return;
                    setParent(null);
                    setOrganization(organizations[index].Id);
                }).Header(t.Get("Ownership.Organization")).MinWidth(240),
                Choice(t.Get("Vault.SharedFolderParent"), [t.Get("Vault.OrganizationRoot"), .. parents.Select(value => value.Name)],
                    parent is null ? 0 : parentIndex < 0 ? -1 : parentIndex + 1, index =>
                    {
                        if (index >= 0 && index <= parents.Length) setParent(index == 0 ? null : parents[index - 1].Id);
                    }).Header(t.Get("Vault.SharedFolderParent")).MinWidth(240),
                TextBox(name, setName, header: t.Get("Vault.FolderName")).AutomationName(t.Get("Vault.FolderName"))
                    .CornerRadius(Radius).Set(box => box.MaxLength = VaultSession.MaxFolderNameLength),
                Description(t.Get("Vault.SharedFolderCreatorAccess")).TextWrapping());

            return (DialogChrome.Create(t, t.Get("Vault.NewSharedFolder"), fields, Props.Theme, t.Get("Common.Save"))
                .Closed(result =>
                {
                    Props.Close();
                    if (result == ContentDialogResult.Primary && valid && organization is { } owner)
                        Props.Save(owner, selectedParent, name.Trim());
                }) with
                {
                    IsPrimaryButtonEnabled = valid,
                    DefaultButton = ContentDialogButton.Primary,
                }).WithKey("new-shared-folder-dialog");
        }
    }
}
