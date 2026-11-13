using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record OwnershipChange(VaultItem Item, Guid Organization, Guid[] Collections);
    private sealed record OwnershipProps(VaultProps Vault, VaultItem Item, Action Close, Action Completed);

    private sealed class VaultOwnershipDialog : Component<OwnershipProps>
    {
        public override Element Render()
        {
            var p = Props.Vault;
            var t = p.Text;
            var moving = Props.Item.OrganizationId is null;
            var owners = p.Vault.Organizations.Where(owner => p.Vault.Collections
                .Any(collection => collection.OrganizationId == owner.Id && collection.CanAddItems)).ToArray();
            var (owner, setOwner) = UseState(Props.Item.OrganizationId ?? owners.FirstOrDefault()?.Id);
            var (selected, setSelected) = UseState(UseMemo(() => new HashSet<Guid>(Props.Item.CollectionIds ?? []), []));
            var (submitting, setSubmitting) = UseState(false);
            var pending = UseRef(false);
            var active = UseRef(true);
            var submitAction = UseRef<Action?>(null);
            var events = UseMemo(() => new OwnershipDialogEvents(() => pending.Current, () => submitAction.Current?.Invoke()), []);
            UseEffect(() =>
            {
                return () =>
                {
                    active.Current = false;
                    events.Dispose();
                };
            }, []);
            var currentItem = p.Vault.Items.FirstOrDefault(item => item.Id == Props.Item.Id);
            var original = Props.Item.CollectionIds ?? [];
            var hadDefault = p.Vault.Collections.Any(collection => original.Contains(collection.Id) && collection.IsDefault);
            var collections = p.Vault.Collections.Where(collection => collection.OrganizationId == owner).ToArray();
            bool Editable(VaultCollection collection) => moving ? collection.CanAddItems
                : collection.CanReassignItems && (!collection.IsDefault || hadDefault || original.Count == 0);
            var valid = currentItem is { Editable: true, IsDeleted: false } && owner is not null
                && (moving ? selected.Count > 0 && selected.All(id => collections.Any(collection => collection.Id == id && Editable(collection)))
                    : !selected.SetEquals(original));
            var busy = p.Busy || submitting;
            var submit = moving ? t.Get("Ownership.Move") : t.Get("Common.Save");
            void Save()
            {
                if (!valid || busy || pending.Current || currentItem is null || owner is null) return;
                pending.Current = true; setSubmitting(true);
                p.ChangeOwnership(new(currentItem, owner.Value, selected.ToArray()), () =>
                {
                    pending.Current = false;
                    if (active.Current) Props.Completed();
                }, () =>
                {
                    pending.Current = false;
                    if (active.Current) setSubmitting(false);
                });
            }
            submitAction.Current = Save;

            var content = VStack(14,
                BodyStrong(Props.Item.Name).TextWrapping(),
                moving ? Description(t.Get("Ownership.OrganizationOwnershipWarning")) : null,
                moving ? ComboBox(owners.Select(value => value.Name).ToArray(), Array.FindIndex(owners, value => value.Id == owner), index =>
                {
                    if (index < 0 || index >= owners.Length) return;
                    setOwner(owners[index].Id); setSelected([]);
                }).Set(control => control.Header = t.Get("Ownership.Organization")).CornerRadius(Radius)
                    .AutomationName(t.Get("Ownership.Organization")).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy)
                    : Description(Props.Item.OrganizationName ?? t.Get("Vault.OrganizationVault")),
                BodyStrong(t.Get("Editor.Collections")),
                ScrollView(VStack(8, collections.Select(collection => (Element)CheckBox(selected.Contains(collection.Id), value =>
                {
                    if (!Editable(collection)) return;
                    var next = new HashSet<Guid>(selected);
                    if (value) next.Add(collection.Id); else next.Remove(collection.Id);
                    setSelected(next);
                }, collection.Name).IsEnabled(!busy && Editable(collection))).Concat(
                    original.Where(id => !collections.Any(collection => collection.Id == id)).Select(id => (Element)
                        CheckBox(true, _ => { }, t.Get("Ownership.UnavailableCollection") + " · " + id)
                            .IsEnabled(false))).ToArray())).MaxHeight(250),
                collections.Length == 0 ? Description(t.Get("Ownership.NoAvailableCollections")) : null,
                moving || selected.Count > 0 ? null : Description(t.Get("Ownership.LastCollectionWarning")),
                currentItem is null ? Description(t.Get("Ownership.ItemUnavailable")) : null,
                submitting ? HStack(10, BusyRing(), Description(moving ? t.Get("Ownership.MovingAndSyncing")
                    : t.Get("Ownership.SavingAndSyncing"))) : null);
            return (ContentDialog(moving ? t.Get("Ownership.MoveToOrganization") : t.Get("Ownership.EditCollections"), content, "")
                .Closed(_ => Props.Close()) with
                {
                    IsOpen = true, PrimaryButtonText = submit, IsPrimaryButtonEnabled = valid && !busy,
                    CloseButtonText = t.Get("Common.Cancel"), DefaultButton = ContentDialogButton.Primary,
                }).Set((Microsoft.UI.Xaml.Controls.ContentDialog control) =>
                {
                    control.RequestedTheme = p.Generator.Theme;
                    events.Attach(control);
                });
        }
    }

    private sealed class OwnershipDialogEvents(Func<bool> pending, Action submit) : IDisposable
    {
        private Microsoft.UI.Xaml.Controls.ContentDialog? _dialog;
        public void Attach(Microsoft.UI.Xaml.Controls.ContentDialog dialog)
        {
            if (ReferenceEquals(_dialog, dialog)) return;
            Dispose(); _dialog = dialog;
            dialog.Closing += Closing;
            dialog.PrimaryButtonClick += Submit;
        }
        private void Closing(Microsoft.UI.Xaml.Controls.ContentDialog _, ContentDialogClosingEventArgs args)
        { if (pending()) args.Cancel = true; }
        private void Submit(Microsoft.UI.Xaml.Controls.ContentDialog _, ContentDialogButtonClickEventArgs args)
        { args.Cancel = true; submit(); }
        public void Dispose()
        {
            if (_dialog is null) return;
            _dialog.Closing -= Closing; _dialog.PrimaryButtonClick -= Submit; _dialog = null;
        }
    }
}
