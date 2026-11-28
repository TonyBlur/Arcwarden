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
    private sealed record OwnershipChange(VaultItem[] Items, Guid Organization, Guid[] Collections, Guid? RemoveFromCollection);
    private sealed record OwnershipProps(VaultProps Vault, VaultItem[] Items, bool FromSelection, Guid? ActiveCollection,
        Action Close, Action Completed);

    private sealed class VaultOwnershipDialog : Component<OwnershipProps>
    {
        public override Element Render()
        {
            var p = Props.Vault;
            var t = p.Text;
            var item = Props.Items[0];
            var multiple = Props.Items.Length > 1;
            var shared = Props.Items.Where(value => value.OrganizationId is not null).ToArray();
            var moving = shared.Length == 0;
            var movingPersonalItems = shared.Length < Props.Items.Length;
            var batch = multiple && !moving;
            var owners = p.Vault.Organizations.Where(owner => p.Vault.Collections
                .Any(collection => collection.OrganizationId == owner.Id && collection.CanAddItems)).ToArray();
            var (owner, setOwner) = UseState(shared.FirstOrDefault()?.OrganizationId ?? owners.FirstOrDefault()?.Id);
            var activeCollection = batch ? p.Vault.Collections.FirstOrDefault(collection => collection.Id == Props.ActiveCollection
                && collection.OrganizationId == owner && shared.All(value => value.CollectionIds?.Contains(collection.Id) == true)) : null;
            var original = batch ? activeCollection is null ? Array.Empty<Guid>() : new[] { activeCollection.Id }
                : item.CollectionIds ?? Array.Empty<Guid>();
            var (selected, setSelected) = UseState(UseMemo(() => new HashSet<Guid>(original), []));
            var latestSelection = UseRef(selected);
            var latestOwner = UseRef(owner);
            void SelectCollections(HashSet<Guid> next)
            {
                latestSelection.Current = next;
                setSelected(next);
            }
            var (submitting, setSubmitting) = UseState(false);
            var pending = UseRef(false);
            var active = UseRef(true);
            var submitAction = UseRef<Action?>(null);
            var events = UseMemo(() => new OwnershipDialogEvents(
                () => pending.Current && Props.Vault.Generator.IsCurrentUnlockedView(), () => submitAction.Current?.Invoke()), []);
            UseEffect(() =>
            {
                return () =>
                {
                    active.Current = false;
                    events.Dispose();
                };
            }, []);
            var available = UseMemo(() =>
            {
                var current = p.Vault.Items.ToDictionary(value => value.Id);
                return Props.Items.All(value => current.TryGetValue(value.Id, out var latest)
                    && latest is { Editable: true, IsDeleted: false, IsArchived: false, CanReadSensitive: true }
                    && latest.Modified == value.Modified && latest.OrganizationId == value.OrganizationId
                    && (latest.CollectionIds ?? []).ToHashSet().SetEquals(value.CollectionIds ?? []));
            }, p.Vault.Items, Props.Items);
            var collections = p.Vault.Collections.Where(collection => collection.OrganizationId == owner).ToArray();
            var defaultCollections = collections.Where(collection => collection.IsDefault).Select(collection => collection.Id).ToHashSet();
            var canAddDefault = shared.All(value => value.CollectionIds is not { Count: > 0 } ids || ids.Any(defaultCollections.Contains));
            bool Editable(VaultCollection collection) => moving ? collection.CanAddItems
                : collection.CanReassignItems && (!collection.IsDefault || canAddDefault);
            OwnershipChange? BuildChange(HashSet<Guid> chosen)
            {
                if (!available || owner is null || owner != latestOwner.Current) return null;
                var additions = chosen.Where(id => !batch || movingPersonalItems || id != activeCollection?.Id).ToArray();
                Guid? removed = activeCollection is { } source && Editable(source) && !chosen.Contains(source.Id) ? source.Id : null;
                if (moving || batch)
                {
                    if (additions.Length == 0 && (movingPersonalItems || removed is null)
                        || additions.Any(id => !collections.Any(collection => collection.Id == id && Editable(collection)))) return null;
                }
                else if (chosen.SetEquals(original)) return null;
                return new(Props.Items, owner.Value, additions, removed);
            }

            var change = BuildChange(selected);
            var losesFinalCollection = !moving && (batch
                ? change is { RemoveFromCollection: { } from, Collections.Length: 0 }
                    && shared.Any(value => value.CollectionIds is [var only] && only == from)
                : selected.Count == 0);
            var busy = p.Busy || submitting;
            var submit = Props.FromSelection ? t.Get("Ownership.Assign") : moving ? t.Get("Ownership.Move") : t.Get("Common.Save");
            void Save()
            {
                if (busy || pending.Current || BuildChange(latestSelection.Current) is not { } submitted) return;
                pending.Current = true; setSubmitting(true);
                p.ChangeOwnership(submitted, () =>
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
                BodyStrong(multiple ? t.Format("Vault.SelectedItems", Props.Items.Length) : item.Name).TextWrapping(),
                movingPersonalItems ? Description(t.Get(batch ? "Ownership.MixedOwnershipWarning"
                    : multiple ? "Ownership.BatchOwnershipWarning" : "Ownership.OrganizationOwnershipWarning")) : null,
                moving ? ComboBox(owners.Select(value => value.Name).ToArray(), Array.FindIndex(owners, value => value.Id == owner), index =>
                {
                    if (index < 0 || index >= owners.Length) return;
                    latestOwner.Current = owners[index].Id;
                    setOwner(latestOwner.Current);
                    SelectCollections([]);
                }).Set(control => control.Header = t.Get("Ownership.Organization")).CornerRadius(Radius)
                    .AutomationName(t.Get("Ownership.Organization")).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy)
                    : Description(shared[0].OrganizationName ?? t.Get("Vault.OrganizationVault")),
                BodyStrong(t.Get("Editor.Collections")),
                batch ? Description(t.Get(activeCollection is null ? "Ownership.BatchKeepCollections"
                    : "Ownership.BatchCurrentCollection")) : null,
                ScrollView(VStack(8, collections.Where(collection => !batch || Editable(collection) || collection.Id == activeCollection?.Id)
                    .Select(collection => (Element)CheckBox(selected.Contains(collection.Id), value =>
                {
                    if (!Editable(collection)) return;
                    var next = new HashSet<Guid>(latestSelection.Current);
                    if (value) next.Add(collection.Id); else next.Remove(collection.Id);
                    SelectCollections(next);
                }, collection.Name).IsEnabled(!busy && Editable(collection)).WithKey(collection.Id.ToString())).Concat(
                    original.Where(id => !collections.Any(collection => collection.Id == id)).Select(id => (Element)
                        CheckBox(true, _ => { }, t.Get("Ownership.UnavailableCollection") + " · " + id)
                            .IsEnabled(false))).ToArray())).MaxHeight(250),
                collections.Length == 0 ? Description(t.Get("Ownership.NoAvailableCollections")) : null,
                losesFinalCollection ? Description(t.Get(batch ? "Ownership.BatchLastCollectionWarning" : "Ownership.LastCollectionWarning")) : null,
                available ? null : Description(t.Get(multiple ? "Ownership.ItemsUnavailable" : "Ownership.ItemUnavailable")),
                submitting ? HStack(10, BusyRing(), Description(movingPersonalItems ? t.Get("Ownership.MovingAndSyncing")
                    : t.Get("Ownership.SavingAndSyncing"))) : null);
            return DialogChrome.Create(t, t.Get(Props.FromSelection ? "Ownership.AssignToCollections"
                : moving ? "Ownership.MoveToOrganization" : "Ownership.EditCollections"),
                content, p.Generator.Theme, submit, events.Attach).Closed(_ => Props.Close())
                .IsPrimaryButtonEnabled(change is not null && !busy) with { DefaultButton = ContentDialogButton.Primary };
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
