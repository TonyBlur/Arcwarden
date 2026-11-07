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
            var submit = moving ? t.Choose("转移", "Move") : t.Choose("保存", "Save");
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
                moving ? Description(t.Choose("转移后，项目将归组织所有，无法移回个人密码库。附件会一同转移。",
                    "The organization will own this item. It cannot be moved back to your personal vault. Attachments move with it.")) : null,
                moving ? ComboBox(owners.Select(value => value.Name).ToArray(), Array.FindIndex(owners, value => value.Id == owner), index =>
                {
                    if (index < 0 || index >= owners.Length) return;
                    setOwner(owners[index].Id); setSelected([]);
                }).Set(control => control.Header = t.Choose("组织", "Organization")).CornerRadius(Radius)
                    .AutomationName(t.Choose("组织", "Organization")).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy)
                    : Description(Props.Item.OrganizationName ?? t.Choose("组织密码库", "Organization vault")),
                BodyStrong(t.Choose("集合", "Collections")),
                ScrollView(VStack(8, collections.Select(collection => (Element)CheckBox(selected.Contains(collection.Id), value =>
                {
                    if (!Editable(collection)) return;
                    var next = new HashSet<Guid>(selected);
                    if (value) next.Add(collection.Id); else next.Remove(collection.Id);
                    setSelected(next);
                }, collection.Name).IsEnabled(!busy && Editable(collection))).Concat(
                    original.Where(id => !collections.Any(collection => collection.Id == id)).Select(id => (Element)
                        CheckBox(true, _ => { }, t.Choose("不可更改的集合", "Unavailable collection") + " · " + id)
                            .IsEnabled(false))).ToArray())).MaxHeight(250),
                collections.Length == 0 ? Description(t.Choose("没有可用的集合。请检查权限并同步。", "No collections are available. Check permissions and sync.")) : null,
                moving || selected.Count > 0 ? null : Description(t.Choose("移除最后一个集合后，你可能无法再访问此项目。",
                    "Removing the final collection may remove your access to this item.")),
                currentItem is null ? Description(t.Choose("此项目已不可用。请关闭后同步。", "This item is unavailable. Close this dialog and sync.")) : null,
                submitting ? HStack(10, BusyRing(), Description(moving ? t.Choose("正在转移并同步…", "Moving and syncing…")
                    : t.Choose("正在保存并同步…", "Saving and syncing…"))) : null);
            return (ContentDialog(moving ? t.Choose("转移到组织", "Move to organization") : t.Choose("编辑集合", "Edit collections"), content, "")
                .Closed(_ => Props.Close()) with
                {
                    IsOpen = true, PrimaryButtonText = submit, IsPrimaryButtonEnabled = valid && !busy,
                    CloseButtonText = t.Choose("取消", "Cancel"), DefaultButton = ContentDialogButton.Primary,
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
