using System.Security.Cryptography;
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
    private sealed record CollectionAccessState(Guid AccountId, VaultCollection[] Folders);
    private sealed record CollectionAccessProps(UiText Text, VaultSession Session, VaultCollection[] Folders, ElementTheme Theme, bool Busy,
        Func<bool> IsCurrent, Action Close, Action<CollectionAccessSnapshot, CollectionGrant[], bool, Action, Action> Save);

    private sealed class CollectionAccessDialog : Component<CollectionAccessProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var bulk = p.Folders.Length > 1;
            var (keepExisting, setKeepExisting) = UseState(true);
            var (snapshot, setSnapshot) = UseState<CollectionAccessSnapshot?>(null);
            var (draft, setDraft) = UseState(Array.Empty<CollectionGrant>());
            var (candidate, setCandidate) = UseState<CollectionPrincipalId?>(null);
            var (loadFailed, setLoadFailed) = UseState(false);
            var (loadVersion, setLoadVersion) = UseState(0);
            var (saving, setSaving) = UseState(false);
            var pending = UseRef(false);
            var submit = UseRef<Action?>(null);
            var events = UseMemo(() => new DialogSubmitEvents(() => pending.Current && Props.IsCurrent(), () => submit.Current?.Invoke()), []);
            var active = UseRef(true);
            UseEffect(() => () =>
            {
                active.Current = false;
                events.Dispose();
            }, events);
            UseEffect(() =>
            {
                var lifetime = new CancellationTokenSource();
                _ = Load(lifetime.Token);
                return () => { lifetime.Cancel(); lifetime.Dispose(); };
            }, p.Session, p.Folders, loadVersion);

            async Task Load(CancellationToken token)
            {
                try
                {
                    var data = await p.Session.ReadCollectionAccessAsync(p.Folders, token);
                    if (token.IsCancellationRequested || !p.IsCurrent()) return;
                    setDraft(data.Grants);
                    setSnapshot(data);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                catch (Exception error) when (error is VaultInputException or BitwardenException or HttpRequestException or IOException
                    or CryptographicException or FormatException or OperationCanceledException or CollectionAccessChangedException)
                {
                    if (!token.IsCancellationRequested && p.IsCurrent()) setLoadFailed(true);
                }
            }

            void Reload()
            {
                setSnapshot(null);
                setDraft([]);
                setCandidate(null);
                setLoadFailed(false);
                setLoadVersion(loadVersion + 1);
            }

            var busy = saving || p.Busy;
            var missingManager = UseMemo(() =>
            {
                if (snapshot is not { RequiresManager: true }) return false;
                if (!bulk) return !draft.Any(grant => grant.Manage);
                if (draft.Length == 0) return false;
                var choices = draft.ToDictionary(grant => grant.Principal);
                return snapshot.Entries.Any(entry => !VaultSession.ApplyCollectionGrants(entry.Grants, choices, keepExisting)
                    .Any(grant => grant.Manage));
            }, draft, snapshot ?? (object)"no-access-snapshot", keepExisting, bulk);
            var valid = snapshot is not null && !missingManager && !draft.ToHashSet().SetEquals(snapshot.Grants);
            void Save()
            {
                if (snapshot is not { } data || !valid || busy || pending.Current || !p.IsCurrent()) return;
                pending.Current = true;
                setSaving(true);
                p.Save(data, draft, keepExisting, p.Close, () =>
                {
                    pending.Current = false;
                    if (active.Current && p.IsCurrent()) setSaving(false);
                });
            }
            submit.Current = Save;

            var directory = UseMemo(() => (snapshot?.Directory ?? []).ToDictionary(principal => principal.Id), snapshot);
            var comparer = StringComparer.Create(t.Culture, ignoreCase: true);
            var ordered = UseMemo(() => draft.OrderBy(grant => grant.Principal.Kind)
                .ThenBy(grant => Label(grant.Principal), comparer).ThenBy(grant => grant.Principal.Id).ToArray(), draft, snapshot, t.Culture);
            var options = UseMemo(() =>
            {
                var selected = draft.Select(grant => grant.Principal).ToHashSet();
                return directory.Values.Where(principal => !principal.HasOrganizationAccess && !selected.Contains(principal.Id))
                    .OrderBy(principal => principal.Id.Kind).ThenBy(principal => Label(principal.Id), comparer)
                    .ThenBy(principal => principal.Id.Id).ToArray();
            }, draft, snapshot, t.Culture);
            var optionIndex = Array.FindIndex(options, principal => principal.Id == candidate);
            var permissionLabels = (string[])
            [
                t.Get("CollectionAccess.View"), t.Get("CollectionAccess.ViewHidden"),
                t.Get("CollectionAccess.Edit"), t.Get("CollectionAccess.EditHidden"),
                t.Get("CollectionAccess.Manage"), t.Get("CollectionAccess.Custom"),
            ];

            string Label(CollectionPrincipalId id)
            {
                if (directory.TryGetValue(id, out var principal))
                {
                    if (principal.Name.Length != 0 && principal.Email is { Length: > 0 } email
                        && !principal.Name.Equals(email, StringComparison.OrdinalIgnoreCase)) return $"{principal.Name} ({email})";
                    if (principal.Name.Length != 0) return principal.Name;
                    if (principal.Email is { Length: > 0 } address) return address;
                }
                return t.Format(id.Kind == CollectionPrincipalKind.Group ? "CollectionAccess.UnknownGroup" : "CollectionAccess.UnknownMember", id.Id);
            }

            Element GrantRow(CollectionGrant grant)
            {
                var label = Label(grant.Principal);
                var kind = t.Get(grant.Principal.Kind == CollectionPrincipalKind.Group ? "CollectionAccess.Group" : "CollectionAccess.Member");
                var level = grant switch
                {
                    { Manage: true, ReadOnly: false, HidePasswords: false } => 4,
                    { Manage: true } => 5,
                    { ReadOnly: true, HidePasswords: true } => 1,
                    { ReadOnly: true } => 0,
                    { HidePasswords: true } => 3,
                    _ => 2,
                };
                var availableLevels = level == 5 ? permissionLabels : permissionLabels[..5];
                return Grid(columns: [GridSize.Star(), GridSize.Auto, GridSize.Auto], rows: [GridSize.Auto],
                    VStack(2, Body(label).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(label),
                        Caption(kind).Foreground(Theme.SecondaryText)).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    Choice(t.Format("CollectionAccess.PermissionFor", label), availableLevels, level, next =>
                    {
                        if (busy || next is < 0 or > 4 || next == level) return;
                        var revised = new CollectionGrant(grant.Principal, next is 0 or 1, next is 1 or 3, next == 4);
                        setDraft(draft.Select(current => current.Principal == grant.Principal ? revised : current).ToArray());
                    }).IsEnabled(!busy).MinWidth(132).MaxWidth(180).Grid(row: 0, column: 1),
                    ActionGlyph(t.Format("CollectionAccess.Remove", label), AppIcons.Delete, () =>
                        setDraft(draft.Where(current => current.Principal != grant.Principal).ToArray()))
                        .Foreground(Theme.Ref("SystemFillColorCriticalBrush")).IsEnabled(!busy).Grid(row: 0, column: 2))
                    .Padding(0, 4) with { ColumnSpacing = 8 };
            }

            var chooseLabel = t.Get("CollectionAccess.AddPrincipal");
            Element? add = options.Length == 0 ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Choice(chooseLabel, options.Select(principal => Label(principal.Id)).ToArray(), optionIndex, next =>
                {
                    if (next >= 0 && next < options.Length) setCandidate(options[next].Id);
                }).Header(chooseLabel).IsEnabled(!busy).HAlign(HorizontalAlignment.Stretch).Grid(row: 0, column: 0),
                ActionGlyph(t.Get("CollectionAccess.Add"), AppIcons.Add, () =>
                {
                    if (optionIndex < 0 || busy) return;
                    setDraft([.. draft, new(options[optionIndex].Id, ReadOnly: true, HidePasswords: false, Manage: false)]);
                    setCandidate(null);
                }).IsEnabled(!busy && optionIndex >= 0).VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1))
                with { ColumnSpacing = 8 };

            Element heading = bulk
                ? VStack(4, BodyStrong(t.Format("CollectionAccess.FolderCount", p.Folders.Length)).TextWrapping(),
                    Description(t.Get("CollectionAccess.BulkScope")).TextWrapping(),
                    Expander(t.Get("CollectionAccess.SelectedFolders"),
                        LazyVStack(p.Folders, folder => folder.Id.ToString("N"), (folder, _) =>
                            Body(folder.Name).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(folder.Name).Margin(0, 2))
                            .Height(Math.Min(128, p.Folders.Length * 24))).WholeCardHover())
                : BodyStrong(p.Folders[0].Name).TextWrapping();
            Element content = VStack(12,
                heading,
                snapshot is null && !loadFailed ? HStack(8, BusyRing(), Description(t.Get("CollectionAccess.Loading"))) : null,
                loadFailed ? Description(t.Get("CollectionAccess.LoadFailed")).TextWrapping() : null,
                snapshot is not null && !bulk && ordered.Length == 0 ? Description(t.Get("CollectionAccess.Empty")).TextWrapping() : null,
                ordered.Length == 0 ? null : LazyVStack(ordered, grant => $"{grant.Principal.Kind}:{grant.Principal.Id:N}",
                    (grant, _) => GrantRow(grant)).Height(Math.Min(264, ordered.Length * 50)),
                add,
                bulk && snapshot is not null && options.Length + draft.Length == 0
                    ? Description(t.Get("CollectionAccess.NoCandidates")).TextWrapping() : null,
                bulk && snapshot is not null
                    ? CheckBox(keepExisting, setKeepExisting, t.Get("CollectionAccess.KeepExisting"))
                        .AutomationName(t.Get("CollectionAccess.KeepExisting")).IsEnabled(!busy) : null,
                missingManager ? Description(t.Get(bulk ? "CollectionAccess.BulkNeedsManager" : "CollectionAccess.NeedsManager")).TextWrapping() : null,
                snapshot is not null || loadFailed ? Button(t.Get("CollectionAccess.Reload"), Reload)
                    .SubtleButton().CornerRadius(Radius).IsEnabled(!busy).HAlign(HorizontalAlignment.Left) : null);
            return DialogChrome.Create(t, t.Get(bulk ? "CollectionAccess.BulkTitle" : "CollectionAccess.Title"), content, p.Theme, t.Get("Common.Save"), events.Attach)
                .Closed(_ => p.Close()).IsPrimaryButtonEnabled(valid && !busy) with { DefaultButton = ContentDialogButton.Primary };
        }
    }
}
