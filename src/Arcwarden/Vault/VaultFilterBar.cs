using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Layout;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed class VaultBrowseState
    {
        private readonly Dictionary<string, PageScrollPosition> _filteredScroll = new(StringComparer.Ordinal);

        public string Search { get; private set; } = "";
        public VaultItemSort? AdvancedSort { get; private set; }
        public VaultListFilters Filters { get; private set; } = VaultListFilters.None;

        public void SetSearch(string value)
        {
            ResetFilteredScroll();
            Search = value;
        }

        public void SetFilters(VaultListFilters next)
        {
            ResetFilteredScroll();
            Filters = next;
        }

        public void SetAdvancedSort(VaultItemSort? sort) => AdvancedSort = sort;

        public PageScrollPosition ScrollFor(string page)
        {
            if (!_filteredScroll.TryGetValue(page, out var position))
                _filteredScroll.Add(page, position = new PageScrollPosition());
            return position;
        }

        public void ResetFilteredScroll() => _filteredScroll.Clear();

        public void Clear()
        {
            Search = "";
            AdvancedSort = null;
            Filters = VaultListFilters.None;
            ResetFilteredScroll();
        }
    }

    private sealed record VaultFilterOptions(FilterChoice[] Vaults, FilterChoice[] SharedFolders, FilterChoice[] Folders);

    private sealed record FilterChoice(Guid Id, string Label, Guid? OrganizationId = null, string? Group = null);

    private static VaultFilterOptions BuildFilterOptions(UiText t, VaultItems vault)
    {
        var byName = StringComparer.Create(t.Culture, ignoreCase: true);
        var organizations = vault.Organizations.OrderBy(organization => organization.Name, byName).ToArray();
        var collections = vault.Collections.ToLookup(folder => folder.OrganizationId);
        return new(
            [new(Guid.Empty, t.Get("Vault.MyVault")), .. organizations.Select(organization => new FilterChoice(organization.Id, organization.Name))],
            organizations.SelectMany(organization => collections[organization.Id]
                .OrderBy(folder => folder.Name, byName)
                .Select(folder => new FilterChoice(folder.Id, folder.Name, organization.Id, organization.Name))).ToArray(),
            [new(Guid.Empty, t.Get("Common.NoFolder")), .. vault.Folders.OrderBy(folder => folder.Name, byName)
                .Select(folder => new FilterChoice(folder.Id, folder.Name))]);
    }

    private static void ApplyFilterIconButtonStyle(Button button, bool active)
    {
        var styleKey = active ? "AccentButtonStyle" : "SubtleButtonStyle";
        if (Application.Current.Resources.TryGetValue(styleKey, out var value) && value is Style style)
            button.Style = style;
        else
            button.ClearValue(FrameworkElement.StyleProperty);
    }

    private static VaultAction[] BuildFilterActions(UiText t, VaultFilterOptions choices, VaultBrowseState browse,
        VaultListFilters filters, Guid? defaultCollection, bool showType, bool showVaults, bool showMyItems,
        bool showSharedFolders, bool showPersonalFolders, Action<VaultListFilters> change)
    {
        const string checkGlyph = "\uE73E";
        var actions = new List<VaultAction>();

        if (showType)
        {
            var typeHeading = t.Get("Common.Type");
            for (var i = 0; i < VaultTypes.Length; i++)
            {
                var type = VaultTypes[i];
                var selected = filters.Type == type;
                actions.Add(new VaultAction(
                    ItemType(t, type),
                    ItemGlyph(type),
                    () => change(browse.Filters with { Type = browse.Filters.Type == type ? null : type }),
                    Selected: selected,
                    TrailingGlyph: selected ? checkGlyph : null,
                    KeepOpen: true,
                    SectionHeader: i == 0 ? typeHeading : null));
            }
        }

        if (showVaults && (choices.Vaults.Length > 1 || filters.Vaults.Length > 0))
        {
            var vaultHeading = t.Get("Common.Vault");
            for (var i = 0; i < choices.Vaults.Length; i++)
            {
                var option = choices.Vaults[i];
                var selected = filters.Vaults.Contains(option.Id);
                actions.Add(new VaultAction(
                    option.Label,
                    option.Id == Guid.Empty ? "\uE77B" : "\uE902",
                    () => change(browse.Filters with
                    {
                        Vaults = VaultListFilters.SetSelection(browse.Filters.Vaults, option.Id, !browse.Filters.Vaults.Contains(option.Id)),
                    }),
                    Selected: selected,
                    TrailingGlyph: selected ? checkGlyph : null,
                    KeepOpen: true,
                    SectionHeader: i == 0 ? vaultHeading : null));
            }
        }

        if (showMyItems && defaultCollection is not null)
        {
            actions.Add(new VaultAction(
                t.Get("Vault.FilterMyItems"),
                "\uE77B",
                () => change(browse.Filters with { MyItems = !browse.Filters.MyItems }),
                Selected: filters.MyItems,
                TrailingGlyph: filters.MyItems ? checkGlyph : null,
                KeepOpen: true,
                SectionHeader: t.Get("Vault.Ownership")));
        }

        if (showSharedFolders && (choices.SharedFolders.Length > 0 || filters.SharedFolders.Length > 0))
        {
            var multipleOrgs = choices.SharedFolders.Select(c => c.Group).Distinct(StringComparer.Ordinal).Skip(1).Any();
            string? previousGroup = null;
            for (var i = 0; i < choices.SharedFolders.Length; i++)
            {
                var option = choices.SharedFolders[i];
                var selected = filters.SharedFolders.Contains(option.Id);
                string? header = null;
                if (multipleOrgs && option.Group is { Length: > 0 } group && group != previousGroup)
                {
                    header = $"{t.Get("Vault.FilterSharedFolders")} · {group}";
                    previousGroup = group;
                }
                else if (!multipleOrgs && i == 0)
                {
                    header = t.Get("Vault.FilterSharedFolders");
                }

                actions.Add(new VaultAction(
                    option.Label,
                    "\uE8B7",
                    () => change(browse.Filters with
                    {
                        SharedFolders = VaultListFilters.SetSelection(browse.Filters.SharedFolders, option.Id, !browse.Filters.SharedFolders.Contains(option.Id)),
                    }),
                    Selected: selected,
                    TrailingGlyph: selected ? checkGlyph : null,
                    KeepOpen: true,
                    SectionHeader: header));
            }
        }

        if (showPersonalFolders)
        {
            var folderHeading = t.Get("Vault.FilterMyFolders");
            for (var i = 0; i < choices.Folders.Length; i++)
            {
                var option = choices.Folders[i];
                var selected = filters.Folders.Contains(option.Id);
                actions.Add(new VaultAction(
                    option.Label,
                    "\uE8B7",
                    () => change(browse.Filters with
                    {
                        Folders = VaultListFilters.SetSelection(browse.Filters.Folders, option.Id, !browse.Filters.Folders.Contains(option.Id)),
                    }),
                    Selected: selected,
                    TrailingGlyph: selected ? checkGlyph : null,
                    KeepOpen: true,
                    SectionHeader: i == 0 ? folderHeading : null));
            }
        }

        return actions.ToArray();
    }

    private static (Element? Pills, string Tooltip) ActiveFilterSummary(UiText t, VaultFilterOptions choices,
        VaultBrowseState browse, VaultListFilters filters, bool enabled, Action<VaultListFilters> change)
    {
        var filterTitle = t.Get("Vault.Filter");
        if (filters.IsEmpty) return (null, filterTitle);

        var pills = new List<Element>();
        var labels = new List<string>();

        void AddPill(string key, string glyph, string label, Action remove)
        {
            labels.Add(label);
            pills.Add(Button(
                    HStack(6,
                        Glyph(glyph, 12).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center),
                        Caption(label).VAlign(VerticalAlignment.Center),
                        Glyph("\uE711", 9).Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center)),
                    remove)
                .CornerRadius(Radius)
                .Padding(8, 3)
                .IsEnabled(enabled)
                .AutomationName(t.Format("Vault.RemoveFilter", label))
                .ToolTip(t.Format("Vault.RemoveFilter", label))
                .WithKey(key));
        }

        if (filters.Type is { } type)
        {
            AddPill($"type:{type}", ItemGlyph(type), ItemType(t, type),
                () => change(browse.Filters with { Type = null }));
        }

        if (filters.Vaults.Length > 0)
        {
            var vaultLookup = choices.Vaults.ToDictionary(c => c.Id, c => c.Label);
            foreach (var id in filters.Vaults)
            {
                if (!vaultLookup.TryGetValue(id, out var label)) continue;
                var target = id;
                AddPill($"vault:{target:N}", target == Guid.Empty ? "\uE77B" : "\uE902", label,
                    () => change(browse.Filters with { Vaults = VaultListFilters.SetSelection(browse.Filters.Vaults, target, false) }));
            }
        }

        if (filters.MyItems)
        {
            AddPill("my-items", "\uE77B", t.Get("Vault.FilterMyItems"),
                () => change(browse.Filters with { MyItems = false }));
        }

        if (filters.SharedFolders.Length > 0)
        {
            var sharedLookup = choices.SharedFolders.ToDictionary(c => c.Id, c => c.Label);
            foreach (var id in filters.SharedFolders)
            {
                if (!sharedLookup.TryGetValue(id, out var label)) continue;
                var target = id;
                AddPill($"shared:{target:N}", "\uE8B7", label,
                    () => change(browse.Filters with { SharedFolders = VaultListFilters.SetSelection(browse.Filters.SharedFolders, target, false) }));
            }
        }

        if (filters.Folders.Length > 0)
        {
            var folderLookup = choices.Folders.ToDictionary(c => c.Id, c => c.Label);
            foreach (var id in filters.Folders)
            {
                if (!folderLookup.TryGetValue(id, out var label)) continue;
                var target = id;
                AddPill($"folder:{target:N}", "\uE8B7", label,
                    () => change(browse.Filters with { Folders = VaultListFilters.SetSelection(browse.Filters.Folders, target, false) }));
            }
        }

        if (pills.Count == 0) return (null, filterTitle);

        var row = FlexRow(pills.ToArray()) with
        {
            Wrap = FlexWrap.Wrap,
            AlignItems = FlexAlign.Center,
            RowGap = 6,
            ColumnGap = 6,
        };
        return (row.WithKey("vault-active-filters"), $"{filterTitle} · {string.Join(" · ", labels)}");
    }
}
