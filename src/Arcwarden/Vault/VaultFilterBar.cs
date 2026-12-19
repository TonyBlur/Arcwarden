using System.Runtime.CompilerServices;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed class VaultBrowseState
    {
        private readonly Dictionary<string, PageScrollPosition> _filteredScroll = new(StringComparer.Ordinal);

        public string Search { get; set; } = "";
        public VaultItemSort? AdvancedSort { get; set; }
        public VaultListFilters Filters { get; set; } = VaultListFilters.None;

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

    private static VaultFilterOptions BuildFilterOptions(UiText t, VaultItems vault)
    {
        var byName = StringComparer.Create(t.Culture, ignoreCase: true);
        var organizations = vault.Organizations.OrderBy(organization => organization.Name, byName).ToArray();
        var collections = vault.Collections.ToLookup(folder => folder.OrganizationId);
        return new(
            [new(Guid.Empty, t.Get("Vault.MyVault")), .. organizations.Select(organization => new FilterChoice(organization.Id, organization.Name))],
            organizations.SelectMany(organization => collections[organization.Id]
                .OrderBy(folder => folder.Name, byName)
                .Select(folder => new FilterChoice(folder.Id, folder.Name, organization.Name))).ToArray(),
            [new(Guid.Empty, t.Get("Common.NoFolder")), .. vault.Folders.OrderBy(folder => folder.Name, byName)
                .Select(folder => new FilterChoice(folder.Id, folder.Name))]);
    }

    private static (Element Bar, int ChipCount) FilterBar(UiText t, VaultFilterOptions choices, VaultBrowseState browse, VaultListFilters filters,
        Guid? defaultCollection, bool enabled, bool showPersonalFolders, bool showSharedFolders, bool inline, Action<VaultListFilters> change)
    {
        const string dropdownGlyph = "\uE70D";
        ButtonElement Chip(string label, string glyph, bool selected, Action? invoke = null)
        {
            var chip = Button(HStack(6, Glyph(glyph, 14), Body(label)), invoke)
                .CornerRadius(Radius).AutomationName(label).IsEnabled(enabled);
            return chip.BorderBrush(Theme.Ref(selected ? "AccentFillColorDefaultBrush" : "ControlStrokeColorDefaultBrush"));
        }
        Element ToggleChip(string label, string glyph, bool selected, Action<bool> set) =>
            Button(HStack(6, Glyph(glyph, 14), Body(label)), () => set(!selected))
                .CornerRadius(Radius).AutomationName(label).IsEnabled(enabled)
                .ItemStatus(t.Get(selected ? "Vault.FilterOn" : "Vault.FilterOff"))
                .Set(button =>
                {
                    if (selected && Application.Current.Resources.TryGetValue("AccentButtonStyle", out var style) && style is Style accent)
                        button.Style = accent;
                    else
                        button.ClearValue(FrameworkElement.StyleProperty);
                });

        Element Picker(string label, Guid[] selected, IReadOnlyList<FilterChoice> options, Action<Guid, bool> set)
        {
            var caption = selected.Length == 0 ? label : t.Format("Vault.FilterCount", label, selected.Length);
            return Chip(caption, dropdownGlyph, selected.Length > 0)
                .Set(button => FilterChoicesFlyout.Bind(button, label, options, selected, set));
        }
        var typeLabel = filters.Type is { } type ? ItemType(t, type) : t.Get("Common.Type");
        Element?[] items =
        [
            ActionMenu(Chip(typeLabel, dropdownGlyph, selected: filters.Type is not null)
                .AutomationName(t.Format("Vault.TypeFilterLabel", typeLabel)),
                (VaultAction[])[new VaultAction(t.Get("Vault.AllTypes"), filters.Type is null ? "\uE73E" : "\uE8FD",
                    () => change(browse.Filters with { Type = null })),
                 .. VaultTypes.Select(type => new VaultAction(ItemType(t, type), filters.Type == type ? "\uE73E" : ItemGlyph(type),
                    () => change(browse.Filters with { Type = browse.Filters.Type == type ? null : type })))]),
            ToggleChip(t.Get("Settings.Favorites"), filters.Favorites ? "\uE735" : FavoriteGlyph, filters.Favorites,
                selected => change(browse.Filters with { Favorites = selected })),
            choices.Vaults.Length <= 1 && filters.Vaults.Length == 0 ? null
                : Picker(t.Get("Common.Vault"), filters.Vaults, choices.Vaults,
                    (id, selected) => change(browse.Filters with { Vaults = VaultListFilters.SetSelection(browse.Filters.Vaults, id, selected) })),
            defaultCollection is null ? null
                : ToggleChip(t.Get("Vault.FilterMyItems"), "\uE77B", filters.MyItems,
                    selected => change(browse.Filters with { MyItems = selected })),
            !showSharedFolders || (choices.SharedFolders.Length == 0 && filters.SharedFolders.Length == 0) ? null
                : Picker(t.Get("Vault.FilterSharedFolders"), filters.SharedFolders, choices.SharedFolders,
                    (id, selected) => change(browse.Filters with
                    {
                        SharedFolders = VaultListFilters.SetSelection(browse.Filters.SharedFolders, id, selected),
                    })),
            !showPersonalFolders ? null : Picker(t.Get("Vault.FilterMyFolders"), filters.Folders, choices.Folders,
                (id, selected) => change(browse.Filters with { Folders = VaultListFilters.SetSelection(browse.Filters.Folders, id, selected) })),
            filters.IsEmpty ? null : Button(t.Get("Vault.ClearFilters"), () => change(VaultListFilters.None with
            {
                Folders = showPersonalFolders ? [] : browse.Filters.Folders,
                SharedFolders = showSharedFolders ? [] : browse.Filters.SharedFolders,
            }))
                .SubtleButton().CornerRadius(Radius).IsEnabled(enabled),
        ];
        var count = items.Count(item => item is not null);
        Element bar = inline ? HStack(8, items).VAlign(VerticalAlignment.Center) : WrapActions(items);
        return (bar, count);
    }

    private sealed record FilterChoice(Guid Id, string Label, string? Group = null);

    private sealed class FilterChoicesFlyout
    {
        private static readonly ConditionalWeakTable<Button, FilterChoicesFlyout> Bindings = new();
        private readonly StackPanel _content = new() { Spacing = 3 };
        private readonly Flyout _flyout;
        private IReadOnlyList<FilterChoice> _options = [];
        private Guid[] _selected = [];
        private Action<Guid, bool>? _change;

        public static void Bind(Button button, string label, IReadOnlyList<FilterChoice> options, Guid[] selected, Action<Guid, bool> change)
        {
            var binding = Bindings.GetValue(button, static target => new(target));
            binding._options = options;
            binding._selected = selected;
            binding._change = change;
            AutomationProperties.SetName(binding._content, label);
            if (!ReferenceEquals(button.Flyout, binding._flyout)) button.Flyout = binding._flyout;
        }

        private FilterChoicesFlyout(Button button)
        {
            _flyout = new Flyout
            {
                Placement = FlyoutPlacementMode.Bottom,
                ShowMode = FlyoutShowMode.Standard,
                ShouldConstrainToRootBounds = true,
                Content = new ScrollViewer
                {
                    Content = _content,
                    MaxHeight = 360,
                    MinWidth = 180,
                    MaxWidth = 320,
                    HorizontalScrollMode = ScrollMode.Disabled,
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                },
            };
            _flyout.Opening += (_, _) => Populate();
            _flyout.Closed += (_, _) => _content.Children.Clear();
            button.Unloaded += (_, _) =>
            {
                _flyout.Hide();
                _content.Children.Clear();
                _options = [];
                _selected = [];
                _change = null;
            };
        }

        private void Populate()
        {
            _content.Children.Clear();
            string? previousGroup = null;
            foreach (var option in _options)
            {
                if (option.Group is { } group && group != previousGroup)
                {
                    var heading = new TextBlock { Text = group, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 6, 4, 0) };
                    AutomationProperties.SetHeadingLevel(heading, Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level2);
                    _content.Children.Add(heading);
                    previousGroup = group;
                }
                var label = new TextBlock { Text = option.Label, TextWrapping = TextWrapping.Wrap };
                var check = new CheckBox { Content = label, IsChecked = _selected.Contains(option.Id), MinWidth = 0 };
                AutomationProperties.SetName(check, option.Label);
                check.Checked += (_, _) => _change?.Invoke(option.Id, true);
                check.Unchecked += (_, _) => _change?.Invoke(option.Id, false);
                _content.Children.Add(check);
            }
        }
    }
}
