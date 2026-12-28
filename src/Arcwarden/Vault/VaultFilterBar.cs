using System.Runtime.CompilerServices;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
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

    private static void ApplyFilterChipStyle(Button button, bool selected)
    {
        if (selected && Application.Current.Resources.TryGetValue("AccentButtonStyle", out var style) && style is Style accent)
            button.Style = accent;
        else
            button.ClearValue(FrameworkElement.StyleProperty);
    }

    private static (Element Bar, int ChipCount) FilterBar(UiText t, VaultFilterOptions choices, VaultBrowseState browse, VaultListFilters filters,
        Guid? defaultCollection, bool enabled, bool showPersonalFolders, bool showSharedFolders, bool inline, Action<VaultListFilters> change)
    {
        const string dropdownGlyph = "\uE70D";
        ButtonElement Chip(string label, string glyph, Action? invoke = null) =>
            Button(HStack(6, Glyph(glyph, 14), Body(label)), invoke)
                .CornerRadius(Radius).AutomationName(label).IsEnabled(enabled);
        Element ToggleChip(string label, string glyph, bool selected, Action<bool> set) =>
            Button(HStack(6, Glyph(glyph, 14), Body(label)), () => set(!selected))
                .CornerRadius(Radius).AutomationName(label).IsEnabled(enabled)
                .ItemStatus(t.Get(selected ? "Vault.FilterOn" : "Vault.FilterOff"))
                .Set(button => ApplyFilterChipStyle(button, selected));

        Element Picker(string label, Guid[] selected, IReadOnlyList<FilterChoice> options, Action<Guid, bool> set, Action clear)
        {
            var caption = selected.Length == 0 ? label : t.Format("Vault.FilterCount", label, selected.Length);
            return Chip(caption, dropdownGlyph)
                .Set(button =>
                {
                    ApplyFilterChipStyle(button, selected.Length > 0);
                    FilterChoicesFlyout.Bind(button, label, t.Get("Vault.ClearFilters"), options, selected, set, clear);
                });
        }
        var typeLabel = filters.Type is { } type ? ItemType(t, type) : t.Get("Common.Type");
        VaultAction[] typeActions =
        [
            new VaultAction(t.Get("Vault.AllTypes"), "\uE8FD",
                () => change(browse.Filters with { Type = null }), Selected: filters.Type is null),
            .. VaultTypes.Select(type => new VaultAction(ItemType(t, type), ItemGlyph(type),
                () => change(browse.Filters with { Type = browse.Filters.Type == type ? null : type }),
                Selected: filters.Type == type)),
        ];
        Element?[] items =
        [
            Chip(typeLabel, dropdownGlyph)
                .AutomationName(t.Format("Vault.TypeFilterLabel", typeLabel))
                .Set(button =>
                {
                    ApplyFilterChipStyle(button, filters.Type is not null);
                    VaultActionMenu.Bind(button, typeActions);
                }),
            choices.Vaults.Length <= 1 && filters.Vaults.Length == 0 ? null
                : Picker(t.Get("Common.Vault"), filters.Vaults, choices.Vaults,
                    (id, selected) => change(browse.Filters with { Vaults = VaultListFilters.SetSelection(browse.Filters.Vaults, id, selected) }),
                    () => change(browse.Filters with { Vaults = [] })),
            defaultCollection is null ? null
                : ToggleChip(t.Get("Vault.FilterMyItems"), "\uE77B", filters.MyItems,
                    selected => change(browse.Filters with { MyItems = selected })),
            !showSharedFolders || (choices.SharedFolders.Length == 0 && filters.SharedFolders.Length == 0) ? null
                : Picker(t.Get("Vault.FilterSharedFolders"), filters.SharedFolders, choices.SharedFolders,
                    (id, selected) => change(browse.Filters with
                    {
                        SharedFolders = VaultListFilters.SetSelection(browse.Filters.SharedFolders, id, selected),
                    }),
                    () => change(browse.Filters with { SharedFolders = [] })),
            !showPersonalFolders ? null : Picker(t.Get("Vault.FilterMyFolders"), filters.Folders, choices.Folders,
                (id, selected) => change(browse.Filters with { Folders = VaultListFilters.SetSelection(browse.Filters.Folders, id, selected) }),
                () => change(browse.Filters with { Folders = [] })),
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
        private readonly Button _clearButton;
        private readonly TextBlock _clearText = new() { VerticalAlignment = VerticalAlignment.Center };
        private readonly Flyout _flyout;
        private IReadOnlyList<FilterChoice> _options = [];
        private Guid[] _selected = [];
        private Action<Guid, bool>? _change;
        private Action? _clear;
        private long _lastTouchPressTick;

        private bool IsTouchActive() =>
            _lastTouchPressTick != 0 && System.Diagnostics.Stopwatch.GetElapsedTime(_lastTouchPressTick).TotalMilliseconds < 800;

        public static void Bind(Button button, string label, string clearLabel, IReadOnlyList<FilterChoice> options,
            Guid[] selected, Action<Guid, bool> change, Action clear)
        {
            var binding = Bindings.GetValue(button, static target => new(target));
            binding._options = options;
            binding._selected = selected;
            binding._change = change;
            binding._clear = clear;
            binding._clearText.Text = clearLabel;
            AutomationProperties.SetName(binding._clearButton, clearLabel);
            binding._clearButton.Visibility = selected.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
            AutomationProperties.SetName(binding._content, label);
            if (!ReferenceEquals(button.Flyout, binding._flyout)) button.Flyout = binding._flyout;
        }

        private FilterChoicesFlyout(Button button)
        {
            var clearIcon = WindowsIcons.Create("\uE711");
            clearIcon.FontSize = 12;
            var clearRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, HorizontalAlignment = HorizontalAlignment.Center };
            clearRow.Children.Add(clearIcon);
            clearRow.Children.Add(_clearText);
            _clearButton = new Button
            {
                Content = clearRow,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                Margin = new Thickness(0, 8, 0, 0),
                CornerRadius = new CornerRadius(Radius),
                Visibility = Visibility.Collapsed,
            };
            if (Application.Current.Resources.TryGetValue("SubtleButtonStyle", out var subtle) && subtle is Style subtleStyle)
                _clearButton.Style = subtleStyle;
            var scroller = new ScrollViewer
            {
                Content = _content,
                MaxHeight = 360,
                MinWidth = 180,
                MaxWidth = 320,
                HorizontalScrollMode = ScrollMode.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            };
            var layout = new Microsoft.UI.Xaml.Controls.Grid();
            layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            Microsoft.UI.Xaml.Controls.Grid.SetRow(scroller, 0);
            Microsoft.UI.Xaml.Controls.Grid.SetRow(_clearButton, 1);
            layout.Children.Add(scroller);
            layout.Children.Add(_clearButton);

            _flyout = new Flyout
            {
                Placement = FlyoutPlacementMode.Bottom,
                ShowMode = FlyoutShowMode.Standard,
                ShouldConstrainToRootBounds = true,
                Content = layout,
            };
            FlyoutMotion.Attach(_flyout);
            _clearButton.Click += (_, _) =>
            {
                _clear?.Invoke();
                _flyout.Hide();
            };
            button.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, args) =>
                _lastTouchPressTick = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch
                    ? System.Diagnostics.Stopwatch.GetTimestamp() : 0), handledEventsToo: true);
            button.AddHandler(UIElement.PointerEnteredEvent, new PointerEventHandler((_, args) =>
            {
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse)
                    _lastTouchPressTick = 0;
            }), handledEventsToo: true);
            button.AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler((_, args) =>
            {
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse)
                    _lastTouchPressTick = 0;
            }), handledEventsToo: true);
            button.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((_, _) => _lastTouchPressTick = 0), handledEventsToo: true);
            _flyout.Opening += (_, _) => Populate();
            _flyout.Closed += (_, _) =>
            {
                _lastTouchPressTick = 0;
                _content.Children.Clear();
            };
            button.Unloaded += (_, _) =>
            {
                FlyoutMotion.HideImmediate(_flyout);
                _content.Children.Clear();
                _options = [];
                _selected = [];
                _change = null;
                _clear = null;
            };
        }

        private void Populate()
        {
            var touchMode = IsTouchActive();
            _content.Children.Clear();
            _clearButton.Visibility = _selected.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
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
                var check = new CheckBox
                {
                    Content = label,
                    IsChecked = _selected.Contains(option.Id),
                    MinWidth = 0,
                    MinHeight = touchMode ? 42 : 32,
                    Padding = touchMode ? new Thickness(8, 8, 8, 8) : new Thickness(8, 4, 8, 4),
                };
                AutomationProperties.SetName(check, option.Label);
                check.Checked += (_, _) => _change?.Invoke(option.Id, true);
                check.Unchecked += (_, _) => _change?.Invoke(option.Id, false);
                _content.Children.Add(check);
            }
        }
    }
}
