using System.Diagnostics;
using System.Runtime.CompilerServices;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;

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

    private sealed record VaultFilterOptions(
        FilterChoice[] Vaults,
        FilterChoice[] SharedFolders,
        FilterChoice[] Folders,
        IReadOnlyList<VaultFolderNode> FolderTree,
        IReadOnlyList<VaultSharedFolderTree> SharedFolderTrees);

    private sealed record FilterChoice(Guid Id, string Label, Guid? OrganizationId = null, string? Group = null);

    private sealed record FilterOptionNode(
        string Key,
        string Label,
        string Glyph,
        bool Selected,
        Action Toggle,
        string? FullLabel = null,
        FilterOptionNode[]? Children = null)
    {
        public bool HasChildren => Children is { Length: > 0 };

        public bool HasSelectedDescendant()
        {
            if (Children is null) return false;
            foreach (var child in Children)
            {
                if (child.Selected || child.HasSelectedDescendant()) return true;
            }
            return false;
        }
    }

    private sealed record FilterSection(string Key, string Title, FilterOptionNode[] Items, Action? Clear);

    private static VaultFilterOptions BuildFilterOptions(UiText t, VaultItems vault, IReadOnlyList<VaultSharedFolderTree> sharedFolderTrees)
    {
        var byName = StringComparer.Create(t.Culture, ignoreCase: true);
        var organizations = vault.Organizations.OrderBy(organization => organization.Name, byName).ToArray();
        var collections = vault.Collections.ToLookup(folder => folder.OrganizationId);
        var folderTree = VaultFolderHierarchy.Build(vault.Folders, byName);
        return new(
            [new(Guid.Empty, t.Get("Vault.MyVault")), .. organizations.Select(organization => new FilterChoice(organization.Id, organization.Name))],
            organizations.SelectMany(organization => collections[organization.Id]
                .OrderBy(folder => folder.Name, byName)
                .Select(folder => new FilterChoice(folder.Id, folder.Name, organization.Id, organization.Name))).ToArray(),
            [new(Guid.Empty, t.Get("Common.NoFolder")), .. vault.Folders.OrderBy(folder => folder.Name, byName)
                .Select(folder => new FilterChoice(folder.Id, folder.Name))],
            folderTree,
            sharedFolderTrees);
    }

    private static void ApplyFilterIconButtonStyle(Button button, bool active)
    {
        var styleKey = active ? "AccentButtonStyle" : "SubtleButtonStyle";
        if (Application.Current.Resources.TryGetValue(styleKey, out var value) && value is Style style)
            button.Style = style;
        else
            button.ClearValue(FrameworkElement.StyleProperty);
    }

    private static VaultAction[] BuildTypeFilterActions(UiText t, VaultBrowseState browse, VaultListFilters filters,
        Action<VaultListFilters> change)
    {
        const string checkGlyph = AppIcons.Checkmark;
        return VaultTypes.Select(type =>
        {
            var selected = filters.Type == type;
            return new VaultAction(
                ItemType(t, type),
                ItemGlyph(type),
                () => change(browse.Filters with { Type = browse.Filters.Type == type ? null : type }),
                Selected: selected,
                TrailingGlyph: selected ? checkGlyph : null);
        }).ToArray();
    }

    private static FilterSection[] BuildFolderFilterSections(UiText t, VaultFilterOptions choices, VaultBrowseState browse,
        VaultListFilters filters, Guid? defaultCollection, bool showVaults, bool showMyItems,
        bool showSharedFolders, bool showPersonalFolders, Action<VaultListFilters> change)
    {
        var sections = new List<FilterSection>();

        if (showVaults && (choices.Vaults.Length > 1 || filters.Vaults.Length > 0))
        {
            sections.Add(new FilterSection("vaults", t.Get("Common.Vault"),
                choices.Vaults.Select(option => new FilterOptionNode(
                    $"vault:{option.Id:N}",
                    option.Label,
                    option.Id == Guid.Empty ? AppIcons.Person : AppIcons.Organization,
                    filters.Vaults.Contains(option.Id),
                    () => change(browse.Filters with
                    {
                        Vaults = VaultListFilters.SetSelection(browse.Filters.Vaults, option.Id, !browse.Filters.Vaults.Contains(option.Id)),
                    }))).ToArray(),
                filters.Vaults.Length > 0 ? () => change(browse.Filters with { Vaults = [] }) : null));
        }

        if (showMyItems && defaultCollection is not null)
        {
            sections.Add(new FilterSection("my-items", t.Get("Vault.Ownership"),
            [
                new FilterOptionNode(
                    "my-items",
                    t.Get("Vault.FilterMyItems"),
                    AppIcons.Person,
                    filters.MyItems,
                    () => change(browse.Filters with { MyItems = !browse.Filters.MyItems })),
            ],
            filters.MyItems ? () => change(browse.Filters with { MyItems = false }) : null));
        }

        if (showSharedFolders && (choices.SharedFolderTrees.Count > 0 || filters.SharedFolders.Length > 0))
        {
            var trees = choices.SharedFolderTrees.Where(tree => tree.Roots.Count > 0).ToArray();
            var multipleOrgs = trees.Length > 1;
            foreach (var tree in trees)
            {
                var orgIds = new HashSet<Guid>();
                FilterOptionNode BuildSharedNode(VaultFolderNode node)
                {
                    orgIds.Add(node.Folder.Id);
                    return new FilterOptionNode(
                        $"shared:{node.Folder.Id:N}",
                        node.Label,
                        AppIcons.Folder,
                        filters.SharedFolders.Contains(node.Folder.Id),
                        () => change(browse.Filters with
                        {
                            SharedFolders = VaultListFilters.SetSelection(browse.Filters.SharedFolders, node.Folder.Id, !browse.Filters.SharedFolders.Contains(node.Folder.Id)),
                        }),
                        FullLabel: node.Folder.Name,
                        Children: node.Children.Count > 0 ? node.Children.Select(BuildSharedNode).ToArray() : null);
                }

                var nodes = tree.Roots.Select(BuildSharedNode).ToArray();
                var anySelected = filters.SharedFolders.Any(orgIds.Contains);
                var heading = multipleOrgs
                    ? $"{t.Get("Vault.FilterSharedFolders")} · {tree.Organization.Name}"
                    : t.Get("Vault.FilterSharedFolders");
                sections.Add(new FilterSection($"shared:{tree.Organization.Id:N}", heading, nodes,
                    anySelected
                        ? () => change(browse.Filters with
                        {
                            SharedFolders = browse.Filters.SharedFolders.Where(id => !orgIds.Contains(id)).ToArray(),
                        })
                        : null));
            }
        }

        if (showPersonalFolders)
        {
            FilterOptionNode BuildFolderNode(VaultFolderNode node) => new(
                $"folder:{node.Folder.Id:N}",
                node.Label,
                AppIcons.Folder,
                filters.Folders.Contains(node.Folder.Id),
                () => change(browse.Filters with
                {
                    Folders = VaultListFilters.SetSelection(browse.Filters.Folders, node.Folder.Id, !browse.Filters.Folders.Contains(node.Folder.Id)),
                }),
                FullLabel: node.Folder.Name,
                Children: node.Children.Count > 0 ? node.Children.Select(BuildFolderNode).ToArray() : null);

            FilterOptionNode[] folderNodes =
            [
                new FilterOptionNode(
                    $"folder:{Guid.Empty:N}",
                    t.Get("Common.NoFolder"),
                    AppIcons.Folder,
                    filters.Folders.Contains(Guid.Empty),
                    () => change(browse.Filters with
                    {
                        Folders = VaultListFilters.SetSelection(browse.Filters.Folders, Guid.Empty, !browse.Filters.Folders.Contains(Guid.Empty)),
                    })),
                .. choices.FolderTree.Select(BuildFolderNode),
            ];
            sections.Add(new FilterSection("folders", t.Get("Vault.FilterMyFolders"), folderNodes,
                filters.Folders.Length > 0 ? () => change(browse.Filters with { Folders = [] }) : null));
        }

        return sections.ToArray();
    }

    private static string BuildTypeFilterTooltip(UiText t, VaultListFilters filters)
    {
        var title = t.Get("Common.Type");
        return filters.Type is { } type ? $"{title} · {ItemType(t, type)}" : title;
    }

    private static string BuildFolderFilterTooltip(UiText t, VaultFilterOptions choices, VaultListFilters filters)
    {
        var title = t.Get("Vault.FilterMyFolders");
        var labels = new List<string>();
        if (filters.Vaults.Length > 0)
        {
            var lookup = choices.Vaults.ToDictionary(c => c.Id, c => c.Label);
            foreach (var id in filters.Vaults)
                if (lookup.TryGetValue(id, out var label)) labels.Add(label);
        }
        if (filters.MyItems)
            labels.Add(t.Get("Vault.FilterMyItems"));
        if (filters.SharedFolders.Length > 0)
        {
            var lookup = choices.SharedFolders.ToDictionary(c => c.Id, c => c.Label);
            foreach (var id in filters.SharedFolders)
                if (lookup.TryGetValue(id, out var label)) labels.Add(label);
        }
        if (filters.Folders.Length > 0)
        {
            var lookup = choices.Folders.ToDictionary(c => c.Id, c => c.Label);
            foreach (var id in filters.Folders)
                if (lookup.TryGetValue(id, out var label)) labels.Add(label);
        }
        return labels.Count == 0 ? title : $"{title} · {string.Join(" · ", labels)}";
    }

    private sealed class VaultFolderFilterFlyout
    {
        private const double ChevronSlotWidth = 24;
        private const double LevelIndent = 16;

        private static readonly ConditionalWeakTable<Button, VaultFolderFilterFlyout> Bindings = new();
        private static readonly Lazy<Style> PresenterStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                   TargetType="FlyoutPresenter"
                   BasedOn="{StaticResource DefaultFlyoutPresenterStyle}">
                <Setter Property="Background" Value="{ThemeResource AcrylicInAppFillColorDefaultBrush}" />
                <Setter Property="BorderBrush" Value="{ThemeResource SurfaceStrokeColorFlyoutBrush}" />
                <Setter Property="BorderThickness" Value="1" />
                <Setter Property="CornerRadius" Value="8" />
                <Setter Property="Padding" Value="6" />
                <Setter Property="MinWidth" Value="228" />
                <Setter Property="MaxWidth" Value="336" />
                <Setter Property="TabNavigation" Value="Cycle" />
            </Style>
            """));
        private static readonly Lazy<Style> RowStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button">
                <Setter Property="Background" Value="Transparent" />
                <Setter Property="BorderThickness" Value="0" />
                <Setter Property="CornerRadius" Value="4" />
                <Setter Property="Padding" Value="8,5" />
                <Setter Property="MinHeight" Value="32" />
                <Setter Property="HorizontalAlignment" Value="Stretch" />
                <Setter Property="HorizontalContentAlignment" Value="Stretch" />
            </Style>
            """));
        private static readonly Lazy<Style> SelectedRowStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Button">
                <Setter Property="Background" Value="{ThemeResource SubtleFillColorSecondaryBrush}" />
                <Setter Property="Foreground" Value="{ThemeResource TextFillColorPrimaryBrush}" />
                <Setter Property="BorderThickness" Value="0" />
                <Setter Property="CornerRadius" Value="4" />
                <Setter Property="Padding" Value="8,5" />
                <Setter Property="MinHeight" Value="32" />
                <Setter Property="HorizontalAlignment" Value="Stretch" />
                <Setter Property="HorizontalContentAlignment" Value="Stretch" />
            </Style>
            """));
        private static readonly Lazy<Style> IndicatorStyle = new(() => (Style)XamlReader.Load("""
            <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Border">
                <Setter Property="Width" Value="3" />
                <Setter Property="Height" Value="16" />
                <Setter Property="CornerRadius" Value="1.5" />
                <Setter Property="VerticalAlignment" Value="Center" />
                <Setter Property="Margin" Value="-4,0,6,0" />
                <Setter Property="Background" Value="{ThemeResource AccentFillColorDefaultBrush}" />
            </Style>
            """));

        private sealed class NodeView
        {
            public required string Key;
            public required Button ItemButton;
            public required Border SelectionBar;
            public required FontIcon CheckIcon;
            public Border? CollapsedDot;
            public RotateTransform? ChevronRotation;
            public Border? ChildrenHost;
            public StackPanel? ChildrenPanel;
            public DispatcherQueueTimer? ExpandTimer;
            public Action? Toggle;
        }

        private sealed class SectionView
        {
            public required string Key;
            public required Button ClearButton;
            public Action? Clear;
        }

        private readonly Button _button;
        private StackPanel? _content;
        private readonly HashSet<string> _expandedBranches = new(StringComparer.Ordinal);
        private readonly Dictionary<string, NodeView> _nodeViews = new(StringComparer.Ordinal);
        private readonly Dictionary<string, SectionView> _sectionViews = new(StringComparer.Ordinal);
        private Flyout? _flyout;
        private FilterSection[] _sections = [];
        private string _structureKey = "";
        private string _selectedStatus = "";
        private string _unselectedStatus = "";
        private string _clearLabel = "";
        private long _lastTouchPressTick;

        private bool IsTouchActive() =>
            _lastTouchPressTick != 0 && Stopwatch.GetElapsedTime(_lastTouchPressTick).TotalMilliseconds < 800;

        public static void Bind(Button button, FilterSection[] sections, string selectedStatus, string unselectedStatus, string clearLabel)
        {
            var binding = Bindings.GetValue(button, static target => new(target));
            binding._sections = sections;
            binding._selectedStatus = selectedStatus;
            binding._unselectedStatus = unselectedStatus;
            binding._clearLabel = clearLabel;
            if (binding._flyout is { IsOpen: true }) binding.SyncOpenContent();
        }

        private VaultFolderFilterFlyout(Button button)
        {
            _button = button;
            button.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, args) =>
                _lastTouchPressTick = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch
                    ? Stopwatch.GetTimestamp() : 0), handledEventsToo: true);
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
            button.Click += OnTriggerClick;
            button.Unloaded += (_, _) =>
            {
                StopAllBranchAnimations();
                if (_flyout is { } flyout) FlyoutMotion.HideImmediate(flyout);
                _content?.Children.Clear();
                _nodeViews.Clear();
                _sectionViews.Clear();
                _expandedBranches.Clear();
                _sections = [];
                _structureKey = "";
                _flyout = null;
                _content = null;
            };
        }

        private void OnTriggerClick(object sender, RoutedEventArgs args)
        {
            if (_sections.Length == 0 || !_button.IsLoaded || _button.XamlRoot is null) return;
            var flyout = EnsureFlyout();
            if (flyout.IsOpen)
            {
                flyout.Hide();
                return;
            }
            try { flyout.ShowAt(_button); }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException
                or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
        }

        private Flyout EnsureFlyout()
        {
            if (_flyout is not null) return _flyout;
            var content = new StackPanel { Spacing = 4, XYFocusKeyboardNavigation = XYFocusKeyboardNavigationMode.Enabled };
            _content = content;
            var scroller = new ScrollViewer
            {
                Content = content,
                MaxHeight = 420,
                HorizontalScrollMode = ScrollMode.Disabled,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            };
            var flyout = new Flyout
            {
                Placement = FlyoutPlacementMode.BottomEdgeAlignedRight,
                ShowMode = FlyoutShowMode.Standard,
                ShouldConstrainToRootBounds = true,
                FlyoutPresenterStyle = PresenterStyle.Value,
                Content = scroller,
            };
            FlyoutMotion.Attach(flyout);
            flyout.Opening += (_, _) =>
            {
                EnsureSelectedBranchesExpanded();
                Populate();
            };
            flyout.Closed += (_, _) =>
            {
                StopAllBranchAnimations();
                _content?.Children.Clear();
                _nodeViews.Clear();
                _sectionViews.Clear();
                _structureKey = "";
                _lastTouchPressTick = 0;
            };
            _flyout = flyout;
            return flyout;
        }

        private void StopAllBranchAnimations()
        {
            foreach (var view in _nodeViews.Values)
            {
                if (view.ExpandTimer is { } timer)
                {
                    timer.Stop();
                    view.ExpandTimer = null;
                }
            }
        }

        private static string ComputeStructureKey(FilterSection[] sections)
        {
            var sb = new System.Text.StringBuilder();
            void AppendNodes(FilterOptionNode[] nodes)
            {
                foreach (var n in nodes)
                {
                    sb.Append(n.Key).Append('|').Append(n.Label).Append(';');
                    if (n.HasChildren)
                    {
                        sb.Append('[');
                        AppendNodes(n.Children!);
                        sb.Append(']');
                    }
                }
            }
            foreach (var s in sections)
            {
                sb.Append(s.Key).Append(':').Append(s.Title).Append('{');
                AppendNodes(s.Items);
                sb.Append('}');
            }
            return sb.ToString();
        }

        private void EnsureSelectedBranchesExpanded()
        {
            void Walk(FilterOptionNode[] nodes)
            {
                foreach (var node in nodes)
                {
                    if (!node.HasChildren) continue;
                    if (node.HasSelectedDescendant()) _expandedBranches.Add(node.Key);
                    Walk(node.Children!);
                }
            }
            foreach (var section in _sections) Walk(section.Items);
        }

        private void SyncOpenContent()
        {
            var key = ComputeStructureKey(_sections);
            if (!string.Equals(key, _structureKey, StringComparison.Ordinal))
            {
                EnsureSelectedBranchesExpanded();
                Populate();
                return;
            }
            UpdateSelectionInPlace();
        }

        private void UpdateSelectionInPlace()
        {
            void Walk(FilterOptionNode[] nodes)
            {
                foreach (var node in nodes)
                {
                    if (_nodeViews.TryGetValue(node.Key, out var view))
                    {
                        view.Toggle = node.Toggle;
                        view.ItemButton.Style = node.Selected ? SelectedRowStyle.Value : RowStyle.Value;
                        view.SelectionBar.Opacity = node.Selected ? 1 : 0;
                        view.CheckIcon.Opacity = node.Selected ? 1 : 0;
                        AutomationProperties.SetItemStatus(view.ItemButton, node.Selected ? _selectedStatus : _unselectedStatus);
                        if (view.CollapsedDot is { } dot)
                        {
                            var expanded = _expandedBranches.Contains(node.Key);
                            dot.Visibility = !expanded && node.HasSelectedDescendant() ? Visibility.Visible : Visibility.Collapsed;
                        }
                    }
                    if (node.HasChildren) Walk(node.Children!);
                }
            }

            foreach (var section in _sections)
            {
                if (_sectionViews.TryGetValue(section.Key, out var sectionView))
                {
                    sectionView.Clear = section.Clear;
                    sectionView.ClearButton.Visibility = section.Clear is not null ? Visibility.Visible : Visibility.Collapsed;
                }
                Walk(section.Items);
            }
        }

        private void AnimateBranch(NodeView view, FilterOptionNode node, bool expand)
        {
            if (view.ChildrenHost is not { } host || view.ChildrenPanel is not { } panel) return;
            if (view.ExpandTimer is { } existing)
            {
                existing.Stop();
                view.ExpandTimer = null;
            }

            if (view.CollapsedDot is { } dot)
                dot.Visibility = !expand && HasSelectedDescendantInCurrentData(node.Key) ? Visibility.Visible : Visibility.Collapsed;

            var targetAngle = expand ? 90.0 : 0.0;
            if (!SystemMotion.AnimationsEnabled || host.DispatcherQueue is not { } dispatcher)
            {
                if (view.ChevronRotation is { } rot) rot.Angle = targetAngle;
                host.Clip = null;
                host.Height = double.NaN;
                host.Opacity = 1;
                host.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
                return;
            }

            var fromAngle = view.ChevronRotation?.Angle ?? (expand ? 0.0 : 90.0);
            var startHeight = host.Visibility == Visibility.Visible
                ? (double.IsNaN(host.Height) ? host.ActualHeight : host.Height)
                : 0.0;
            var fromOpacity = host.Visibility == Visibility.Visible ? host.Opacity : 0.0;

            host.Visibility = Visibility.Visible;
            var measureWidth = host.ActualWidth > 1 ? host.ActualWidth : Math.Max(180, _content?.ActualWidth ?? 0);
            panel.Measure(new Size(measureWidth, double.PositiveInfinity));
            var fullHeight = Math.Max(panel.DesiredSize.Height + host.Padding.Top + host.Padding.Bottom, 0);
            var endHeight = expand ? fullHeight : 0.0;
            var endOpacity = expand ? 1.0 : 0.0;
            var durationMs = expand ? 185.0 : 145.0;

            var clip = new RectangleGeometry { Rect = new Rect(0, 0, Math.Max(measureWidth, 400), startHeight) };
            host.Clip = clip;
            host.Height = startHeight;
            host.Opacity = fromOpacity;

            var startTick = Stopwatch.GetTimestamp();
            var timer = dispatcher.CreateTimer();
            timer.Interval = TimeSpan.FromMilliseconds(16);
            timer.IsRepeating = true;
            timer.Tick += (sender, _) =>
            {
                if (!ReferenceEquals(view.ExpandTimer, sender))
                {
                    sender.Stop();
                    return;
                }
                if (!host.IsLoaded || host.XamlRoot is null)
                {
                    sender.Stop();
                    view.ExpandTimer = null;
                    host.Clip = null;
                    host.Height = double.NaN;
                    host.Opacity = 1;
                    host.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
                    return;
                }
                var t = Math.Clamp(Stopwatch.GetElapsedTime(startTick).TotalMilliseconds / durationMs, 0, 1);
                var eased = expand ? 1 - Math.Pow(1 - t, 3) : t * t * (3 - 2 * t);

                if (view.ChevronRotation is { } rot)
                    rot.Angle = fromAngle + (targetAngle - fromAngle) * eased;

                var h = Math.Max(0, startHeight + (endHeight - startHeight) * eased);
                host.Height = h;
                host.Opacity = fromOpacity + (endOpacity - fromOpacity) * eased;
                clip.Rect = new Rect(0, 0, Math.Max(host.ActualWidth, 400), h);

                if (t >= 1)
                {
                    sender.Stop();
                    view.ExpandTimer = null;
                    if (view.ChevronRotation is { } finalRot) finalRot.Angle = targetAngle;
                    host.Clip = null;
                    host.Height = double.NaN;
                    host.Opacity = 1;
                    host.Visibility = expand ? Visibility.Visible : Visibility.Collapsed;
                }
            };
            view.ExpandTimer = timer;
            timer.Start();
        }

        private bool HasSelectedDescendantInCurrentData(string key)
        {
            FilterOptionNode? Find(FilterOptionNode[] nodes)
            {
                foreach (var n in nodes)
                {
                    if (n.Key == key) return n;
                    if (n.HasChildren && Find(n.Children!) is { } match) return match;
                }
                return null;
            }
            foreach (var s in _sections)
            {
                if (Find(s.Items) is { } found) return found.HasSelectedDescendant();
            }
            return false;
        }

        private void Populate()
        {
            if (_content is not { } content) return;
            StopAllBranchAnimations();
            content.Children.Clear();
            _nodeViews.Clear();
            _sectionViews.Clear();
            _structureKey = ComputeStructureKey(_sections);

            var touchMode = IsTouchActive();
            var subtleStyle = Application.Current.Resources.TryGetValue("SubtleButtonStyle", out var subtleObj) && subtleObj is Style subtle ? subtle : null;
            var dividerBrush = Application.Current.Resources.TryGetValue("DividerStrokeColorDefaultBrush", out var divObj) && divObj is Brush div ? div : null;
            var secondaryBrush = Application.Current.Resources.TryGetValue("TextFillColorSecondaryBrush", out var secObj) && secObj is Brush sec ? sec : null;
            var accentTextBrush = Application.Current.Resources.TryGetValue("AccentTextFillColorPrimaryBrush", out var accTxtObj) && accTxtObj is Brush accTxt ? accTxt : null;

            void PopulateTree(StackPanel container, FilterOptionNode[] nodes, int depth, bool reserveChevronColumn)
            {
                foreach (var node in nodes)
                {
                    var expanded = node.HasChildren && _expandedBranches.Contains(node.Key);
                    var rowGrid = new Microsoft.UI.Xaml.Controls.Grid();
                    var col = 0;
                    RotateTransform? chevronRotation = null;
                    if (reserveChevronColumn)
                    {
                        rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(ChevronSlotWidth) });
                        if (node.HasChildren)
                        {
                            chevronRotation = new RotateTransform { Angle = expanded ? 90 : 0 };
                            var chevronGlyph = WindowsIcons.Create(AppIcons.ChevronRight, 10);
                            chevronGlyph.RenderTransformOrigin = new Point(0.5, 0.5);
                            chevronGlyph.RenderTransform = chevronRotation;

                            var chevronBtn = new Button
                            {
                                Content = chevronGlyph,
                                Width = ChevronSlotWidth,
                                Height = touchMode ? 40 : 32,
                                Padding = new Thickness(0),
                                MinWidth = 0,
                                MinHeight = 0,
                                CornerRadius = new CornerRadius(4),
                                VerticalAlignment = VerticalAlignment.Center,
                            };
                            if (subtleStyle is not null) chevronBtn.Style = subtleStyle;
                            AutomationProperties.SetName(chevronBtn, node.FullLabel ?? node.Label);
                            var capturedNode = node;
                            chevronBtn.Click += (_, _) =>
                            {
                                var nextExpand = _expandedBranches.Add(capturedNode.Key);
                                if (!nextExpand) _expandedBranches.Remove(capturedNode.Key);
                                if (_nodeViews.TryGetValue(capturedNode.Key, out var nv))
                                    AnimateBranch(nv, capturedNode, nextExpand);
                            };
                            Microsoft.UI.Xaml.Controls.Grid.SetColumn(chevronBtn, col);
                            rowGrid.Children.Add(chevronBtn);
                        }
                        col++;
                    }
                    rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                    var itemGrid = new Microsoft.UI.Xaml.Controls.Grid { VerticalAlignment = VerticalAlignment.Center };
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // indicator
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // icon
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // label
                    itemGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // dot / check

                    var indicator = new Border
                    {
                        Style = IndicatorStyle.Value,
                        Opacity = node.Selected ? 1 : 0,
                    };
                    var icon = WindowsIcons.Create(node.Glyph, 14);
                    var label = new TextBlock
                    {
                        Text = node.Label,
                        VerticalAlignment = VerticalAlignment.Center,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                        Margin = new Thickness(8, 0, 8, 0),
                    };
                    ApplyActionTypography(label);

                    var trailing = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
                    Border? collapsedDot = null;
                    if (node.HasChildren && accentTextBrush is not null)
                    {
                        collapsedDot = new Border
                        {
                            Width = 6,
                            Height = 6,
                            CornerRadius = new CornerRadius(3),
                            Background = accentTextBrush,
                            VerticalAlignment = VerticalAlignment.Center,
                            IsHitTestVisible = false,
                            Visibility = !expanded && node.HasSelectedDescendant() ? Visibility.Visible : Visibility.Collapsed,
                        };
                        trailing.Children.Add(collapsedDot);
                    }
                    var checkIcon = WindowsIcons.Create(AppIcons.Checkmark, 12);
                    checkIcon.Opacity = node.Selected ? 1 : 0;
                    trailing.Children.Add(checkIcon);

                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(indicator, 0);
                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(icon, 1);
                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(label, 2);
                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(trailing, 3);
                    itemGrid.Children.Add(indicator);
                    itemGrid.Children.Add(icon);
                    itemGrid.Children.Add(label);
                    itemGrid.Children.Add(trailing);

                    var itemBtn = new Button
                    {
                        Content = itemGrid,
                        Style = node.Selected ? SelectedRowStyle.Value : RowStyle.Value,
                    };
                    if (touchMode)
                    {
                        itemBtn.MinHeight = 42;
                        itemBtn.Padding = new Thickness(10, 8, 10, 8);
                    }
                    var fullLabel = node.FullLabel ?? node.Label;
                    AutomationProperties.SetName(itemBtn, fullLabel);
                    AutomationProperties.SetItemStatus(itemBtn, node.Selected ? _selectedStatus : _unselectedStatus);
                    if (!string.Equals(fullLabel, node.Label, StringComparison.Ordinal))
                        ToolTipService.SetToolTip(itemBtn, fullLabel);

                    var view = new NodeView
                    {
                        Key = node.Key,
                        ItemButton = itemBtn,
                        SelectionBar = indicator,
                        CheckIcon = checkIcon,
                        CollapsedDot = collapsedDot,
                        ChevronRotation = chevronRotation,
                        Toggle = node.Toggle,
                    };
                    itemBtn.Click += (_, _) => view.Toggle?.Invoke();

                    Microsoft.UI.Xaml.Controls.Grid.SetColumn(itemBtn, col);
                    rowGrid.Children.Add(itemBtn);
                    container.Children.Add(rowGrid);

                    if (node.HasChildren)
                    {
                        var childrenPanel = new StackPanel { Spacing = 2 };
                        PopulateTree(childrenPanel, node.Children!, depth + 1, reserveChevronColumn: true);
                        var guideLeft = ChevronSlotWidth / 2;
                        var guideHost = new Border
                        {
                            BorderThickness = new Thickness(1, 0, 0, 0),
                            Margin = new Thickness(guideLeft, 1, 0, 2),
                            Padding = new Thickness(Math.Max(0, LevelIndent - guideLeft - 1), 1, 0, 1),
                            Child = childrenPanel,
                            Visibility = expanded ? Visibility.Visible : Visibility.Collapsed,
                        };
                        if (dividerBrush is not null) guideHost.BorderBrush = dividerBrush;
                        view.ChildrenHost = guideHost;
                        view.ChildrenPanel = childrenPanel;
                        container.Children.Add(guideHost);
                    }

                    _nodeViews[node.Key] = view;
                }
            }

            static bool HasAnyHierarchy(FilterOptionNode[] nodes)
            {
                foreach (var n in nodes)
                    if (n.HasChildren) return true;
                return false;
            }

            for (var s = 0; s < _sections.Length; s++)
            {
                var section = _sections[s];
                if (s > 0)
                {
                    var divider = new Border { Height = 1, Margin = new Thickness(6, 4, 6, 4), IsHitTestVisible = false };
                    if (dividerBrush is not null) divider.Background = dividerBrush;
                    content.Children.Add(divider);
                }

                var headerRow = new Microsoft.UI.Xaml.Controls.Grid
                {
                    MinHeight = 22,
                    Margin = new Thickness(8, s > 0 ? 1 : 2, 4, 2),
                };
                headerRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                headerRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var heading = new TextBlock
                {
                    Text = section.Title,
                    FontFamily = ActionFont,
                    FontSize = 12,
                    VerticalAlignment = VerticalAlignment.Center,
                    IsHitTestVisible = false,
                };
                if (secondaryBrush is not null) heading.Foreground = secondaryBrush;
                AutomationProperties.SetHeadingLevel(heading, Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level2);
                Microsoft.UI.Xaml.Controls.Grid.SetColumn(heading, 0);
                headerRow.Children.Add(heading);

                var clearText = new TextBlock
                {
                    Text = _clearLabel,
                    FontFamily = ActionFont,
                    FontSize = 12,
                    VerticalAlignment = VerticalAlignment.Center,
                };
                if (accentTextBrush is not null) clearText.Foreground = accentTextBrush;
                var clearBtn = new Button
                {
                    Content = clearText,
                    CornerRadius = new CornerRadius(4),
                    MinWidth = 0,
                    MinHeight = 0,
                    Padding = touchMode ? new Thickness(8, 4, 8, 4) : new Thickness(6, 1, 6, 1),
                    VerticalAlignment = VerticalAlignment.Center,
                    Visibility = section.Clear is not null ? Visibility.Visible : Visibility.Collapsed,
                };
                if (subtleStyle is not null) clearBtn.Style = subtleStyle;
                AutomationProperties.SetName(clearBtn, _clearLabel);
                var sectionView = new SectionView
                {
                    Key = section.Key,
                    ClearButton = clearBtn,
                    Clear = section.Clear,
                };
                clearBtn.Click += (_, _) => sectionView.Clear?.Invoke();
                _sectionViews[section.Key] = sectionView;
                Microsoft.UI.Xaml.Controls.Grid.SetColumn(clearBtn, 1);
                headerRow.Children.Add(clearBtn);

                content.Children.Add(headerRow);

                var treePanel = new StackPanel { Spacing = 2 };
                PopulateTree(treePanel, section.Items, depth: 0, reserveChevronColumn: HasAnyHierarchy(section.Items));
                content.Children.Add(treePanel);
            }
        }
    }
}
