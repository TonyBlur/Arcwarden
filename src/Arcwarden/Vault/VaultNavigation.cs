using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Media;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private const string Favorites = "vault:favorites";
    private const string FavoriteGlyph = AppIcons.Star;
    private const double CompactSidebarWidth = 48;
    private const double CompactSidebarButtonWidth = 40;
    private const int MaxSidebarVisualDepth = 5;
    private const string Archive = "vault:archive";
    private const string Trash = "vault:trash";
    private const string FolderGroup = "vault:folders";
    private const string SharedFoldersPageRoute = "vault:shared-folders";
    private const string NoFolder = "vault:no-folder";
    private const string FolderPrefix = "vault:folder:";
    private const string TypePrefix = "vault:type:";
    private const string Personal = "vault:personal";
    private const string OrganizationPrefix = "vault:organization:";
    private const string UnassignedPrefix = "vault:unassigned:";
    private const string CollectionPrefix = "vault:collection:";
    private const string PinnedCollectionPrefix = "vault:pinned-collection:";
    private const string PinnedGroup = "sidebar:pinned";
    private static readonly int[] VaultTypes = [1, 3, 6, 4, 7, 8, 2, 5];

    private const string TypeGroup = "sidebar:types";
    private const string VaultGroup = "sidebar:vault";
    private const string ToolsGroup = "sidebar:tools";
    private const string OwnershipGroup = "sidebar:vaults";

    private static NavigationViewItemData SidebarItem(string label, string glyph, string tag) =>
        NavItem(label, null, tag) with { IconElement = FontIcon(glyph, WindowsIcons.Family, 16) };

    private static bool IsSidebarHeading(string tag) => tag is VaultGroup or TypeGroup or ToolsGroup or OwnershipGroup or PinnedGroup;
    private static bool ShowSidebarItem(Preferences preferences, string tag) => !preferences.HiddenSidebarItems.Contains(tag);

    private sealed record SidebarEntry(string Tag, string Label, string Glyph);

    private static SidebarEntry[] VaultSidebarEntries(UiText t) =>
    [
        new(Favorites, t.Get("Settings.Favorites"), FavoriteGlyph),
        new(VerificationCodes, t.Get("Settings.VerificationCodes"), AppIcons.Timer),
        new(PinnedGroup, t.Get("Vault.PinnedFolders"), AppIcons.Pin),
        new(TypeGroup, t.Get("Vault.ItemTypes"), AppIcons.ItemTypes),
        new(OwnershipGroup, t.Get("Vault.Ownership"), AppIcons.Organization),
        new(SharedFoldersPageRoute, t.Get("Vault.FilterSharedFolders"), AppIcons.SharedFolder),
        new(FolderGroup, t.Get("Vault.FilterMyFolders"), AppIcons.Folder),
        new(Archive, t.Get("Settings.Archive"), AppIcons.Archive),
        new(Trash, t.Get("Settings.Trash"), AppIcons.Delete),
    ];

    private static SidebarEntry[] ToolSidebarEntries(UiText t) =>
    [
        new(Send, t.Get("Common.Send"), AppIcons.Send),
        new(Generator, t.Get("Generator.Generator"), AppIcons.Refresh),
        new(PasswordHealth, t.Get("PasswordHealth.Title"), AppIcons.Shield),
        new(Import, t.Get("Settings.Import"), AppIcons.Upload),
        new(Export, t.Get("Settings.Export"), AppIcons.Download),
    ];

    private static string[] ResolveSidebarOrder(string[] defaults, string[] saved)
    {
        var remaining = defaults.ToHashSet(StringComparer.Ordinal);
        return [.. saved.Where(remaining.Remove), .. defaults.Where(remaining.Contains)];
    }

    private static NavigationViewItemData[] ApplySidebarOrder(List<NavigationViewItemData> items, string[] saved)
    {
        if (saved.Length == 0) return items.ToArray();

        var byTag = items.ToDictionary(item => item.Tag!, StringComparer.Ordinal);
        return ResolveSidebarOrder(items.Select(item => item.Tag!).ToArray(), saved)
            .Select(tag => byTag[tag]).ToArray();
    }

    private static NavigationViewItemData[] VaultNavigation(UiText t, VaultItems vault, bool hasCodes, Preferences preferences,
        IReadOnlyList<VaultSharedFolderTree> sharedFolderTrees, IReadOnlyList<Guid> pinnedSharedFolders)
    {
        var items = new List<NavigationViewItemData>();
        var comparer = StringComparer.Create(t.Culture, ignoreCase: true);
        foreach (var entry in VaultSidebarEntries(t))
        {
            if (!ShowSidebarItem(preferences, entry.Tag)) continue;

            var item = SidebarItem(entry.Label, entry.Glyph, entry.Tag);
            switch (entry.Tag)
            {
                case VerificationCodes when !hasCodes:
                case SharedFoldersPageRoute when vault.Organizations.Count == 0:
                case OwnershipGroup when vault.Organizations.Count == 0:
                    continue;

                case PinnedGroup:
                    var pins = VaultSharedFolderPins.Resolve(sharedFolderTrees, pinnedSharedFolders, comparer);
                    if (pins.Count == 0) continue;
                    item = item with { Children = pins.Select(folder => PinnedFolderItem(folder, folder.Folder.Id, depth: 2)).ToArray() };
                    break;

                case TypeGroup:
                    var types = VaultTypes.Where(type => ShowSidebarItem(preferences, TypePrefix + type))
                        .Select(type => SidebarItem(ItemType(t, type), ItemGlyph(type), TypePrefix + type)).ToList();
                    if (types.Count == 0) continue;
                    item = item with { Children = ApplySidebarOrder(types, preferences.SidebarItemOrder) };
                    break;

                case OwnershipGroup:
                    var defaultCollections = vault.Collections.Where(folder => folder.IsDefault).ToLookup(folder => folder.OrganizationId);
                    var owners = new List<NavigationViewItemData> { SidebarItem(t.Get("Vault.MyVault"), AppIcons.Person, Personal) };
                    foreach (var tree in sharedFolderTrees)
                    {
                        var organization = tree.Organization;
                        owners.Add(SidebarItem(organization.Name, AppIcons.Organization, OrganizationPrefix + organization.Id.ToString("N")) with
                        {
                            Children = [.. defaultCollections[organization.Id]
                                .Select(folder => SidebarItem(t.Get("Vault.FilterMyItems"), AppIcons.Person, SharedFolderRoute(folder.Id))),
                                .. (organization.CanViewUnassigned
                                    ? new[] { SidebarItem(t.Get("Vault.Unassigned"), AppIcons.Folder, UnassignedRoute(organization.Id)) }
                                    : []),
                                .. tree.Roots.Select(root => SharedFolderItem(root, depth: 3))],
                        });
                    }
                    item = item with { Children = owners.ToArray() };
                    break;

                case FolderGroup:
                    var folders = VaultFolderHierarchy.Build(vault.Folders, comparer);
                    item = item with
                    {
                        Children = [.. folders.Select(folder => FolderItem(folder, depth: 2)), SidebarItem(t.Get("Common.NoFolder"), AppIcons.Folder, NoFolder)],
                    };
                    break;
            }
            items.Add(item);
        }

        var groups = new List<NavigationViewItemData>
        {
            SidebarItem(t.Get("Common.Vault"), AppIcons.Vault, VaultGroup) with
            {
                Children = [SidebarItem(t.Get("Vault.AllItems"), AppIcons.AllItems, Vault), .. ApplySidebarOrder(items, preferences.SidebarItemOrder)],
            },
        };
        var tools = ToolSidebarEntries(t).Where(entry => ShowSidebarItem(preferences, entry.Tag))
            .Select(entry => SidebarItem(entry.Label, entry.Glyph, entry.Tag)).ToList();
        if (tools.Count > 0)
            groups.Add(SidebarItem(t.Get("Settings.Tools"), AppIcons.Tools, ToolsGroup) with { Children = ApplySidebarOrder(tools, preferences.SidebarItemOrder) });
        return groups.ToArray();

        static NavigationViewItemData FolderItem(VaultFolderNode node, int depth) =>
            SidebarItem(node.Label, AppIcons.Folder, FolderPrefix + node.Folder.Id.ToString("N")) with
            {
                Children = depth >= MaxSidebarVisualDepth ? [] : node.Children.Select(child => FolderItem(child, depth + 1)).ToArray(),
            };
    }

    private static NavigationViewItemData SharedFolderItem(VaultFolderNode node, int depth) =>
        SidebarItem(node.Label, AppIcons.Folder, SharedFolderRoute(node.Folder.Id)) with
        {
            Children = depth >= MaxSidebarVisualDepth ? [] : node.Children.Select(child => SharedFolderItem(child, depth + 1)).ToArray(),
        };

    private static NavigationViewItemData PinnedFolderItem(VaultFolderNode node, Guid root, int depth) =>
        SidebarItem(node.Label, AppIcons.Folder, PinnedFolderRoute(root, node.Folder.Id)) with
        {
            Children = depth >= MaxSidebarVisualDepth ? [] : node.Children.Select(child => PinnedFolderItem(child, root, depth + 1)).ToArray(),
        };

    private static string ResolveSidebarSelectedTag(string tag, NavigationViewItemData[] sidebarItems, VaultItems? vault,
        IReadOnlyList<VaultSharedFolderTree> sharedFolderTrees, StringComparer comparer)
    {
        if (HasSidebarTag(sidebarItems, tag) || vault is null) return tag;

        if (tag.StartsWith(FolderPrefix, StringComparison.Ordinal)
            && Guid.TryParseExact(tag.AsSpan(FolderPrefix.Length), "N", out var folderId))
        {
            var path = VaultFolderHierarchy.FindPath(VaultFolderHierarchy.Build(vault.Folders, comparer), folderId);
            for (var i = path.Count - 1; i >= 0; i--)
            {
                var candidate = FolderPrefix + path[i].Folder.Id.ToString("N");
                if (HasSidebarTag(sidebarItems, candidate)) return candidate;
            }
            return HasSidebarTag(sidebarItems, FolderGroup) ? FolderGroup : tag;
        }

        if (tag.StartsWith(CollectionPrefix, StringComparison.Ordinal)
            && Guid.TryParseExact(tag.AsSpan(CollectionPrefix.Length), "N", out var collectionId))
        {
            foreach (var tree in sharedFolderTrees)
            {
                var path = VaultFolderHierarchy.FindPath(tree.Roots, collectionId);
                if (path.Count == 0) continue;
                for (var i = path.Count - 1; i >= 0; i--)
                {
                    var candidate = SharedFolderRoute(path[i].Folder.Id);
                    if (HasSidebarTag(sidebarItems, candidate)) return candidate;
                }
                var orgTag = OrganizationPrefix + tree.Organization.Id.ToString("N");
                if (HasSidebarTag(sidebarItems, orgTag)) return orgTag;
            }
        }
        else if (TryReadPinnedFolderRoute(tag, out var pinRoot, out var pinFolder))
        {
            foreach (var tree in sharedFolderTrees)
            {
                var path = VaultFolderHierarchy.FindPath(tree.Roots, pinFolder);
                if (path.Count == 0) continue;
                for (var i = path.Count - 1; i >= 0; i--)
                {
                    var candidate = PinnedFolderRoute(pinRoot, path[i].Folder.Id);
                    if (HasSidebarTag(sidebarItems, candidate)) return candidate;
                }
            }
        }

        return tag;
    }

    private static bool HasSidebarTag(IEnumerable<NavigationViewItemData> items, string tag)
    {
        foreach (var item in items)
        {
            if (string.Equals(item.Tag, tag, StringComparison.Ordinal)) return true;
            if (item.Children is { Length: > 0 } && HasSidebarTag(item.Children, tag)) return true;
        }
        return false;
    }

    private static string ResolveVaultPage(string page, VaultItems? vault, IReadOnlyList<Guid> pins, out string canonical)
    {
        canonical = page;
        if (page.StartsWith(FolderPrefix, StringComparison.Ordinal)
            && Guid.TryParseExact(page.AsSpan(FolderPrefix.Length), "N", out var folderIdToCheck)
            && vault is not null && !vault.Folders.Any(folder => folder.Id == folderIdToCheck))
            return canonical = FolderGroup;
        if (vault is null) return page;
        var sharedFallback = vault.Organizations.Count > 0 ? SharedFoldersPageRoute : Vault;
        if (page.StartsWith(UnassignedPrefix, StringComparison.Ordinal))
            return TryReadUnassignedRoute(page, out var organization)
                && vault.Organizations.Any(owner => owner.Id == organization && owner.CanViewUnassigned)
                ? page : canonical = sharedFallback;
        if (page.StartsWith(CollectionPrefix, StringComparison.Ordinal))
            return Guid.TryParseExact(page.AsSpan(CollectionPrefix.Length), "N", out var collection)
                && VaultSharedFolders.FindVisible(vault, collection) is not null ? page : canonical = sharedFallback;
        if (!page.StartsWith(PinnedCollectionPrefix, StringComparison.Ordinal)) return page;
        if (!TryReadPinnedFolderRoute(page, out var rootId, out var folderId)
            || VaultSharedFolders.FindVisible(vault, folderId) is not { } child)
            return canonical = sharedFallback;

        canonical = SharedFolderRoute(folderId);
        return VaultSharedFolders.IsInPinnedBranch(vault, pins, rootId, child) ? page : canonical;
    }

    private static string SharedFolderRoute(Guid id) => CollectionPrefix + id.ToString("N");

    private static string UnassignedRoute(Guid organization) => UnassignedPrefix + organization.ToString("N");

    private static bool TryReadUnassignedRoute(string page, out Guid organization)
    {
        organization = default;
        return page.StartsWith(UnassignedPrefix, StringComparison.Ordinal)
            && Guid.TryParseExact(page.AsSpan(UnassignedPrefix.Length), "N", out organization) && organization != Guid.Empty;
    }

    private static string PinnedFolderRoute(Guid root, Guid id) => $"{PinnedCollectionPrefix}{root:N}/{id:N}";

    private static bool TryReadPinnedFolderRoute(string page, out Guid root, out Guid folder)
    {
        root = folder = default;
        if (!page.StartsWith(PinnedCollectionPrefix, StringComparison.Ordinal)) return false;
        var route = page.AsSpan(PinnedCollectionPrefix.Length);
        return route.Length == 65 && route[32] == '/' && Guid.TryParseExact(route[..32], "N", out root)
            && Guid.TryParseExact(route[33..], "N", out folder);
    }

    private static NavigationViewItemData[] LockedNavigation(UiText t) =>
        [SidebarItem(t.Get("Common.Vault"), AppIcons.Lock, Vault)];

    private static void RestoreSidebarExpansion(IEnumerable<object> items, HashSet<string> collapsed)
    {
        foreach (var item in items.OfType<NavigationViewItem>())
        {
            if (item.Tag is not string tag) continue;
            if (item.Content is string label)
            {
                // A data template on the item is inherited by WinUI's icon presenter.
                item.Content = new TextBlock { Text = label, TextWrapping = TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis };
                AutomationProperties.SetName(item, label);
                ToolTipService.SetToolTip(item, label);
            }
            SidebarItemLayout.Attach(item);
            if (item.MenuItems.Count == 0) continue;
            if (IsSidebarHeading(tag)) item.SelectsOnInvoked = false;
            var expanded = !collapsed.Contains(tag);
            if (item.IsExpanded != expanded) item.IsExpanded = expanded;
            SidebarGroupMotion.Attach(item);
            RestoreSidebarExpansion(item.MenuItems, collapsed);
        }
    }

    private static void AlignTitleBarPaneButton(TitleBar titleBar)
    {
        titleBar.LayoutUpdated += Align;
        titleBar.Unloaded += Cleanup;

        void Cleanup(object sender, RoutedEventArgs args)
        {
            titleBar.LayoutUpdated -= Align;
            titleBar.Unloaded -= Cleanup;
        }

        void Align(object? sender, object args)
        {
            if (SidebarItemLayout.FindPart(titleBar, "PART_PaneToggleButton") is not Button { ActualWidth: > 0 } button) return;
            titleBar.LayoutUpdated -= Align;
            titleBar.Unloaded -= Cleanup;
            double currentLeft;
            try { currentLeft = button.TransformToVisual(titleBar).TransformPoint(default).X; }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException) { return; }
            var targetLeft = (CompactSidebarWidth - CompactSidebarButtonWidth) / 2;
            var margin = button.Margin;
            button.Width = CompactSidebarButtonWidth;
            button.Margin = new Thickness(margin.Left + targetLeft - currentLeft, margin.Top, margin.Right, margin.Bottom);
        }
    }

    private static void RevealSidebarSelection(NavigationView navigation)
    {
        if (!navigation.IsPaneOpen || navigation.SelectedItem is not NavigationViewItem selected
            || SidebarItemLayout.FindPresenter(selected) is not { IsLoaded: true } header) return;
        ScrollViewer? view = null;
        for (DependencyObject? node = header; node is not null; node = VisualTreeHelper.GetParent(node))
        {
            if (node is not ScrollViewer { Name: "MenuItemsScrollViewer" } scroll) continue;
            view = scroll;
            break;
        }
        if (view is null || view.ViewportHeight <= 0) return;
        double y;
        try { y = header.TransformToVisual(view).TransformPoint(default).Y; }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException) { return; }
        if (y < 0 || y + header.ActualHeight > view.ViewportHeight)
            header.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false, VerticalAlignmentRatio = 0.5 });
    }

}
