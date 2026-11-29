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
    private const string FavoriteGlyph = "\uE734";
    private const double CompactSidebarWidth = 48;
    private const double CompactSidebarButtonWidth = 40;
    private const string Archive = "vault:archive";
    private const string Trash = "vault:trash";
    private const string FolderGroup = "vault:folders";
    private const string NoFolder = "vault:no-folder";
    private const string FolderPrefix = "vault:folder:";
    private const string TypePrefix = "vault:type:";
    private const string Personal = "vault:personal";
    private const string OrganizationPrefix = "vault:organization:";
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

    private static bool IsSidebarHeading(string tag) => tag is VaultGroup or TypeGroup or ToolsGroup or OwnershipGroup or FolderGroup or PinnedGroup;
    private static bool ShowSidebarItem(Preferences preferences, string tag) => !preferences.HiddenSidebarItems.Contains(tag);

    private static NavigationViewItemData[] VaultNavigation(UiText t, VaultItems vault, bool hasCodes, Preferences preferences,
        IReadOnlyList<Guid> pinnedSharedFolders)
    {
        var items = new List<NavigationViewItemData>
        {
            SidebarItem(t.Get("Vault.AllItems"), "\uE8FD", Vault),
        };
        if (ShowSidebarItem(preferences, Favorites))
            items.Add(SidebarItem(t.Get("Settings.Favorites"), FavoriteGlyph, Favorites));
        if (hasCodes && ShowSidebarItem(preferences, VerificationCodes))
            items.Add(SidebarItem(t.Get("Settings.VerificationCodes"), "\uE916", VerificationCodes));
        var comparer = StringComparer.Create(t.Culture, ignoreCase: true);
        var pinned = VaultSharedFolderPins.Resolve(vault, pinnedSharedFolders, comparer);
        if (pinned.Count > 0)
            items.Add(SidebarItem(t.Get("Vault.PinnedFolders"), "\uE718", PinnedGroup) with
            {
                Children = pinned.Select(folder => PinnedFolderItem(folder, folder.Folder.Id)).ToArray(),
            });

        var types = VaultTypes.Where(type => ShowSidebarItem(preferences, TypePrefix + type))
            .Select(type => SidebarItem(ItemType(t, type), ItemGlyph(type), TypePrefix + type)).ToArray();
        if (types.Length > 0)
            items.Add(SidebarItem(t.Get("Vault.ItemTypes"), "\uE80A", TypeGroup) with { Children = types });
        if (vault.Organizations.Count > 0)
        {
            var owners = new List<NavigationViewItemData> { SidebarItem(t.Get("Vault.MyVault"), "\uE77B", Personal) };
            foreach (var organization in vault.Organizations)
            {
                var collections = VaultFolderHierarchy.Build(vault.Collections.Where(collection => collection.OrganizationId == organization.Id)
                    .Select(collection => new VaultFolder(collection.Id, collection.Name)).ToArray(), comparer);
                owners.Add(SidebarItem(organization.Name, "\uE902", OrganizationPrefix + organization.Id.ToString("N")) with
                {
                    Children = collections.Select(SharedFolderItem).ToArray(),
                });
            }
            items.Add(SidebarItem(t.Get("Vault.Ownership"), "\uE902", OwnershipGroup) with { Children = owners.ToArray() });
        }
        static NavigationViewItemData FolderItem(VaultFolderNode node) =>
            SidebarItem(node.Label, "\uE8B7", FolderPrefix + node.Folder.Id.ToString("N")) with
            {
                Children = node.Children.Select(FolderItem).ToArray(),
            };

        if (ShowSidebarItem(preferences, FolderGroup))
        {
            var folders = VaultFolderHierarchy.Build(vault.Folders, comparer);
            items.Add(SidebarItem(t.Get("Vault.Folders"), "\uE8B7", FolderGroup) with
            {
                Children = [.. folders.Select(FolderItem), SidebarItem(t.Get("Common.NoFolder"), "\uE8B7", NoFolder)],
            });
        }
        if (ShowSidebarItem(preferences, Archive)) items.Add(SidebarItem(t.Get("Settings.Archive"), "\uE7B8", Archive));
        if (ShowSidebarItem(preferences, Trash)) items.Add(SidebarItem(t.Get("Settings.Trash"), "\uE74D", Trash));
        var groups = new List<NavigationViewItemData>
        {
            SidebarItem(t.Get("Common.Vault"), "\uE8F1", VaultGroup) with { Children = items.ToArray() },
        };
        AddToolsNavigation(groups, t, preferences);
        return groups.ToArray();
    }

    private static NavigationViewItemData SharedFolderItem(VaultFolderNode node) =>
        SidebarItem(node.Label, "\uE8B7", CollectionPrefix + node.Folder.Id.ToString("N")) with
        {
            Children = node.Children.Select(SharedFolderItem).ToArray(),
        };

    private static NavigationViewItemData PinnedFolderItem(VaultFolderNode node, Guid root) =>
        SidebarItem(node.Label, "\uE8B7", $"{PinnedCollectionPrefix}{root:N}/{node.Folder.Id:N}") with
        {
            Children = node.Children.Select(child => PinnedFolderItem(child, root)).ToArray(),
        };

    private static string ResolveVaultPage(string page, VaultItems? vault, IReadOnlyList<Guid> pins, out string canonical)
    {
        canonical = page;
        if (page.StartsWith(CollectionPrefix, StringComparison.Ordinal)
            && Guid.TryParseExact(page.AsSpan(CollectionPrefix.Length), "N", out var collection)
            && vault is not null && !vault.Collections.Any(folder => folder.Id == collection))
            return canonical = Vault;
        if (!page.StartsWith(PinnedCollectionPrefix, StringComparison.Ordinal) || vault is null) return page;

        var route = page.AsSpan(PinnedCollectionPrefix.Length);
        if (route.Length != 65 || route[32] != '/'
            || !Guid.TryParseExact(route[..32], "N", out var rootId)
            || !Guid.TryParseExact(route[33..], "N", out var folderId)
            || vault.Collections.FirstOrDefault(folder => folder.Id == folderId) is not { } child)
            return canonical = Vault;

        canonical = $"{CollectionPrefix}{folderId:N}";
        if (!pins.Contains(rootId) || vault.Collections.FirstOrDefault(folder => folder.Id == rootId) is not { } root
            || root.OrganizationId != child.OrganizationId
            || !vault.Organizations.Any(organization => organization.Id == root.OrganizationId))
            return canonical;
        return rootId == folderId || child.Name.Trim('/').StartsWith(root.Name.Trim('/') + "/", StringComparison.Ordinal)
            ? page : canonical;
    }

    private static NavigationViewItemData[] LockedNavigation(UiText t) =>
        [SidebarItem(t.Get("Common.Vault"), "\uE72E", Vault)];

    private static void AddToolsNavigation(List<NavigationViewItemData> items, UiText t, Preferences preferences)
    {
        var tools = new[] { SidebarItem(t.Get("Common.Send"), "\uE724", Send), GeneratorNavigation(t),
            SidebarItem(t.Get("Settings.Import"), "\uE898", Import), SidebarItem(t.Get("Settings.Export"), "\uE896", Export) }
            .Where(item => ShowSidebarItem(preferences, item.Tag!)).ToArray();
        if (tools.Length > 0)
            items.Add(SidebarItem(t.Get("Settings.Tools"), "\uE90F", ToolsGroup) with { Children = tools });
    }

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

        void Align(object? sender, object args)
        {
            if (SidebarItemLayout.FindPart(titleBar, "PART_PaneToggleButton") is not Button { ActualWidth: > 0 } button) return;
            titleBar.LayoutUpdated -= Align;
            var currentLeft = button.TransformToVisual(titleBar).TransformPoint(default).X;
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
        var y = header.TransformToVisual(view).TransformPoint(default).Y;
        if (y < 0 || y + header.ActualHeight > view.ViewportHeight)
            header.StartBringIntoView(new BringIntoViewOptions { AnimationDesired = false, VerticalAlignmentRatio = 0.5 });
    }

    private static NavigationViewItemData GeneratorNavigation(UiText t) =>
        SidebarItem(t.Get("Generator.Generator"), "\uE72C", Generator);
}
