using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml.Controls;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private const string Favorites = "vault:favorites";
    private const string Archive = "vault:archive";
    private const string Trash = "vault:trash";
    private const string FolderGroup = "vault:folders";
    private const string NoFolder = "vault:no-folder";
    private const string FolderPrefix = "vault:folder:";
    private const string TypePrefix = "vault:type:";
    private const string Personal = "vault:personal";
    private const string OrganizationPrefix = "vault:organization:";
    private const string CollectionPrefix = "vault:collection:";
    private static readonly int[] VaultTypes = [1, 3, 6, 4, 7, 8, 2, 5];

    private const string TypeGroup = "sidebar:types";
    private const string VaultGroup = "sidebar:vault";
    private const string ToolsGroup = "sidebar:tools";
    private const string OwnershipGroup = "sidebar:vaults";

    private static NavigationViewItemData SidebarItem(string label, string glyph, string tag) =>
        NavItem(label, null, tag) with { IconElement = FontIcon(glyph, WindowsIcons.Family, 16) };

    private static bool IsSidebarHeading(string tag) => tag is VaultGroup or TypeGroup or ToolsGroup or OwnershipGroup or FolderGroup;
    private static bool ShowSidebarItem(Preferences preferences, string tag) => !preferences.HiddenSidebarItems.Contains(tag);

    private static NavigationViewItemData[] VaultNavigation(UiText t, VaultItems vault, bool hasCodes, Preferences preferences)
    {
        var items = new List<NavigationViewItemData>
        {
            SidebarItem(t.Get("Vault.AllItems"), "\uE8FD", Vault),
        };
        if (ShowSidebarItem(preferences, Favorites))
            items.Add(SidebarItem(t.Get("Settings.Favorites"), "\uE734", Favorites));
        if (hasCodes && ShowSidebarItem(preferences, VerificationCodes))
            items.Add(SidebarItem(t.Get("Settings.VerificationCodes"), "\uE916", VerificationCodes));
        var types = VaultTypes.Where(type => ShowSidebarItem(preferences, TypePrefix + type))
            .Select(type => SidebarItem(ItemType(t, type), ItemGlyph(type), TypePrefix + type)).ToArray();
        if (types.Length > 0)
            items.Add(SidebarItem(t.Get("Vault.ItemTypes"), "\uE80A", TypeGroup) with { Children = types });
        if (vault.Organizations.Count > 0)
        {
            var owners = new List<NavigationViewItemData> { SidebarItem(t.Get("Vault.MyVault"), "\uE77B", Personal) };
            foreach (var organization in vault.Organizations)
            {
                var collections = vault.Collections.Where(collection => collection.OrganizationId == organization.Id)
                    .Select(collection => SidebarItem(collection.Name, "\uE8F1", CollectionPrefix + collection.Id.ToString("N"))).ToArray();
                owners.Add(SidebarItem(organization.Name, "\uE902", OrganizationPrefix + organization.Id.ToString("N")) with
                {
                    Children = collections,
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
            var folders = VaultFolderHierarchy.Build(vault.Folders, StringComparer.Create(t.Culture, ignoreCase: true));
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
            if (item.MenuItems.Count == 0 || item.Tag is not string tag) continue;
            if (IsSidebarHeading(tag)) item.SelectsOnInvoked = false;
            var expanded = !collapsed.Contains(tag);
            if (item.IsExpanded != expanded) item.IsExpanded = expanded;
            SidebarGroupMotion.Attach(item);
            RestoreSidebarExpansion(item.MenuItems, collapsed);
        }
    }

    private static NavigationViewItemData GeneratorNavigation(UiText t) =>
        SidebarItem(t.Get("Generator.Generator"), "\uE72C", Generator);
}
