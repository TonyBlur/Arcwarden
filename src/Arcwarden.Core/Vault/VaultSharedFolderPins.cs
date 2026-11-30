using System.Security.Cryptography;
using System.Text;

namespace Arcwarden.Core;

internal static class VaultSharedFolderPins
{
    public static string ScopeKey(AccountProfile account, Guid userId)
    {
        // Use the authenticated server user ID so signing out and back in keeps this device's pins.
        var endpoints = account.Endpoints;
        var scope = $"{userId:N}\n{account.ServerUrl}\n{endpoints?.Api}\n{endpoints?.Identity}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(scope)));
    }

    public static IReadOnlyList<VaultFolderNode> Resolve(IReadOnlyList<VaultSharedFolderTree> trees, IReadOnlyList<Guid> pinned,
        StringComparer comparer)
    {
        if (pinned.Count == 0) return [];
        var wanted = pinned.ToHashSet();
        var nodes = new List<VaultFolderNode>();
        foreach (var tree in trees)
        {
            var pending = new Stack<VaultFolderNode>(tree.Roots);
            while (pending.TryPop(out var node))
            {
                if (wanted.Contains(node.Folder.Id)) nodes.Add(node);
                foreach (var child in node.Children) pending.Push(child);
            }
        }
        return nodes.OrderBy(node => node.Label, comparer).ThenBy(node => node.Folder.Id).ToArray();
    }
}
