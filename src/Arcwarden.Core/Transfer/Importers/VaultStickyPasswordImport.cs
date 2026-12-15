using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static JsonObject ParseStickyPasswordXml(byte[] data, CancellationToken cancellation)
    {
        try
        {
            var root = ReadImportXml(data).Root;
            if (root?.Name != "root" || root.Element("Database") is not { } database) throw new VaultInputException();

            var logins = IndexStickyPasswordRecords(database.Element("Logins"), "Login", cancellation);
            var groups = IndexStickyPasswordRecords(database.Element("Groups"), "Group", cancellation);
            var items = new JsonArray();
            var folders = new JsonArray();
            var folderIds = new Dictionary<string, Guid>(StringComparer.Ordinal);
            var groupPaths = new Dictionary<string, Guid?>(StringComparer.Ordinal);
            var linked = new HashSet<string>(StringComparer.Ordinal);

            foreach (var account in database.Element("Accounts")?.Elements("Account") ?? [])
            {
                cancellation.ThrowIfCancellationRequested();
                var accountLinks = new HashSet<string>(StringComparer.Ordinal);
                foreach (var link in account.Element("LoginLinks")?.Elements("Login") ?? [])
                {
                    cancellation.ThrowIfCancellationRequested();
                    if ((string?)link.Attribute("SourceLoginID") is not { Length: > 0 } id || !accountLinks.Add(id)) continue;
                    if (!logins.TryGetValue(id, out var login)) throw new VaultInputException();
                    linked.Add(id);
                    AddItem(login, account, FolderFor((string?)account.Attribute("ParentID")));
                }
            }
            foreach (var (id, login) in logins)
            {
                cancellation.ThrowIfCancellationRequested();
                if (!linked.Contains(id)) AddItem(login, null, null);
            }
            if (items.Count == 0) throw new VaultInputException();
            return new JsonObject { ["items"] = items, ["folders"] = folders };

            Guid? FolderFor(string? groupId)
            {
                if (string.IsNullOrEmpty(groupId)) return null;
                if (groupPaths.TryGetValue(groupId, out var cached)) return cached;
                var seen = new HashSet<string>(StringComparer.Ordinal);
                var segments = new Stack<string>();
                for (var id = groupId; id is not null && groups.TryGetValue(id, out var group); id = (string?)group.Attribute("ParentID"))
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (!seen.Add(id) || seen.Count > 100) throw new VaultInputException();
                    if ((string?)group.Attribute("Name") is { } name && !string.IsNullOrWhiteSpace(name))
                        segments.Push(name);
                }
                Guid? folderId = null;
                if (segments.Count > 0)
                {
                    var path = string.Join('/', segments);
                    if (!folderIds.TryGetValue(path, out var id))
                    {
                        folderIds.Add(path, id = Guid.NewGuid());
                        folders.Add((JsonNode)new JsonObject { ["id"] = id, ["name"] = path });
                    }
                    folderId = id;
                }
                groupPaths.Add(groupId, folderId);
                return folderId;
            }

            void AddItem(XElement login, XElement? account, Guid? folderId)
            {
                if (items.Count >= 10000) throw new VaultInputException();
                var title = (string?)account?.Attribute("Name");
                var username = (string?)login.Attribute("Name");
                var url = (string?)account?.Attribute("Link");
                items.Add((JsonNode)new JsonObject
                {
                    ["name"] = !string.IsNullOrWhiteSpace(title) ? title : !string.IsNullOrWhiteSpace(username) ? username : "Sticky Password login",
                    ["type"] = 1,
                    ["folderId"] = folderId,
                    ["notes"] = ((string?)account?.Attribute("Comments"))?.Replace("/n", "\n", StringComparison.Ordinal),
                    ["login"] = new JsonObject
                    {
                        ["username"] = username, ["password"] = (string?)login.Attribute("Password"),
                        ["uris"] = string.IsNullOrWhiteSpace(url) ? null : new JsonArray(new JsonObject { ["uri"] = url }),
                    },
                });
            }
        }
        catch (XmlException)
        {
            throw new VaultInputException();
        }
    }

    private static Dictionary<string, XElement> IndexStickyPasswordRecords(XElement? container, XName name, CancellationToken cancellation)
    {
        var result = new Dictionary<string, XElement>(StringComparer.Ordinal);
        foreach (var node in container?.Elements(name) ?? [])
        {
            cancellation.ThrowIfCancellationRequested();
            if ((string?)node.Attribute("ID") is not { } id || string.IsNullOrWhiteSpace(id)) continue;
            if (result.Count >= 10000 || !result.TryAdd(id, node)) throw new VaultInputException();
        }
        return result;
    }
}
