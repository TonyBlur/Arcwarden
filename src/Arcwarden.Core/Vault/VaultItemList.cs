using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private readonly record struct DisplayItemChange(Guid Id, bool ReplacesExisting);
    private sealed record DisplayedItems(WeakReference<VaultItems> Items, int Revision, CultureInfo Culture);
    private sealed record DisplayDelta(int FromRevision, int Revision, Dictionary<Guid, bool> Changes, bool FoldersChanged);

    // The window already retains its current list. Keep a weak reference to
    // avoid holding decrypted summaries after the window drops them.
    private DisplayedItems? _displayedItems;
    private DisplayDelta? _displayDelta;

    internal VaultItems ReadItemsForDisplay()
    {
        lock (_state)
        {
            if (_key is null) return new([], [], 0);
            var culture = CultureInfo.CurrentCulture;
            var cached = _displayedItems;
            VaultItems? previous = null;
            if (cached?.Culture.Equals(culture) == true) cached.Items.TryGetTarget(out previous);
            if (previous is not null && cached!.Revision == _revision) return previous;
            if (_key.Open() is not { } vaultKey) return new([], [], 0);
            try
            {
                var items = previous is not null && _displayDelta is { } delta
                    && delta.FromRevision == cached!.Revision && delta.Revision == _revision
                    ? UpdateDisplayedItems(previous, delta.Changes, delta.FoldersChanged, vaultKey)
                    : ReadItems(vaultKey);
                _displayedItems = new(new(items), _revision, culture);
                _displayDelta = null;
                return items;
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private void CaptureDisplayDelta(IEnumerable<DisplayItemChange> changes, bool foldersChanged)
    {
        var previousRevision = _revision++;
        if (_displayedItems is not { } displayed || !displayed.Items.TryGetTarget(out _))
        {
            _displayDelta = null;
            return;
        }

        var pending = _displayDelta;
        if (displayed.Revision == previousRevision)
            pending = new(previousRevision, previousRevision, [], false);
        if (pending is null || pending.FromRevision != displayed.Revision || pending.Revision != previousRevision)
        {
            _displayDelta = null;
            return;
        }

        // Keep whether each ID existed before its first update, including items which could not be displayed.
        foreach (var change in changes) pending.Changes.TryAdd(change.Id, change.ReplacesExisting);
        _displayDelta = pending with { Revision = _revision, FoldersChanged = pending.FoldersChanged || foldersChanged };
    }

    private VaultItems UpdateDisplayedItems(VaultItems previous, Dictionary<Guid, bool> changes, bool foldersChanged, byte[] vaultKey)
    {
        if (foldersChanged) previous = previous with { Folders = ReadFolders(vaultKey) };
        if (changes.Count == 0) return previous;

        var canShareItems = CanShareListItems(vaultKey);
        var replacements = new List<VaultItem>(changes.Count);
        var replacedRecords = 0;
        foreach (var (id, existed) in changes)
        {
            if (ReadListItem(id, FindCipher(id), vaultKey, canShareItems) is { } item)
                replacements.Add(item);
            if (existed) replacedRecords++;
        }

        var replacedPositions = new List<int>(replacedRecords);
        for (var index = 0; index < previous.Items.Count; index++)
            if (changes.ContainsKey(previous.Items[index].Id)) replacedPositions.Add(index);

        var comparison = CompareByDisplayName();
        replacements.Sort(comparison);
        var insertionPositions = new int[replacements.Count];
        for (var index = 0; index < replacements.Count; index++)
            insertionPositions[index] = FindDisplayPosition(previous.Items, replacements[index], comparison);

        var items = new VaultItem[previous.Items.Count - replacedPositions.Count + replacements.Count];
        var nextReplacement = 0;
        var nextRemoved = 0;
        var output = 0;
        for (var index = 0; index <= previous.Items.Count; index++)
        {
            while (nextReplacement < replacements.Count && insertionPositions[nextReplacement] == index)
                items[output++] = replacements[nextReplacement++];
            if (index == previous.Items.Count) break;
            if (nextRemoved < replacedPositions.Count && replacedPositions[nextRemoved] == index)
                nextRemoved++;
            else items[output++] = previous.Items[index];
        }

        return previous with
        {
            Items = items,
            Unavailable = previous.Unavailable - (replacedRecords - replacedPositions.Count) + changes.Count - replacements.Count,
        };
    }

    private bool CanShareListItems(byte[] vaultKey) =>
        (vaultKey.Length == 64 || _v2Keys is not null) && ItemShareRules().Allowed;

    private static Comparison<VaultItem> CompareByDisplayName()
    {
        var comparer = StringComparer.CurrentCultureIgnoreCase;
        return (left, right) =>
        {
            var byName = comparer.Compare(left.Name, right.Name);
            return byName != 0 ? byName : left.Id.CompareTo(right.Id);
        };
    }

    private static int FindDisplayPosition(IReadOnlyList<VaultItem> items, VaultItem item, Comparison<VaultItem> compare)
    {
        var start = 0;
        var end = items.Count;
        while (start < end)
        {
            var middle = start + (end - start) / 2;
            if (compare(items[middle], item) < 0) start = middle + 1;
            else end = middle;
        }
        return start;
    }

    public VaultItems ReadItems()
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return new([], [], 0);
            try { return ReadItems(vaultKey); }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private VaultItems ReadItems(byte[] vaultKey)
    {
        EnsureOrganizationKeys(vaultKey);
        var items = new List<VaultItem>(_cipherIndex.Count);
        var canShareItems = CanShareListItems(vaultKey);
        var unavailable = _unindexedCiphers.Length;
        foreach (var (id, cipher) in _cipherIndex)
        {
            if (ReadListItem(id, cipher, vaultKey, canShareItems) is { } item) items.Add(item);
            else unavailable++;
        }
        items.Sort(CompareByDisplayName());
        return new(items.ToArray(), ReadFolders(vaultKey), unavailable)
        {
            Organizations = _organizations.Select(pair => new VaultOrganization(pair.Key, pair.Value.Text("name") ?? "",
                CollectionCreatorMembership(pair.Value).HasValue, CanViewUnassigned(pair.Key)))
                .OrderBy(organization => organization.Name, StringComparer.CurrentCultureIgnoreCase).ToArray(),
            Collections = ReadCollections(),
        };
    }

    private VaultItem? ReadListItem(Guid id, JsonElement cipher, byte[] vaultKey, bool canShareItems)
    {
        try
        {
            var unassignedOwner = UnassignedOwner(cipher);
            if (cipher.Field("partialData").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)
                || unassignedOwner is { } unassigned && !CanViewUnassigned(unassigned)) return null;

            var type = cipher.Number("type");
            using var content = OpenCipherContent(cipher, vaultKey, type);
            if (content.Properties.Text("name") is not { } name)
                return null;
            var login = type == 1 ? content.TypeData(type) : default;
            var requireUriChecksum = _accountSecurityVersion >= 2 && !content.IsBlob;
            var website = requireUriChecksum
                ? login.Array("uris").Select(entry => content.ReadUri(entry, requireChecksum: true)).FirstOrDefault(uri => uri is not null)
                : content.Read(login.Array("uris").FirstOrDefault().Text("uri") ?? login.Text("uri"));
            var canLoadIcon = !requireUriChecksum || website is not null;
            var canWrite = !_offline && SupportsItemManagement(cipher);
            var canWriteContent = _v2Keys is null || content.IsBlob || content.HasAuthenticatedFieldKey;
            var canRead = HasReadPermission(cipher);
            var canViewSecrets = canRead && CanViewPasswords(cipher);
            var organization = Guid.TryParse(cipher.Text("organizationId"), out var orgId) ? orgId : (Guid?)null;
            var canDelete = canRead && AllowsMutation(cipher, VaultMutation.Trash);
            var canRestore = canRead && AllowsMutation(cipher, VaultMutation.Restore);
            return new VaultItem(id, content.Read(name) ?? "", type, content.Read(login.Text("username")),
                website, canViewSecrets && login.Text("password") is { Length: > 0 },
                canViewSecrets && login.Text("totp") is { Length: > 0 },
                cipher.Field("favorite").ValueKind == JsonValueKind.True,
                Guid.TryParse(cipher.Text("folderId"), out var folderId) ? folderId : null,
                cipher.Field("archivedDate").ValueKind == JsonValueKind.String,
                cipher.Field("deletedDate").ValueKind == JsonValueKind.String,
                !_offline && canRead && canWriteContent && CanEditDraft(cipher, type), canWrite && canRead,
                ItemDate(cipher.Text("revisionDate")), ItemDate(cipher.Text("creationDate")), canRead,
                canViewSecrets && content.Properties.Array("passwordHistory").Any(), ItemReprompt(cipher) == 1,
                organization, organization is { } owner ? _organizations.GetValueOrDefault(owner).Text("name") : null,
                CollectionIds(cipher), new(canWrite && canRead, !_offline && AllowsMutation(cipher, VaultMutation.Archive),
                    canWrite && canDelete, canWrite && canRestore, canWrite && canViewSecrets && canWriteContent && SupportsAttachmentWrites(cipher), canViewSecrets),
                IsSupportedItemType(type) ? QuickCopyFields[type - 1].Where(field => canRead && (canViewSecrets || !IsSensitiveField(field))
                    && content.Text(field == "notes" ? content.Properties : content.TypeData(type), field) is { Length: > 0 }).ToArray() : [],
                CanLoadWebsiteIcon: canLoadIcon, CanShare: canShareItems && CanShareCipher(cipher),
                IsUnassignedOrganizationItem: unassignedOwner.HasValue);
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
        {
            return null;
        }
    }
}
