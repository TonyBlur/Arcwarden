using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private readonly record struct DisplayItemChange(Guid Id, bool ReplacesExisting);
    private sealed record DisplayedItems(WeakReference<VaultItems> Items, int Revision, CultureInfo Culture);

    // The window already retains its current list. Keep a weak reference to
    // avoid holding decrypted summaries after the window drops them.
    private DisplayedItems? _displayedItems;
    private (int Revision, DisplayItemChange[] Changes, bool FoldersChanged)? _displayDelta;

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
                var items = previous is not null && cached!.Revision == _revision - 1
                    && _displayDelta is { } delta && delta.Revision == _revision
                    ? UpdateDisplayedItems(previous, delta.Changes, delta.FoldersChanged, vaultKey)
                    : ReadItems(vaultKey);
                _displayedItems = new(new(items), _revision, culture);
                return items;
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private VaultItems UpdateDisplayedItems(VaultItems previous, DisplayItemChange[] changes, bool foldersChanged, byte[] vaultKey)
    {
        if (foldersChanged) previous = previous with { Folders = ReadFolders(vaultKey) };
        if (changes.Length == 0) return previous;

        var canShareItems = CanShareListItems(vaultKey);
        var replacements = new Dictionary<Guid, VaultItem?>(changes.Length);
        var replacedRecords = 0;
        var invalidReplacements = 0;
        foreach (var change in changes)
        {
            var item = ReadListItem(change.Id, FindCipher(change.Id), vaultKey, canShareItems);
            replacements.Add(change.Id, item);
            if (change.ReplacesExisting) replacedRecords++;
            if (item is null) invalidReplacements++;
        }

        var items = new List<VaultItem>(previous.Items.Count + changes.Length);
        var replacedVisible = 0;
        foreach (var original in previous.Items)
        {
            if (!replacements.Remove(original.Id, out var replacement))
                items.Add(original);
            else
            {
                replacedVisible++;
                if (replacement is not null) items.Add(replacement);
            }
        }
        foreach (var item in replacements.Values)
            if (item is not null) items.Add(item);

        return previous with
        {
            Items = SortListItems(items),
            Unavailable = previous.Unavailable - (replacedRecords - replacedVisible) + invalidReplacements,
        };
    }

    private bool CanShareListItems(byte[] vaultKey) =>
        (vaultKey.Length == 64 || _v2Keys is not null) && ItemShareRules().Allowed;

    private static VaultItem[] SortListItems(List<VaultItem> items)
    {
        // Use the same deterministic ordering for a full rebuild and updates.
        var comparer = StringComparer.CurrentCultureIgnoreCase;
        items.Sort((left, right) =>
        {
            var byName = comparer.Compare(left.Name, right.Name);
            return byName != 0 ? byName : left.Id.CompareTo(right.Id);
        });
        return items.ToArray();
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
        return new(SortListItems(items), ReadFolders(vaultKey), unavailable)
        {
            Organizations = _organizations.Select(pair => new VaultOrganization(pair.Key, pair.Value.Text("name") ?? ""))
                .OrderBy(organization => organization.Name, StringComparer.CurrentCultureIgnoreCase).ToArray(),
            Collections = ReadCollections(),
        };
    }

    private VaultItem? ReadListItem(Guid id, JsonElement cipher, byte[] vaultKey, bool canShareItems)
    {
        try
        {
            if (cipher.Field("partialData").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined)) return null;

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
                CollectionIds(cipher), new(canWrite && canRead, canWrite && canRead && AllowsMutation(cipher, VaultMutation.Archive),
                    canWrite && canDelete, canWrite && canRestore, canWrite && canViewSecrets && canWriteContent && SupportsAttachmentWrites(cipher), canViewSecrets),
                IsSupportedItemType(type) ? QuickCopyFields[type - 1].Where(field => canRead && (canViewSecrets || !IsSensitiveField(field))
                    && content.Text(field == "notes" ? content.Properties : content.TypeData(type), field) is { Length: > 0 }).ToArray() : [],
                CanLoadWebsiteIcon: canLoadIcon, CanShare: canShareItems && CanShareCipher(cipher));
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
        {
            return null;
        }
    }
}
