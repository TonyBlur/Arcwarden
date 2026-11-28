namespace Arcwarden.Core;

// A scoped UI re-prompt authorization, not another encryption key. The key remains
// protected by VaultSession; locking invalidates all outstanding scopes.
public sealed class VaultItemAccess : IDisposable
{
    private Action? _release;
    internal VaultItemAccess(Action release) => _release = release;
    public void Dispose() => Interlocked.Exchange(ref _release, null)?.Invoke();
}

public sealed partial class VaultSession
{
    private readonly Dictionary<Guid, Guid[]> _itemGrants = [];
    private readonly Dictionary<Guid, int> _itemGrantCounts = [];
    private long _itemAccessEpoch;

    public bool RequiresItemAuthorization(IReadOnlyCollection<Guid> ids)
    {
        lock (_state)
            return ids.Any(id => ItemReprompt(FindCipher(id)) == 1 && _itemGrantCounts.GetValueOrDefault(id) == 0);
    }

    public VaultItemAccess AcquireItemAccess(IReadOnlyCollection<Guid> ids)
    {
        lock (_state)
        {
            if (_key is null || ids.Count is < 1 or > 500 || ids.Any(id => !CanReadItem(FindCipher(id))))
                throw new VaultInputException();
            return GrantItemAccess(ids);
        }
    }

    public async Task<VaultItemAccess?> AuthorizeItemsAsync(IReadOnlyCollection<Guid> ids, string password,
        CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var targets = ids.Distinct().ToArray();
        long epoch;
        lock (_state)
        {
            if (_key is null || targets.Length is < 1 or > 500 || targets.Any(id => !HasReadPermission(FindCipher(id))))
                throw new VaultInputException();
            epoch = _itemAccessEpoch;
        }
        if (!await VerifyMasterPasswordAsync(password, cancellation).ConfigureAwait(false)) return null;
        cancellation.ThrowIfCancellationRequested();
        lock (_state)
        {
            if (_key is null || epoch != _itemAccessEpoch || targets.Any(id => !HasReadPermission(FindCipher(id))))
                throw new VaultInputException();
            return GrantItemAccess(targets);
        }
    }

    private void InvalidateItemAccess(Guid id)
    {
        if (!_itemGrantCounts.Remove(id)) return;

        // Remove the ID from existing leases so dismissing an old dialog cannot
        // decrement a new authorization granted for this item.
        foreach (var (lease, targets) in _itemGrants)
            if (Array.IndexOf(targets, id) >= 0)
                _itemGrants[lease] = targets.Where(target => target != id).ToArray();
    }

    private VaultItemAccess GrantItemAccess(IReadOnlyCollection<Guid> ids)
    {
        var targets = ids.Where(id => ItemReprompt(FindCipher(id)) == 1).Distinct().ToArray();
        var lease = Guid.NewGuid();
        var epoch = _itemAccessEpoch;
        if (targets.Length > 0)
        {
            _itemGrants.Add(lease, targets);
            foreach (var id in targets) _itemGrantCounts[id] = _itemGrantCounts.GetValueOrDefault(id) + 1;
        }
        return new VaultItemAccess(() =>
        {
            lock (_state)
            {
                if (epoch != _itemAccessEpoch || !_itemGrants.Remove(lease, out var active)) return;
                foreach (var id in active)
                {
                    var remaining = _itemGrantCounts.GetValueOrDefault(id) - 1;
                    if (remaining > 0) _itemGrantCounts[id] = remaining;
                    else _itemGrantCounts.Remove(id);
                }
            }
        });
    }
}
