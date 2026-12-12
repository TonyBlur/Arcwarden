namespace Arcwarden.Core;

internal enum VaultSortField { Name, Modified, Created }

internal readonly record struct VaultItemSort(VaultSortField Field, bool Descending)
{
    // Filtering preserves the display list's ascending name order.
    internal VaultItem[] Apply(VaultItem[] items, bool alreadyInNameOrder = true)
    {
        if (items.Length < 2 || (alreadyInNameOrder && Field == VaultSortField.Name && !Descending)) return items;

        var sort = this;
        var names = StringComparer.CurrentCultureIgnoreCase;
        var sorted = (VaultItem[])items.Clone();
        Array.Sort(sorted, (left, right) =>
        {
            var order = sort.Field switch
            {
                VaultSortField.Modified => sort.CompareDates(left.Modified, right.Modified),
                VaultSortField.Created => sort.CompareDates(left.Created, right.Created),
                _ => sort.Descending ? names.Compare(right.Name, left.Name) : names.Compare(left.Name, right.Name),
            };
            if (order == 0 && sort.Field != VaultSortField.Name) order = names.Compare(left.Name, right.Name);
            return order != 0 ? order : left.Id.CompareTo(right.Id);
        });
        return sorted;
    }

    private int CompareDates(DateTimeOffset? left, DateTimeOffset? right)
    {
        if (left is null) return right is null ? 0 : 1;
        if (right is null) return -1;
        return Descending ? right.Value.CompareTo(left.Value) : left.Value.CompareTo(right.Value);
    }
}
