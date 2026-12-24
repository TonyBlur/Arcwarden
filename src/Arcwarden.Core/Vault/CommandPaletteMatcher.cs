namespace Arcwarden.Core;

public static class CommandPaletteMatcher
{
    public static int MatchScore(string query, string primary, string? secondary = null, string? keywords = null)
    {
        if (string.IsNullOrWhiteSpace(query)) return 1;
        var tokens = query.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0) return 1;

        var total = 0;
        foreach (var token in tokens)
        {
            var tokenScore = ScoreToken(token, primary, secondary, keywords);
            if (tokenScore == 0) return 0;
            total += tokenScore;
        }
        return total / tokens.Length;
    }

    public static VaultItem[] RankVaultItems(IReadOnlyList<VaultItem> items, string query, int maxResults = 10)
    {
        if (items.Count == 0 || maxResults <= 0) return [];
        var trimmed = query.Trim();
        var ranked = new List<(VaultItem Item, int Score)>();

        foreach (var item in items)
        {
            if (item.IsDeleted) continue;
            if (trimmed.Length == 0)
            {
                if (item.Favorite) ranked.Add((item, 100));
                continue;
            }
            var secondary = item.UserName;
            var keywords = item.OrganizationName is { Length: > 0 } org
                ? $"{item.Website} {org}"
                : item.Website;
            var score = MatchScore(trimmed, item.Name, secondary, keywords);
            if (score > 0) ranked.Add((item, score + (item.Favorite ? 5 : 0)));
        }

        if (trimmed.Length == 0 && ranked.Count < maxResults)
        {
            foreach (var item in items)
            {
                if (item.IsDeleted || item.Favorite) continue;
                ranked.Add((item, 50));
                if (ranked.Count >= maxResults) break;
            }
        }

        ranked.Sort((a, b) =>
        {
            var cmp = b.Score.CompareTo(a.Score);
            if (cmp != 0) return cmp;
            cmp = b.Item.Favorite.CompareTo(a.Item.Favorite);
            if (cmp != 0) return cmp;
            return StringComparer.OrdinalIgnoreCase.Compare(a.Item.Name, b.Item.Name);
        });

        var count = Math.Min(maxResults, ranked.Count);
        var result = new VaultItem[count];
        for (var i = 0; i < count; i++) result[i] = ranked[i].Item;
        return result;
    }

    private static int ScoreToken(string token, string primary, string? secondary, string? keywords)
    {
        if (!string.IsNullOrEmpty(primary))
        {
            var idx = primary.IndexOf(token, StringComparison.OrdinalIgnoreCase);
            if (idx == 0) return 100;
            if (idx > 0 && IsWordBoundary(primary[idx - 1])) return 85;
            if (idx > 0) return 70;
            if (ChinesePinyin.ContainsInitials(primary, token)) return 65;
        }
        if (!string.IsNullOrEmpty(secondary))
        {
            var idx = secondary.IndexOf(token, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0) return 50;
            if (ChinesePinyin.ContainsInitials(secondary, token)) return 48;
        }
        if (!string.IsNullOrEmpty(keywords))
        {
            if (keywords.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0) return 40;
            if (ChinesePinyin.ContainsInitials(keywords, token)) return 38;
        }
        return 0;
    }

    private static bool IsWordBoundary(char ch) =>
        char.IsWhiteSpace(ch) || ch is '-' or '_' or '.' or '/' or ':';
}
