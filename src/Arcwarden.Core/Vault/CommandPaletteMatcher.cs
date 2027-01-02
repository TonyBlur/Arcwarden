namespace Arcwarden.Core;

public static class CommandPaletteMatcher
{
    public static int MatchScore(string query, string primary, string? secondary = null, string? keywords = null)
    {
        if (string.IsNullOrWhiteSpace(query)) return 1;
        var tokens = query.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        return tokens.Length == 0 ? 1 : ScoreTokens(tokens, primary, secondary, keywords, null);
    }

    public static VaultItem[] RankVaultItems(IReadOnlyList<VaultItem> items, string? query, int maxResults = 10)
    {
        if (items.Count == 0 || maxResults <= 0) return [];
        var trimmed = query?.Trim() ?? "";
        var tokens = trimmed.Length == 0
            ? []
            : trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var ranked = new List<(VaultItem Item, int Score)>((int)Math.Min(items.Count, (long)maxResults * 2));

        foreach (var item in items)
        {
            if (item.IsDeleted) continue;
            if (tokens.Length == 0)
            {
                if (item.Favorite) ranked.Add((item, 100));
                continue;
            }
            var score = ScoreTokens(tokens, item.Name, item.UserName, item.Website, item.OrganizationName);
            if (score > 0) ranked.Add((item, score + (item.Favorite ? 5 : 0)));
        }

        if (tokens.Length == 0 && ranked.Count < maxResults)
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

    private static int ScoreTokens(string[] tokens, string primary, string? secondary, string? keywordA, string? keywordB)
    {
        var total = 0;
        foreach (var token in tokens)
        {
            var tokenScore = ScoreToken(token, primary, secondary, keywordA, keywordB);
            if (tokenScore == 0) return 0;
            total += tokenScore;
        }
        return total / tokens.Length;
    }

    private static int ScoreToken(string token, string primary, string? secondary, string? keywordA, string? keywordB)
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
        var kwScore = ScoreKeyword(token, keywordA);
        if (kwScore > 0) return kwScore;
        return ScoreKeyword(token, keywordB);
    }

    private static int ScoreKeyword(string token, string? keyword)
    {
        if (string.IsNullOrEmpty(keyword)) return 0;
        if (keyword.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0) return 40;
        if (ChinesePinyin.ContainsInitials(keyword, token)) return 38;
        return 0;
    }

    private static bool IsWordBoundary(char ch) =>
        char.IsWhiteSpace(ch) || ch is '-' or '_' or '.' or '/' or ':';
}
