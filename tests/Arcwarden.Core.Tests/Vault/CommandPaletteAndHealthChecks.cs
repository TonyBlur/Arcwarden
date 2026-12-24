using Arcwarden.Core;

internal static class CommandPaletteAndHealthChecks
{
    public static void Run()
    {
        // CommandPaletteMatcher tests: exact prefix, word boundary, substring, multi-token, Pinyin initials, and ranking.
        Check(CommandPaletteMatcher.MatchScore("git", "GitHub") == 100, "Prefix match must score 100.");
        Check(CommandPaletteMatcher.MatchScore("login", "New login") == 85, "Word-boundary match must score 85.");
        Check(CommandPaletteMatcher.MatchScore("hub", "GitHub") == 70, "Substring match must score 70.");
        Check(CommandPaletteMatcher.MatchScore("zfb", "支付宝") == 65, "Chinese Pinyin initial match must score 65.");
        Check(CommandPaletteMatcher.MatchScore("zfb pay", "支付宝", "user@pay.example") > 0, "Multi-token Pinyin + secondary match must succeed.");
        Check(CommandPaletteMatcher.MatchScore("zfb missing", "支付宝") == 0, "Missing token in multi-token query must return 0.");

        var items = new VaultItem[]
        {
            new(Guid.NewGuid(), "支付宝", 1, "alice@alipay.test", "https://alipay.com", CanCopyPassword: true, HasTotp: false, Favorite: true, FolderId: null, IsArchived: false, IsDeleted: false, Editable: true, CanModify: true),
            new(Guid.NewGuid(), "GitHub Personal", 1, "alice", "https://github.com", CanCopyPassword: true, HasTotp: true, Favorite: false, FolderId: null, IsArchived: false, IsDeleted: false, Editable: true, CanModify: true),
            new(Guid.NewGuid(), "Deleted GitHub", 1, "old", "https://github.com", CanCopyPassword: true, HasTotp: false, Favorite: true, FolderId: null, IsArchived: false, IsDeleted: true, Editable: true, CanModify: true),
            new(Guid.NewGuid(), "Work GitHub", 1, "bob", "https://github.com", CanCopyPassword: true, HasTotp: false, Favorite: true, FolderId: null, IsArchived: false, IsDeleted: false, Editable: true, CanModify: true),
        };

        var gh = CommandPaletteMatcher.RankVaultItems(items, "github", maxResults: 5);
        Check(gh.Length == 2, $"Deleted items must be excluded; expected 2 GitHub items, got {gh.Length}.");
        Check(gh[0].Name == "GitHub Personal", $"Prefix match should rank first, got '{gh[0].Name}'.");

        var pinyin = CommandPaletteMatcher.RankVaultItems(items, "zfb", maxResults: 5);
        Check(pinyin.Length == 1 && pinyin[0].Name == "支付宝", "Pinyin query 'zfb' must match 支付宝.");

        var empty = CommandPaletteMatcher.RankVaultItems(items, "", maxResults: 2);
        Check(empty.Length == 2 && empty[0].Favorite && empty[1].Favorite, "Empty query must prioritize non-deleted favorites.");

        // PasswordHealthScore tests: empty vault, clean vault, weak/reused/unsecured, exposed cap, floor clamp.
        var emptyScore = PasswordHealthScore.Compute(0, 0, 0, 0, 0, 0);
        Check(emptyScore.Score == 100 && emptyScore.Grade == PasswordHealthGrade.Excellent, "Empty vault should score 100.");

        var clean = PasswordHealthScore.Compute(50, 0, 0, 0, 0, 0);
        Check(clean.Score == 100 && clean.Grade == PasswordHealthGrade.Excellent, "Zero-issue vault should score 100.");

        var oneWeak = PasswordHealthScore.Compute(100, 1, 1, 0, 0, 0);
        Check(oneWeak.Score <= 95 && oneWeak.Score >= 90 && oneWeak.Grade == PasswordHealthGrade.Excellent,
            $"Single issue out of 100 must cap at 95, got {oneWeak.Score}.");

        var oneExposed = PasswordHealthScore.Compute(100, 1, 0, 0, 0, 1);
        Check(oneExposed.Score <= 75 && oneExposed.Grade == PasswordHealthGrade.Good,
            $"Any exposed password must cap score at <= 75, got {oneExposed.Score}.");

        var severe = PasswordHealthScore.Compute(10, 10, 10, 10, 10, 10);
        Check(severe.Score == 0 && severe.Grade == PasswordHealthGrade.NeedsAttention,
            $"All-compromised vault must clamp to 0, got {severe.Score}.");

        Console.WriteLine("PASS: CommandPaletteMatcher (incl. Pinyin initials & ranking) and PasswordHealthScore boundaries verified.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
