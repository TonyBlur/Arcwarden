namespace Arcwarden.Core;

public enum PasswordHealthGrade { Excellent, Good, Fair, NeedsAttention }

public readonly record struct PasswordHealthSummary(
    int Score,
    PasswordHealthGrade Grade,
    int CheckedCount,
    int IssueItemCount,
    int WeakCount,
    int ReusedCount,
    int UnsecuredCount,
    int ExposedCount);

public static class PasswordHealthScore
{
    public static PasswordHealthSummary Compute(
        int checkedCount, int issueItemCount, int weakCount, int reusedCount, int unsecuredCount, int exposedCount)
    {
        if (checkedCount <= 0)
            return new(100, PasswordHealthGrade.Excellent, 0, 0, 0, 0, 0, 0);

        double Ratio(int count) => Math.Clamp((double)Math.Max(0, count) / checkedCount, 0d, 1d);

        var penalty = Ratio(exposedCount) * 40d
            + Ratio(weakCount) * 32d
            + Ratio(reusedCount) * 24d
            + Ratio(unsecuredCount) * 14d;

        var score = (int)Math.Round(100d - penalty);
        if (exposedCount > 0) score = Math.Min(score, 75);
        if (issueItemCount > 0) score = Math.Min(score, 95);
        score = Math.Clamp(score, 0, 100);

        var grade = score switch
        {
            >= 90 => PasswordHealthGrade.Excellent,
            >= 70 => PasswordHealthGrade.Good,
            >= 45 => PasswordHealthGrade.Fair,
            _ => PasswordHealthGrade.NeedsAttention,
        };

        return new(score, grade, checkedCount, Math.Max(0, issueItemCount),
            Math.Max(0, weakCount), Math.Max(0, reusedCount), Math.Max(0, unsecuredCount), Math.Max(0, exposedCount));
    }
}
