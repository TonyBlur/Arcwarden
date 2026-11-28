using System.Text.Json;
using Arcwarden.Core;

internal static class SessionTimeoutChecks
{
    public static void Run()
    {
        var first = new AccountProfile(Guid.NewGuid(), "one@example.invalid", AccountServer.UnitedStates, "https://vault.bitwarden.com")
        {
            SessionTimeout = new(SessionTimeoutSettings.WhenSystemLocks, Action: TimeoutAction.SignOut),
        };
        var second = new AccountProfile(Guid.NewGuid(), "two@example.invalid", AccountServer.Europe, "https://vault.bitwarden.eu")
        {
            SessionTimeout = new(SessionTimeoutSettings.CustomTimeout, CustomMinutes: 12),
        };
        var restored = JsonSerializer.Deserialize<AccountProfile[]>(JsonSerializer.Serialize(new[] { first, second }))!;
        var eventTimeout = restored[0].SessionTimeout!;
        var customTimeout = restored[1].SessionTimeout!;
        Check(eventTimeout == first.SessionTimeout && customTimeout == second.SessionTimeout,
            "Two accounts must retain separate timeouts and actions on disk");
        Check(eventTimeout.MatchesDeviceEvent(SessionTimeoutSettings.WhenSystemLocks) && eventTimeout.SignsOut
            && !eventTimeout.MatchesDeviceEvent(SessionTimeoutSettings.WhenSystemSleeps)
            && !eventTimeout.HasElapsed(TimeSpan.FromDays(1), true), "System-lock timeout does not use the inactivity timer");
        Check(!customTimeout.SignsOut && !customTimeout.HasElapsed(TimeSpan.FromMinutes(11), true)
            && customTimeout.HasElapsed(TimeSpan.FromMinutes(12), false), "Custom timeout uses the account's activity interval");
        Check(new SessionTimeoutSettings(SessionTimeoutSettings.WhenSystemIdle).HasElapsed(TimeSpan.Zero, true)
            && !new SessionTimeoutSettings(SessionTimeoutSettings.WhenSystemIdle).HasElapsed(TimeSpan.FromHours(1), false),
            "System-idle timeout uses the OS idle signal");
        Check(new SessionTimeoutSettings(5).HasElapsed(TimeSpan.FromMinutes(5), false)
            && new SessionTimeoutSettings(SessionTimeoutSettings.WhenAppRestarts, Action: TimeoutAction.SignOut).SignsOut
            && !new SessionTimeoutSettings(SessionTimeoutSettings.Never, Action: TimeoutAction.SignOut).SignsOut,
            "Timed, restart and never preferences have their own transitions");
        Check(new SessionTimeoutSettings(int.MinValue, int.MaxValue, (TimeoutAction)9).Normalize()
            == new SessionTimeoutSettings(CustomMinutes: SessionTimeoutSettings.MaximumCustomMinutes),
            "Invalid stored values are normalized without changing valid account settings");
        Console.WriteLine("PASS: independent account session timeout settings, persisted actions and timeout predicates.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
