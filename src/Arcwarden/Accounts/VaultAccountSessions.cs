using Arcwarden.Core;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private string AccountStatus(AccountProfile profile)
    {
        var session = _sessions.GetValueOrDefault(profile.Id);
        if (session?.HasUnlockedSession == true) return "Accounts.StatusUnlocked";
        if (session is not null || !profile.RequireOnlineSignIn && !_preferences.TimeoutFor(profile).SignsOut && _cache.Exists(profile))
            return "Accounts.StatusLocked";
        return "Accounts.StatusSignInRequired";
    }

    private IEnumerable<(AccountProfile Profile, VaultSession Session, SessionTimeoutSettings Timeout)> UnlockedAccounts()
    {
        foreach (var profile in _preferences.Accounts)
            if (_sessions.GetValueOrDefault(profile.Id) is { HasUnlockedSession: true } session)
                yield return (profile, session, TimeoutPolicyFor(session).Apply(_preferences.TimeoutFor(profile)));
    }

    private TimeSpan? NextAccountTimeout()
    {
        TimeSpan? next = null;
        TimeSpan? systemIdle = null;
        foreach (var (profile, _, timeout) in UnlockedAccounts())
        {
            var remaining = timeout.Option == SessionTimeoutSettings.WhenSystemIdle
                ? systemIdle ??= WindowSignals.TimeUntilSystemIdle(SystemIdleLimit)
                : timeout.InactivityLimit - _activity.InactivityFor(profile.Id);
            if (remaining is { } delay && (next is null || delay < next.Value)) next = delay;
        }
        return next;
    }

    private (AccountProfile Profile, VaultSession Session, SessionTimeoutSettings Timeout)[] FindExpiredAccounts(int? deviceEvent)
    {
        var systemIdle = deviceEvent is null && WindowSignals.TimeUntilSystemIdle(SystemIdleLimit) <= TimeSpan.Zero;
        return UnlockedAccounts().Where(entry => deviceEvent is { } signal
            ? entry.Timeout.MatchesDeviceEvent(signal)
            : entry.Timeout.HasElapsed(_activity.InactivityFor(entry.Profile.Id), systemIdle)).ToArray();
    }
}
