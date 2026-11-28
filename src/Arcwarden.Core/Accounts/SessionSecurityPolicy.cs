using System.Text.Json;
using static Arcwarden.Core.SessionTimeoutSettings;

namespace Arcwarden.Core;

public readonly record struct SessionTimeoutPolicy(int? Limit, TimeoutAction? RequiredAction, bool FixedDuration = false)
{
    public int CustomMaximum => Limit is > 0 and var minutes ? minutes : MaximumCustomMinutes;

    public bool AllowsOption(int option)
    {
        if (FixedDuration) return option == Limit;
        return Limit switch
        {
            > 0 and var minutes => option == CustomTimeout || option > 0 && option <= minutes,
            WhenSystemLocks or WhenSystemSleeps or WhenAppRestarts => option == Limit || option > 0 || option == CustomTimeout,
            _ => Options.Contains(option),
        };
    }

    public SessionTimeoutSettings Apply(SessionTimeoutSettings preferred)
    {
        var option = preferred.Option;
        var custom = Math.Min(preferred.CustomMinutes, CustomMaximum);
        var action = RequiredAction ?? preferred.Action;
        if (!AllowsOption(option) && Limit is { } limit)
        {
            option = limit;
            if (limit > 0 && !Options.Contains(limit))
            {
                option = CustomTimeout;
                custom = limit;
            }
        }
        return preferred.Option == option && preferred.CustomMinutes == custom && preferred.Action == action
            ? preferred : new(option, custom, action);
    }

    internal static SessionTimeoutPolicy FromPolicy(JsonElement data)
    {
        var minutes = data.Number("minutes");
        var type = data.Text("type");
        var action = data.Text("action") switch
        {
            "lock" => TimeoutAction.Lock,
            "logOut" => TimeoutAction.SignOut,
            _ => (TimeoutAction?)null,
        };
        var limit = type switch
        {
            "immediately" => 1,
            "onSystemLock" => WhenSystemLocks,
            "onAppRestart" => WhenAppRestarts,
            "custom" or null when minutes >= 0 => Math.Clamp(minutes, 1, MaximumCustomMinutes),
            _ => (int?)null,
        };
        return new(limit, action, type == "immediately" || type is "custom" or null && minutes == 0);
    }
}

public readonly record struct SessionSecurityPolicy(SessionTimeoutPolicy Timeout, bool BlocksNewPin, bool PreservesExistingPin)
{
    public bool AllowsConfiguredPin => !BlocksNewPin || PreservesExistingPin;
}

public sealed partial class VaultSession
{
    private const int MaximumTimeoutPolicy = 9;
    private const int RemovePinPolicy = 14;
    private SessionSecurityPolicy _sessionSecurityPolicy;

    public SessionSecurityPolicy SecurityPolicy
    {
        get { lock (_state) return _sessionSecurityPolicy; }
    }

    // Called while the session's synchronized snapshot is stable.
    private void RefreshSessionSecurityPolicy(bool allowExistingPin)
    {
        var blocksPin = false;
        SessionTimeoutPolicy? timeout = null;
        foreach (var policy in _snapshot.Body.Array("policies"))
        {
            if (policy.Number("type") == RemovePinPolicy && PolicyApplies(policy, exemptOwners: false, exemptAdmins: false))
                blocksPin = true;
            else if (policy.Number("type") == MaximumTimeoutPolicy && timeout is null && PolicyApplies(policy, exemptAdmins: false))
                timeout = SessionTimeoutPolicy.FromPolicy(policy.Object("data"));
        }

        // A policy may appear during a previously authorized login. It prevents new PINs
        // immediately but does not revoke the PIN that was already configured for that login.
        _sessionSecurityPolicy = new(timeout ?? default, blocksPin, blocksPin && allowExistingPin);
    }
}
