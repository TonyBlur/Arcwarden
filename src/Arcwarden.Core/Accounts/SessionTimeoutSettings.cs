using System.Text.Json.Serialization;

namespace Arcwarden.Core;

public enum TimeoutAction { Lock, SignOut }

public sealed record SessionTimeoutSettings(int Option = SessionTimeoutSettings.DefaultMinutes,
    int CustomMinutes = SessionTimeoutSettings.DefaultMinutes, TimeoutAction Action = TimeoutAction.Lock)
{
    public const int DefaultMinutes = 15;
    public const int WhenSystemIdle = -1;
    public const int WhenSystemSleeps = -2;
    public const int WhenSystemLocks = -3;
    public const int WhenAppRestarts = -4;
    public const int CustomTimeout = -5;
    public const int Never = 0;
    public const int MaximumCustomMinutes = 1440;
    public static IReadOnlyList<int> Options { get; } = Array.AsReadOnly(new[]
    {
        1, 5, 15, 30, 60, 240, WhenSystemIdle, WhenSystemSleeps, WhenSystemLocks, WhenAppRestarts, Never, CustomTimeout,
    });

    [JsonIgnore]
    public bool SignsOut => Option != Never && Action == TimeoutAction.SignOut;

    public SessionTimeoutSettings Normalize()
    {
        var option = Options.Contains(Option) ? Option : DefaultMinutes;
        var minutes = Math.Clamp(CustomMinutes, 1, MaximumCustomMinutes);
        var action = Enum.IsDefined(Action) ? Action : TimeoutAction.Lock;
        return option == Option && minutes == CustomMinutes && action == Action ? this : new(option, minutes, action);
    }

    internal TimeSpan? InactivityLimit => Option switch
    {
        CustomTimeout => TimeSpan.FromMinutes(CustomMinutes),
        > 0 => TimeSpan.FromMinutes(Option),
        _ => null,
    };

    public bool HasElapsed(TimeSpan appInactivity, bool systemIdle) => Option == WhenSystemIdle
        ? systemIdle : InactivityLimit is { } limit && appInactivity >= limit;

    public bool MatchesDeviceEvent(int signal) => Option == signal && signal is WhenSystemLocks or WhenSystemSleeps;
}
