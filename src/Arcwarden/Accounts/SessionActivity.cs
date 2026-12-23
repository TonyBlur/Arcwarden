using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;

namespace Arcwarden;

internal sealed class SessionActivity : IDisposable
{
    private UIElement? _element;
    private long _lastInput = Stopwatch.GetTimestamp();
    private long _lastInputUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    private readonly Dictionary<Guid, long> _accountActivity = [];
    private readonly Dictionary<Guid, long> _accountActivityUnixMs = [];

    public Guid? ActiveAccountId { get; set; }

    public TimeSpan InactivityFor(Guid accountId) =>
        Stopwatch.GetElapsedTime(_accountActivity.GetValueOrDefault(accountId, _lastInput));

    public long LastActivityUnixMs(Guid accountId) =>
        _accountActivityUnixMs.GetValueOrDefault(accountId, _lastInputUnixMs);

    public void Forget(Guid accountId)
    {
        _accountActivity.Remove(accountId);
        _accountActivityUnixMs.Remove(accountId);
    }

    internal event Action? InputReceived;

    public void Mark()
    {
        var nowTick = Stopwatch.GetTimestamp();
        var nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        _lastInput = nowTick;
        _lastInputUnixMs = nowUnixMs;
        if (ActiveAccountId is { } active)
        {
            _accountActivity[active] = nowTick;
            _accountActivityUnixMs[active] = nowUnixMs;
        }
        InputReceived?.Invoke();
    }

    public void MarkAccount(Guid accountId)
    {
        _accountActivity[accountId] = Stopwatch.GetTimestamp();
        _accountActivityUnixMs[accountId] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    public void MergeRemoteActivity(Guid accountId, long remoteUnixMs)
    {
        var nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var capped = Math.Min(remoteUnixMs, nowUnixMs);
        var current = LastActivityUnixMs(accountId);
        if (capped <= current) return;

        var ageMs = Math.Max(0L, nowUnixMs - capped);
        var ageTicks = (long)(ageMs * (Stopwatch.Frequency / 1000.0));
        var syntheticTick = Math.Max(0L, Stopwatch.GetTimestamp() - ageTicks);
        _accountActivity[accountId] = syntheticTick;
        _accountActivityUnixMs[accountId] = capped;
        if (capped > _lastInputUnixMs)
        {
            _lastInput = syntheticTick;
            _lastInputUnixMs = capped;
        }
    }

    public TimeSpan Inactivity => Stopwatch.GetElapsedTime(_lastInput);

    public void Attach(UIElement element)
    {
        if (ReferenceEquals(_element, element)) return;
        Dispose();
        _element = element;
        element.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler(OnKey), handledEventsToo: true);
        element.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(OnPointer), handledEventsToo: true);
        element.AddHandler(UIElement.PointerWheelChangedEvent, new PointerEventHandler(OnPointer), handledEventsToo: true);
    }

    public void Dispose()
    {
        if (_element is not { } element) return;
        element.RemoveHandler(UIElement.KeyDownEvent, new KeyEventHandler(OnKey));
        element.RemoveHandler(UIElement.PointerPressedEvent, new PointerEventHandler(OnPointer));
        element.RemoveHandler(UIElement.PointerWheelChangedEvent, new PointerEventHandler(OnPointer));
        _element = null;
    }

    private void OnKey(object sender, KeyRoutedEventArgs args) => Mark();
    private void OnPointer(object sender, PointerRoutedEventArgs args) => Mark();
}
