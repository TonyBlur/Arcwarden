using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;

namespace Arcwarden;

internal sealed class SessionActivity : IDisposable
{
    private UIElement? _element;
    private long _lastInput = Stopwatch.GetTimestamp();
    private readonly Dictionary<Guid, long> _accountActivity = [];

    public Guid? ActiveAccountId { get; set; }

    public TimeSpan InactivityFor(Guid accountId) =>
        Stopwatch.GetElapsedTime(_accountActivity.GetValueOrDefault(accountId, _lastInput));

    public void Forget(Guid accountId) => _accountActivity.Remove(accountId);

    internal event Action? InputReceived;

    public void Mark()
    {
        _lastInput = Stopwatch.GetTimestamp();
        if (ActiveAccountId is { } active) _accountActivity[active] = _lastInput;
        InputReceived?.Invoke();
    }

    public void MarkAccount(Guid accountId)
    {
        _accountActivity[accountId] = Stopwatch.GetTimestamp();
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
