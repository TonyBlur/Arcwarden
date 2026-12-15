using System.Runtime.CompilerServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using VirtualKey = Windows.System.VirtualKey;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal sealed class CustomFieldDrag
{
    private static readonly ConditionalWeakTable<Button, HandleEvents> Handles = new();
    private readonly HashSet<HandleEvents> _boundHandles = [];
    private readonly ConditionalWeakTable<Border, DropTarget> _targets = new();
    private Border? _highlighted;
    private Brush? _previousBrush;
    private (Button Source, Guid Id, Point Position)? _drag;
    private ScrollView? _viewport;
    private DispatcherQueueTimer? _scrollTimer;
    private ScrollingScrollOptions? _scrollOptions;

    public void BindHandle(Button button, Guid id, bool enabled, Func<int, bool> move)
    {
        var events = Handles.GetValue(button, static control => new(control));
        if (events.Owner != this)
        {
            events.Owner?._boundHandles.Remove(events);
            events.Reset();
            events.Owner = this;
            _boundHandles.Add(events);
        }
        events.Id = id;
        events.Move = move;
        events.Enabled = enabled;
        if (!enabled) events.Cancel();
    }

    public void BindTarget(Border element, Guid id, bool enabled, Action<Guid> move)
    {
        var target = _targets.GetValue(element, _ => new());
        target.Id = id;
        target.Enabled = enabled;
        target.Move = move;
    }

    public void Clear()
    {
        foreach (var events in _boundHandles) events.Reset();
        _boundHandles.Clear();
        _targets.Clear();
        EndDrag();
    }

    private void TrackDrag(Button source, Guid id, Point position)
    {
        if (_drag is not { } current || current.Source != source)
        {
            EndDrag();
            for (var parent = VisualTreeHelper.GetParent(source); parent is not null; parent = VisualTreeHelper.GetParent(parent))
            {
                if (parent is not ScrollView viewport) continue;
                _viewport = viewport;
                viewport.ViewChanged += ViewChanged;
                break;
            }
        }
        _drag = (source, id, position);
        UpdateTarget();
        if (_viewport is { } scroll && ScrollDelta(scroll, position) != 0)
        {
            if (_scrollTimer is null)
            {
                _scrollTimer = scroll.DispatcherQueue.CreateTimer();
                _scrollTimer.Interval = TimeSpan.FromMilliseconds(24);
                _scrollTimer.Tick += ScrollAtEdge;
            }
            if (!_scrollTimer.IsRunning) _scrollTimer.Start();
        }
        else _scrollTimer?.Stop();
    }

    private bool Drop(Button source, Guid id, Point position)
    {
        if (_drag is not { } drag || drag.Source != source || drag.Id != id) return false;
        var target = TargetAt(source.XamlRoot?.Content, position, id);
        EndDrag();
        if (target is null || !_targets.TryGetValue(target, out var drop)) return false;
        drop.Move?.Invoke(id);
        return true;
    }

    private void EndDrag()
    {
        _drag = null;
        if (_scrollTimer is { } timer)
        {
            timer.Stop();
            timer.Tick -= ScrollAtEdge;
            _scrollTimer = null;
        }
        if (_viewport is { } viewport)
        {
            viewport.ViewChanged -= ViewChanged;
            _viewport = null;
        }
        Highlight(null);
    }

    private void ViewChanged(ScrollView sender, object args) => UpdateTarget();

    private void UpdateTarget()
    {
        if (_drag is { } drag)
            Highlight(TargetAt(drag.Source.XamlRoot?.Content, drag.Position, drag.Id));
    }

    private void ScrollAtEdge(DispatcherQueueTimer sender, object args)
    {
        if (_drag is not { } drag || _viewport is not { IsLoaded: true } viewport)
        {
            EndDrag();
            return;
        }
        var delta = ScrollDelta(viewport, drag.Position);
        if (delta == 0)
        {
            sender.Stop();
            return;
        }

        _scrollOptions ??= new(ScrollingAnimationMode.Disabled, ScrollingSnapPointsMode.Ignore);
        viewport.ScrollTo(viewport.HorizontalOffset,
            Math.Clamp(viewport.VerticalOffset + delta, 0, viewport.ScrollableHeight), _scrollOptions);
    }

    private static double ScrollDelta(ScrollView viewport, Point position)
    {
        const double edgeBand = 40;
        if (!viewport.IsLoaded || viewport.ScrollableHeight <= 0 ||
            viewport.TransformToVisual(null).Inverse is not { } inverse) return 0;
        var local = inverse.TransformPoint(position);
        var height = viewport.ViewportHeight;
        if (height <= 0 || local.X < 0 || local.X >= viewport.ViewportWidth || local.Y < 0 || local.Y >= height)
            return 0;

        var band = Math.Min(edgeBand, height / 3);
        if (local.Y < band && viewport.VerticalOffset > 0)
            return -(3 + 15 * (1 - local.Y / band));
        var bottom = height - local.Y;
        if (bottom < band && viewport.VerticalOffset < viewport.ScrollableHeight)
            return 3 + 15 * (1 - bottom / band);
        return 0;
    }

    private void Highlight(Border? element)
    {
        if (ReferenceEquals(_highlighted, element)) return;
        if (_highlighted is not null) _highlighted.BorderBrush = _previousBrush;
        _highlighted = element;
        _previousBrush = element?.BorderBrush;
        if (element is not null)
            element.BorderBrush = new SolidColorBrush(new UISettings().GetColorValue(UIColorType.Accent));
    }

    private Border? TargetAt(UIElement? root, Point position, Guid source)
    {
        if (root is null) return null;
        return VisualTreeHelper.FindElementsInHostCoordinates(position, root)
            .OfType<Border>().FirstOrDefault(element =>
                _targets.TryGetValue(element, out var target) && target.Enabled && target.Id != source);
    }

    private sealed class HandleEvents
    {
        private const double DragThreshold = 6;
        private (uint Pointer, Point Origin)? _pressed;
        private bool _dragging;

        public CustomFieldDrag? Owner { get; set; }
        public Guid Id { get; set; }
        public Func<int, bool>? Move { get; set; }
        public bool Enabled { get; set; }

        public HandleEvents(Button source)
        {
            // The button already captures the pointer for clicks. Keep the drag in the editor.
            source.AddHandler(UIElement.PointerPressedEvent, (PointerEventHandler)((_, args) =>
            {
                if (!Enabled) return;
                var point = args.GetCurrentPoint(null);
                if (point.Properties.IsLeftButtonPressed) _pressed = (point.PointerId, point.Position);
            }), handledEventsToo: true);
            source.AddHandler(UIElement.PointerMovedEvent, (PointerEventHandler)((_, args) =>
            {
                if (!Enabled || Owner is not { } owner || _pressed is not { } press || press.Pointer != args.Pointer.PointerId) return;
                var point = args.GetCurrentPoint(null);
                if (!point.Properties.IsLeftButtonPressed) { Cancel(); return; }
                if (!_dragging && Math.Abs(point.Position.X - press.Origin.X) < DragThreshold &&
                    Math.Abs(point.Position.Y - press.Origin.Y) < DragThreshold) return;

                _dragging = true;
                owner.TrackDrag(source, Id, point.Position);
                args.Handled = true;
            }), handledEventsToo: true);
            source.AddHandler(UIElement.PointerReleasedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || _pressed?.Pointer != args.Pointer.PointerId) return;
                var dropped = _dragging && Enabled && owner.Drop(source, Id, args.GetCurrentPoint(null).Position);
                Cancel();
                if (dropped) args.Handled = true;
            }), handledEventsToo: true);
            source.PointerCanceled += (_, _) => { if (_pressed is not null) Cancel(); };
            // Button can release capture as part of handling PointerReleased.
            source.PointerCaptureLost += (_, args) =>
            {
                var pointerId = args.Pointer.PointerId;
                source.DispatcherQueue.TryEnqueue(() => { if (_pressed?.Pointer == pointerId) Cancel(); });
            };
            source.Unloaded += (_, _) => { if (_pressed is not null) Cancel(); };
            source.AddHandler(UIElement.KeyDownEvent, (KeyEventHandler)((_, args) =>
            {
                if (!Enabled || !source.IsEnabled) return;
                var direction = args.Key switch { VirtualKey.Up => -1, VirtualKey.Down => 1, _ => 0 };
                if (direction != 0 && Move?.Invoke(direction) == true) args.Handled = true;
            }), handledEventsToo: true);
        }

        public void Reset()
        {
            Cancel();
            Owner = null;
            Enabled = false;
            Move = null;
        }

        public void Cancel()
        {
            _pressed = null;
            if (_dragging) Owner?.EndDrag();
            _dragging = false;
        }
    }

    private sealed class DropTarget
    {
        public Guid Id { get; set; }
        public bool Enabled { get; set; }
        public Action<Guid>? Move { get; set; }
    }
}
