using System.Runtime.CompilerServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Foundation;
using VirtualKey = Windows.System.VirtualKey;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal sealed class CustomFieldDrag
{
    private const double BoundaryHysteresis = 4;
    private static readonly Duration ShiftDuration = new(TimeSpan.FromMilliseconds(140));
    private static readonly ConditionalWeakTable<Button, HandleEvents> Handles = new();
    private readonly HashSet<HandleEvents> _boundHandles = [];
    private readonly ConditionalWeakTable<Border, DropTarget> _targets = new();
    private ActiveDrag? _drag;
    private ScrollViewer? _viewport;
    private DispatcherQueueTimer? _scrollTimer;

    private sealed class DragSlot(Border row, Guid id, double baseTop, double height, Transform? previousTransform)
    {
        public Border Row { get; } = row;
        public Guid Id { get; } = id;
        public double BaseTop { get; } = baseTop;
        public double Height { get; } = height;
        public Transform? PreviousTransform { get; } = previousTransform;
        public TranslateTransform? Transform { get; set; }
        public Storyboard? Motion { get; set; }
        public double TargetY { get; set; }
    }

    private sealed class ActiveDrag
    {
        public required Button Handle { get; init; }
        public required Border Source { get; init; }
        public required FrameworkElement Container { get; init; }
        public required Guid Id { get; init; }
        public required int OriginIndex { get; init; }
        public int TargetIndex { get; set; }
        public required List<DragSlot> Slots { get; init; }
        public required double Gap { get; init; }
        public required double OriginY { get; init; }
        public required TranslateTransform DragTransform { get; init; }
        public required double PreviousOpacity { get; init; }
        public required Brush? PreviousBackground { get; init; }
        public required Brush? PreviousBrush { get; init; }
        public required Thickness PreviousThickness { get; init; }
        public required int PreviousZIndex { get; init; }
        public Point Position { get; set; }
    }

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

    private ActiveDrag? BeginDrag(Button handle, Guid id, Point origin)
    {
        Border? source = null;
        for (var parent = VisualTreeHelper.GetParent(handle); parent is not null; parent = VisualTreeHelper.GetParent(parent))
        {
            if (parent is Border border && _targets.TryGetValue(border, out var target) && target.Enabled && target.Id == id)
            {
                source = border;
                break;
            }
        }
        if (source is null || VisualTreeHelper.GetParent(source) is not StackPanel container) return null;
        if (!TryToContainerY(container, origin, out var originY)) return null;

        var slots = new List<DragSlot>();
        foreach (var child in container.Children)
        {
            if (child is not Border row || !_targets.TryGetValue(row, out var binding) || !binding.Enabled) continue;
            double top;
            try { top = row.TransformToVisual(container).TransformPoint(default).Y; }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException) { continue; }
            slots.Add(new DragSlot(row, binding.Id, top, row.ActualHeight, row.RenderTransform));
        }

        var originIndex = slots.FindIndex(slot => ReferenceEquals(slot.Row, source));
        if (originIndex < 0 || slots.Count < 2) return null;

        var gap = container.Spacing;
        var transform = new TranslateTransform();
        var drag = new ActiveDrag
        {
            Handle = handle,
            Source = source,
            Container = container,
            Id = id,
            OriginIndex = originIndex,
            TargetIndex = originIndex,
            Slots = slots,
            Gap = gap,
            OriginY = originY,
            DragTransform = transform,
            PreviousOpacity = source.Opacity,
            PreviousBackground = source.Background,
            PreviousBrush = source.BorderBrush,
            PreviousThickness = source.BorderThickness,
            PreviousZIndex = Canvas.GetZIndex(source),
            Position = origin,
        };

        source.RenderTransform = transform;
        source.Opacity = 0.96;
        source.Background = new SolidColorBrush(source.ActualTheme == ElementTheme.Light
            ? Windows.UI.Color.FromArgb(255, 249, 249, 249)
            : Windows.UI.Color.FromArgb(255, 44, 44, 44));
        source.BorderBrush = new SolidColorBrush(SystemMotion.AccentColor);
        source.BorderThickness = new Thickness(1.5);
        Canvas.SetZIndex(source, 100);

        for (var parent = VisualTreeHelper.GetParent(source); parent is not null; parent = VisualTreeHelper.GetParent(parent))
        {
            if (parent is not ScrollViewer viewport) continue;
            _viewport = viewport;
            viewport.ViewChanged += ViewChanged;
            break;
        }

        _drag = drag;
        return drag;
    }

    private void TrackDrag(Button source, Guid id, Point origin, Point position)
    {
        var drag = _drag;
        if (drag is null || !ReferenceEquals(drag.Handle, source))
        {
            EndDrag();
            drag = BeginDrag(source, id, origin);
            if (drag is null) return;
        }
        drag.Position = position;
        UpdateDragLayout(drag);

        if (_viewport is { } scroll && ScrollDelta(scroll, position) != 0)
        {
            if (_scrollTimer is null && scroll.DispatcherQueue is { } dispatcher)
            {
                _scrollTimer = dispatcher.CreateTimer();
                _scrollTimer.Interval = TimeSpan.FromMilliseconds(24);
                _scrollTimer.Tick += ScrollAtEdge;
            }
            if (_scrollTimer is { IsRunning: false }) _scrollTimer.Start();
        }
        else _scrollTimer?.Stop();
    }

    private bool Drop(Button source, Guid id, Point position)
    {
        if (_drag is not { } drag || !ReferenceEquals(drag.Handle, source) || drag.Id != id) return false;
        drag.Position = position;
        UpdateDragLayout(drag);
        var originIndex = drag.OriginIndex;
        var targetIndex = drag.TargetIndex;
        var targetRow = targetIndex != originIndex && (uint)targetIndex < (uint)drag.Slots.Count
            ? drag.Slots[targetIndex].Row
            : null;
        EndDrag();
        if (targetRow is null || !_targets.TryGetValue(targetRow, out var drop)) return false;
        drop.Move?.Invoke(id);
        return true;
    }

    private void EndDrag()
    {
        var drag = _drag;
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
        if (drag is null) return;

        foreach (var slot in drag.Slots)
        {
            if (slot.Motion is { } motion)
            {
                motion.Stop();
                slot.Motion = null;
            }
            slot.Row.RenderTransform = slot.PreviousTransform;
        }
        drag.Source.Opacity = drag.PreviousOpacity;
        drag.Source.Background = drag.PreviousBackground;
        drag.Source.BorderBrush = drag.PreviousBrush;
        drag.Source.BorderThickness = drag.PreviousThickness;
        Canvas.SetZIndex(drag.Source, drag.PreviousZIndex);
    }

    private void ViewChanged(object? sender, ScrollViewerViewChangedEventArgs args)
    {
        if (_drag is { } drag) UpdateDragLayout(drag);
    }

    private static bool TryToContainerY(FrameworkElement container, Point windowPoint, out double containerY)
    {
        containerY = 0;
        if (!container.IsLoaded) return false;
        try
        {
            if (container.TransformToVisual(null).Inverse is not { } inverse) return false;
            containerY = inverse.TransformPoint(windowPoint).Y;
            return true;
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return false;
        }
    }

    private static void UpdateDragLayout(ActiveDrag drag)
    {
        if (!TryToContainerY(drag.Container, drag.Position, out var pointerY)) return;

        var origin = drag.Slots[drag.OriginIndex];
        var first = drag.Slots[0];
        var last = drag.Slots[^1];
        var minDelta = first.BaseTop - origin.BaseTop;
        var maxDelta = (last.BaseTop + last.Height) - (origin.BaseTop + origin.Height);
        var deltaY = Math.Clamp(pointerY - drag.OriginY, minDelta, maxDelta);
        drag.DragTransform.Y = deltaY;

        var draggedCenter = origin.BaseTop + deltaY + origin.Height / 2;
        var target = drag.TargetIndex;
        while (target > 0)
        {
            var above = drag.Slots[target - 1];
            if (draggedCenter < above.BaseTop + above.Height / 2 - BoundaryHysteresis) target--;
            else break;
        }
        while (target < drag.Slots.Count - 1)
        {
            var below = drag.Slots[target + 1];
            if (draggedCenter > below.BaseTop + below.Height / 2 + BoundaryHysteresis) target++;
            else break;
        }

        if (target == drag.TargetIndex) return;
        drag.TargetIndex = target;

        var animate = SystemMotion.AnimationsEnabled;
        var shift = origin.Height + drag.Gap;
        for (var i = 0; i < drag.Slots.Count; i++)
        {
            if (i == drag.OriginIndex) continue;
            var offsetY = 0.0;
            if (drag.OriginIndex < target && i > drag.OriginIndex && i <= target) offsetY = -shift;
            else if (drag.OriginIndex > target && i >= target && i < drag.OriginIndex) offsetY = shift;
            AnimateSlot(drag.Slots[i], offsetY, animate);
        }
    }

    private static void AnimateSlot(DragSlot slot, double targetY, bool animate)
    {
        if (Math.Abs(slot.TargetY - targetY) < 0.1 && slot.Transform is not null) return;
        slot.TargetY = targetY;
        var transform = slot.Transform ??= new TranslateTransform();
        if (!ReferenceEquals(slot.Row.RenderTransform, transform))
            slot.Row.RenderTransform = transform;

        if (slot.Motion is { } active)
        {
            var currentY = transform.Y;
            active.Stop();
            slot.Motion = null;
            transform.Y = currentY;
        }

        if (!animate)
        {
            transform.Y = targetY;
            return;
        }

        var animation = new DoubleAnimation
        {
            From = transform.Y,
            To = targetY,
            Duration = ShiftDuration,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
        };
        Storyboard.SetTarget(animation, transform);
        Storyboard.SetTargetProperty(animation, nameof(TranslateTransform.Y));
        var storyboard = new Storyboard();
        storyboard.Children.Add(animation);
        slot.Motion = storyboard;
        storyboard.Begin();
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

        viewport.ChangeView(null,
            Math.Clamp(viewport.VerticalOffset + delta, 0, viewport.ScrollableHeight), null, disableAnimation: true);
    }

    private static double ScrollDelta(ScrollViewer viewport, Point position)
    {
        const double edgeBand = 40;
        if (!viewport.IsLoaded || viewport.ScrollableHeight <= 0) return 0;
        GeneralTransform? inverse;
        try { inverse = viewport.TransformToVisual(null).Inverse; }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException) { return 0; }
        if (inverse is null) return 0;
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
            source.ManipulationMode = ManipulationModes.None;
            // The button already captures the pointer for clicks. Keep the drag in the editor.
            source.AddHandler(UIElement.PointerPressedEvent, (PointerEventHandler)((_, args) =>
            {
                if (!Enabled) return;
                var point = args.GetCurrentPoint(null);
                var isTouch = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch && point.IsInContact;
                if (point.Properties.IsLeftButtonPressed || isTouch)
                {
                    if (isTouch) source.CapturePointer(args.Pointer);
                    _pressed = (point.PointerId, point.Position);
                }
            }), handledEventsToo: true);
            source.AddHandler(UIElement.PointerMovedEvent, (PointerEventHandler)((_, args) =>
            {
                if (!Enabled || Owner is not { } owner || _pressed is not { } press || press.Pointer != args.Pointer.PointerId) return;
                var point = args.GetCurrentPoint(null);
                var isTouch = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch && point.IsInContact;
                if (!point.Properties.IsLeftButtonPressed && !isTouch) { Cancel(); return; }
                if (!_dragging && Math.Abs(point.Position.X - press.Origin.X) < DragThreshold &&
                    Math.Abs(point.Position.Y - press.Origin.Y) < DragThreshold) return;

                _dragging = true;
                owner.TrackDrag(source, Id, press.Origin, point.Position);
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
                source.DispatcherQueue?.TryEnqueue(() => { if (_pressed?.Pointer == pointerId) Cancel(); });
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
