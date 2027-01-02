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

internal sealed class SidebarDrag
{
    private const double BoundaryHysteresis = 4;
    private static readonly Duration ShiftDuration = new(TimeSpan.FromMilliseconds(140));
    private static readonly ConditionalWeakTable<Border, RowBinding> Rows = new();
    private static readonly ConditionalWeakTable<Button, GripBinding> Grips = new();
    private readonly HashSet<RowBinding> _boundRows = [];
    private readonly HashSet<GripBinding> _boundGrips = [];
    private ActiveDrag? _drag;
    private ScrollViewer? _viewport;
    private DispatcherQueueTimer? _scrollTimer;
    private string? _pendingFocusTag;

    private sealed class DragSlot(Border row, string tag, double baseTop, double height, Transform? previousTransform)
    {
        public Border Row { get; } = row;
        public string Tag { get; } = tag;
        public double BaseTop { get; } = baseTop;
        public double Height { get; } = height;
        public Transform? PreviousTransform { get; } = previousTransform;
        public TranslateTransform? Transform { get; set; }
        public Storyboard? Motion { get; set; }
        public double TargetY { get; set; }
    }

    private sealed class ActiveDrag
    {
        public required Border Source { get; init; }
        public required FrameworkElement Container { get; init; }
        public required string Group { get; init; }
        public required string Tag { get; init; }
        public required List<DragSlot> Slots { get; init; }
        public required int OriginIndex { get; init; }
        public required double DragStep { get; init; }
        public required double OriginContainerY { get; init; }
        public required double MinDeltaY { get; init; }
        public required double MaxDeltaY { get; init; }
        public required TranslateTransform SourceTransform { get; init; }
        public required double PreviousOpacity { get; init; }
        public required int PreviousZIndex { get; init; }
        public required Brush? PreviousBackground { get; init; }
        public required Brush? PreviousBrush { get; init; }
        public required Thickness PreviousThickness { get; init; }
        public required bool AnimationsEnabled { get; init; }
        public int TargetIndex { get; set; }
        public Point Position { get; set; }
    }

    public void BindRow(Border row, string group, string tag, Action<string> moveToTarget)
    {
        var binding = Rows.GetValue(row, static element => new(element));
        if (binding.Owner != this)
        {
            binding.Owner?._boundRows.Remove(binding);
            binding.Reset();
            binding.Owner = this;
            _boundRows.Add(binding);
        }
        binding.Group = group;
        binding.Tag = tag;
        binding.MoveToTarget = moveToTarget;
    }

    public void BindGrip(Button grip, string group, string tag, Func<int, bool> moveStep)
    {
        var binding = Grips.GetValue(grip, static element => new(element));
        if (binding.Owner != this)
        {
            binding.Owner?._boundGrips.Remove(binding);
            binding.Reset();
            binding.Owner = this;
            _boundGrips.Add(binding);
        }
        binding.Group = group;
        binding.Tag = tag;
        binding.MoveStep = moveStep;

        if (_pendingFocusTag == tag)
        {
            _pendingFocusTag = null;
            grip.DispatcherQueue?.TryEnqueue(() =>
            {
                if (grip.IsLoaded && grip.IsEnabled) grip.Focus(FocusState.Keyboard);
            });
        }
    }

    public void Clear()
    {
        foreach (var row in _boundRows) row.Reset();
        _boundRows.Clear();
        foreach (var grip in _boundGrips) grip.Reset();
        _boundGrips.Clear();
        _pendingFocusTag = null;
        EndDrag();
    }

    private Border? FindRow(string group, string tag)
    {
        foreach (var row in _boundRows)
        {
            if (row.Group == group && row.Tag == tag && row.Row.IsLoaded) return row.Row;
        }
        return null;
    }

    private ActiveDrag? BeginDrag(Border source, string group, string tag, Point origin)
    {
        if (VisualTreeHelper.GetParent(source) is not FrameworkElement container) return null;
        if (!TryToContainerY(container, origin, out var originContainerY)) return null;

        var slots = new List<DragSlot>();
        foreach (var candidate in _boundRows)
        {
            if (candidate.Group != group || candidate.Tag is null) continue;
            var row = candidate.Row;
            if (!row.IsLoaded || row.ActualHeight <= 0) continue;
            Point topLeft;
            try { topLeft = row.TransformToVisual(container).TransformPoint(new Point(0, 0)); }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException) { continue; }
            slots.Add(new(row, candidate.Tag, topLeft.Y, row.ActualHeight, row.RenderTransform));
        }

        if (slots.Count < 2) return null;
        slots.Sort((a, b) => a.BaseTop.CompareTo(b.BaseTop));
        var originIndex = slots.FindIndex(slot => ReferenceEquals(slot.Row, source) || slot.Tag == tag);
        if (originIndex < 0) return null;

        var gap = slots.Count >= 2 ? Math.Max(0, slots[1].BaseTop - (slots[0].BaseTop + slots[0].Height)) : 5.0;
        var sourceSlot = slots[originIndex];
        var dragStep = sourceSlot.Height + gap;
        var first = slots[0];
        var last = slots[^1];
        var minDeltaY = first.BaseTop - sourceSlot.BaseTop - 6;
        var maxDeltaY = (last.BaseTop + last.Height) - (sourceSlot.BaseTop + sourceSlot.Height) + 6;

        var transform = new TranslateTransform();
        var drag = new ActiveDrag
        {
            Source = source,
            Container = container,
            Group = group,
            Tag = tag,
            Slots = slots,
            OriginIndex = originIndex,
            DragStep = dragStep,
            OriginContainerY = originContainerY,
            MinDeltaY = minDeltaY,
            MaxDeltaY = maxDeltaY,
            SourceTransform = transform,
            PreviousOpacity = source.Opacity,
            PreviousZIndex = Canvas.GetZIndex(source),
            PreviousBackground = source.Background,
            PreviousBrush = source.BorderBrush,
            PreviousThickness = source.BorderThickness,
            AnimationsEnabled = SystemMotion.AnimationsEnabled,
            TargetIndex = originIndex,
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

    private void TrackDrag(Border source, string group, string tag, Point origin, Point position)
    {
        var drag = _drag;
        if (drag is null || !ReferenceEquals(drag.Source, source))
        {
            EndDrag();
            drag = BeginDrag(source, group, tag, origin);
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

    private bool Drop(Border source, string group, string tag, Point position)
    {
        if (_drag is not { } drag || !ReferenceEquals(drag.Source, source) || drag.Tag != tag) return false;
        drag.Position = position;
        UpdateDragLayout(drag);
        var originIndex = drag.OriginIndex;
        var targetIndex = drag.TargetIndex;
        var targetTag = targetIndex != originIndex && (uint)targetIndex < (uint)drag.Slots.Count
            ? drag.Slots[targetIndex].Tag
            : null;
        EndDrag();
        if (targetTag is null || !Rows.TryGetValue(source, out var sourceBinding)) return false;
        sourceBinding.MoveToTarget?.Invoke(targetTag);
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
        if (!TryToContainerY(drag.Container, drag.Position, out var currentContainerY)) return;
        var deltaY = Math.Clamp(currentContainerY - drag.OriginContainerY, drag.MinDeltaY, drag.MaxDeltaY);
        drag.SourceTransform.Y = deltaY;

        var slots = drag.Slots;
        var sourceSlot = slots[drag.OriginIndex];
        var draggedCenterY = sourceSlot.BaseTop + sourceSlot.Height / 2 + deltaY;
        var targetIndex = ResolveTargetIndex(slots, drag.TargetIndex, draggedCenterY);
        if (targetIndex == drag.TargetIndex) return;

        drag.TargetIndex = targetIndex;
        for (var index = 0; index < slots.Count; index++)
        {
            if (index == drag.OriginIndex) continue;
            var desiredY = targetIndex > drag.OriginIndex && index > drag.OriginIndex && index <= targetIndex
                ? -drag.DragStep
                : targetIndex < drag.OriginIndex && index >= targetIndex && index < drag.OriginIndex
                    ? drag.DragStep
                    : 0;
            AnimateSlot(slots[index], desiredY, drag.AnimationsEnabled);
        }
    }

    private static int ResolveTargetIndex(List<DragSlot> slots, int currentTarget, double draggedCenterY)
    {
        var target = currentTarget;
        while (target < slots.Count - 1)
        {
            var boundary = (slots[target].BaseTop + slots[target].Height + slots[target + 1].BaseTop) / 2;
            if (draggedCenterY > boundary + BoundaryHysteresis) target++;
            else break;
        }
        while (target > 0)
        {
            var boundary = (slots[target - 1].BaseTop + slots[target - 1].Height + slots[target].BaseTop) / 2;
            if (draggedCenterY < boundary - BoundaryHysteresis) target--;
            else break;
        }
        return target;
    }

    private static void AnimateSlot(DragSlot slot, double targetY, bool animate)
    {
        if (Math.Abs(slot.TargetY - targetY) < 0.01) return;
        slot.TargetY = targetY;

        var transform = slot.Transform;
        if (transform is null)
        {
            transform = new TranslateTransform();
            slot.Transform = transform;
            slot.Row.RenderTransform = transform;
        }

        var currentY = transform.Y;
        if (slot.Motion is { } previous)
        {
            previous.Stop();
            slot.Motion = null;
        }

        if (!animate)
        {
            transform.Y = targetY;
            return;
        }

        transform.Y = currentY;
        var animation = new DoubleAnimation
        {
            From = currentY,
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

    private static bool IsInteractiveChild(DependencyObject? source, Border boundary)
    {
        for (var node = source; node is not null && !ReferenceEquals(node, boundary); node = VisualTreeHelper.GetParent(node))
        {
            if (node is ToggleSwitch or Button) return true;
        }
        return false;
    }

    private sealed class RowBinding
    {
        private const double DragThreshold = 6;
        private (uint Pointer, Point Origin, bool Captured)? _pressed;
        private bool _dragging;

        public Border Row { get; }
        public SidebarDrag? Owner { get; set; }
        public string? Group { get; set; }
        public string? Tag { get; set; }
        public Action<string>? MoveToTarget { get; set; }

        public RowBinding(Border row)
        {
            Row = row;
            row.AddHandler(UIElement.PointerPressedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is null || Group is null || Tag is null) return;
                if (args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch) return;
                if (IsInteractiveChild(args.OriginalSource as DependencyObject, row)) return;
                var point = args.GetCurrentPoint(null);
                if (!point.Properties.IsLeftButtonPressed) return;
                var captured = row.CapturePointer(args.Pointer);
                _pressed = (point.PointerId, point.Position, captured);
                args.Handled = true;
            }), handledEventsToo: true);
            row.AddHandler(UIElement.PointerMovedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || Group is null || Tag is null || _pressed is not { } press
                    || press.Pointer != args.Pointer.PointerId) return;
                var point = args.GetCurrentPoint(null);
                if (!point.Properties.IsLeftButtonPressed) { Cancel(); return; }
                if (!_dragging && Math.Abs(point.Position.X - press.Origin.X) < DragThreshold
                    && Math.Abs(point.Position.Y - press.Origin.Y) < DragThreshold) return;

                _dragging = true;
                owner.TrackDrag(row, Group, Tag, press.Origin, point.Position);
                args.Handled = true;
            }), handledEventsToo: true);
            row.AddHandler(UIElement.PointerReleasedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || Group is null || Tag is null || _pressed is not { } press
                    || press.Pointer != args.Pointer.PointerId) return;
                var release = args.GetCurrentPoint(null).Position;
                if (!_dragging && (Math.Abs(release.X - press.Origin.X) >= DragThreshold
                    || Math.Abs(release.Y - press.Origin.Y) >= DragThreshold))
                {
                    _dragging = true;
                    owner.TrackDrag(row, Group, Tag, press.Origin, release);
                }
                var dropped = _dragging && owner.Drop(row, Group, Tag, release);
                if (press.Captured) row.ReleasePointerCapture(args.Pointer);
                Cancel();
                if (dropped) args.Handled = true;
            }), handledEventsToo: true);
            row.PointerCanceled += (_, _) => { if (_pressed is not null) Cancel(); };
            row.PointerCaptureLost += (_, args) =>
            {
                var pointerId = args.Pointer.PointerId;
                row.DispatcherQueue?.TryEnqueue(() => { if (_pressed?.Pointer == pointerId) Cancel(); });
            };
            row.Unloaded += (_, _) => { if (_pressed is not null) Cancel(); };
        }

        public void Reset()
        {
            Cancel();
            Owner = null;
            Group = null;
            Tag = null;
            MoveToTarget = null;
        }

        public void Cancel()
        {
            _pressed = null;
            if (_dragging) Owner?.EndDrag();
            _dragging = false;
        }
    }

    private sealed class GripBinding
    {
        private const double DragThreshold = 6;
        private (uint Pointer, Point Origin)? _pressed;
        private bool _dragging;

        public SidebarDrag? Owner { get; set; }
        public string? Group { get; set; }
        public string? Tag { get; set; }
        public Func<int, bool>? MoveStep { get; set; }

        public GripBinding(Button grip)
        {
            grip.ManipulationMode = ManipulationModes.None;
            grip.AddHandler(UIElement.PointerPressedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is null || Group is null || Tag is null) return;
                var point = args.GetCurrentPoint(null);
                var isTouch = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch && point.IsInContact;
                if (point.Properties.IsLeftButtonPressed || isTouch)
                {
                    if (isTouch) grip.CapturePointer(args.Pointer);
                    _pressed = (point.PointerId, point.Position);
                }
            }), handledEventsToo: true);
            grip.AddHandler(UIElement.PointerMovedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || Group is null || Tag is null || _pressed is not { } press
                    || press.Pointer != args.Pointer.PointerId) return;
                var point = args.GetCurrentPoint(null);
                var isTouch = args.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Touch && point.IsInContact;
                if (!point.Properties.IsLeftButtonPressed && !isTouch) { Cancel(); return; }
                if (!_dragging && Math.Abs(point.Position.X - press.Origin.X) < DragThreshold
                    && Math.Abs(point.Position.Y - press.Origin.Y) < DragThreshold) return;
                if (owner.FindRow(Group, Tag) is not { } row) return;

                _dragging = true;
                owner.TrackDrag(row, Group, Tag, press.Origin, point.Position);
                args.Handled = true;
            }), handledEventsToo: true);
            grip.AddHandler(UIElement.PointerReleasedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || Group is null || Tag is null || _pressed is not { } press
                    || press.Pointer != args.Pointer.PointerId) return;
                var release = args.GetCurrentPoint(null).Position;
                if (owner.FindRow(Group, Tag) is { } row)
                {
                    if (!_dragging && (Math.Abs(release.X - press.Origin.X) >= DragThreshold
                        || Math.Abs(release.Y - press.Origin.Y) >= DragThreshold))
                    {
                        _dragging = true;
                        owner.TrackDrag(row, Group, Tag, press.Origin, release);
                    }
                    var dropped = _dragging && owner.Drop(row, Group, Tag, release);
                    Cancel();
                    if (dropped) args.Handled = true;
                    return;
                }
                Cancel();
            }), handledEventsToo: true);
            grip.PointerCanceled += (_, _) => { if (_pressed is not null) Cancel(); };
            grip.PointerCaptureLost += (_, args) =>
            {
                var pointerId = args.Pointer.PointerId;
                grip.DispatcherQueue?.TryEnqueue(() => { if (_pressed?.Pointer == pointerId) Cancel(); });
            };
            grip.Unloaded += (_, _) => { if (_pressed is not null) Cancel(); };
            grip.AddHandler(UIElement.KeyDownEvent, (KeyEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || Tag is null || !grip.IsEnabled) return;
                var direction = args.Key switch { VirtualKey.Up => -1, VirtualKey.Down => 1, _ => 0 };
                if (direction == 0) return;
                if (MoveStep?.Invoke(direction) == true)
                {
                    owner._pendingFocusTag = Tag;
                    args.Handled = true;
                }
            }), handledEventsToo: true);
        }

        public void Reset()
        {
            Cancel();
            Owner = null;
            Group = null;
            Tag = null;
            MoveStep = null;
        }

        public void Cancel()
        {
            _pressed = null;
            if (_dragging) Owner?.EndDrag();
            _dragging = false;
        }
    }
}

