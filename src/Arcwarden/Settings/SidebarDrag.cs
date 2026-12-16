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

internal sealed class SidebarDrag
{
    private static readonly ConditionalWeakTable<Border, RowBinding> Rows = new();
    private static readonly ConditionalWeakTable<Button, GripBinding> Grips = new();
    private readonly HashSet<RowBinding> _boundRows = [];
    private readonly HashSet<GripBinding> _boundGrips = [];
    private Border? _highlighted;
    private Brush? _previousBrush;
    private Thickness _previousThickness;
    private Border? _sourceVisual;
    private double _previousOpacity = 1;
    private int _previousZIndex;
    private Transform? _previousTransform;
    private (Border Source, string Group, string Tag, double OriginY, Point Position)? _drag;
    private ScrollView? _viewport;
    private DispatcherQueueTimer? _scrollTimer;
    private ScrollingScrollOptions? _scrollOptions;
    private string? _pendingFocusTag;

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
            grip.DispatcherQueue.TryEnqueue(() =>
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

    private void TrackDrag(Border source, string group, string tag, Point origin, Point position)
    {
        if (_drag is not { } current || !ReferenceEquals(current.Source, source))
        {
            EndDrag();
            _sourceVisual = source;
            _previousOpacity = source.Opacity;
            _previousZIndex = Canvas.GetZIndex(source);
            _previousTransform = source.RenderTransform;
            source.Opacity = 0.72;
            Canvas.SetZIndex(source, 100);
            for (var parent = VisualTreeHelper.GetParent(source); parent is not null; parent = VisualTreeHelper.GetParent(parent))
            {
                if (parent is not ScrollView viewport) continue;
                _viewport = viewport;
                viewport.ViewChanged += ViewChanged;
                break;
            }
        }
        var originY = _drag?.OriginY ?? origin.Y;
        _drag = (source, group, tag, originY, position);
        if (_sourceVisual is not null)
            _sourceVisual.RenderTransform = new TranslateTransform { Y = position.Y - originY };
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

    private bool Drop(Border source, string group, string tag, Point position)
    {
        if (_drag is not { } drag || !ReferenceEquals(drag.Source, source) || drag.Tag != tag) return false;
        var target = TargetAt(position, group, tag);
        EndDrag();
        if (target is null || !Rows.TryGetValue(target, out var targetBinding) || targetBinding.Tag is not { } targetTag)
            return false;
        if (!Rows.TryGetValue(source, out var sourceBinding)) return false;
        sourceBinding.MoveToTarget?.Invoke(targetTag);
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
        if (_sourceVisual is not null)
        {
            _sourceVisual.Opacity = _previousOpacity;
            Canvas.SetZIndex(_sourceVisual, _previousZIndex);
            _sourceVisual.RenderTransform = _previousTransform;
            _sourceVisual = null;
        }
        Highlight(null);
    }

    private void ViewChanged(ScrollView sender, object args) => UpdateTarget();

    private void UpdateTarget()
    {
        if (_drag is { } drag)
            Highlight(TargetAt(drag.Position, drag.Group, drag.Tag));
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
        if (!viewport.IsLoaded || viewport.ScrollableHeight <= 0
            || viewport.TransformToVisual(null).Inverse is not { } inverse) return 0;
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
        if (_highlighted is not null)
        {
            _highlighted.BorderBrush = _previousBrush;
            _highlighted.BorderThickness = _previousThickness;
        }
        _highlighted = element;
        if (element is not null)
        {
            _previousBrush = element.BorderBrush;
            _previousThickness = element.BorderThickness;
            element.BorderBrush = new SolidColorBrush(new UISettings().GetColorValue(UIColorType.Accent));
            element.BorderThickness = new Thickness(2);
        }
    }

    private Border? TargetAt(Point position, string group, string sourceTag)
    {
        Border? best = null;
        var bestDistance = double.PositiveInfinity;
        foreach (var candidate in _boundRows)
        {
            if (candidate.Group != group || candidate.Tag is null || candidate.Tag == sourceTag) continue;
            var row = candidate.Row;
            if (!row.IsLoaded || row.ActualWidth <= 0 || row.ActualHeight <= 0) continue;
            Rect bounds;
            try
            {
                bounds = row.TransformToVisual(null).TransformBounds(new Rect(0, 0, row.ActualWidth, row.ActualHeight));
            }
            catch (ArgumentException)
            {
                continue;
            }
            if (position.X < bounds.Left - 80 || position.X > bounds.Right + 80) continue;
            if (position.Y >= bounds.Top - 4 && position.Y <= bounds.Bottom + 4)
            {
                var center = bounds.Top + bounds.Height / 2;
                var distance = Math.Abs(position.Y - center);
                if (distance < bestDistance)
                {
                    bestDistance = distance;
                    best = row;
                }
            }
        }
        return best;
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
            row.ManipulationMode = ManipulationModes.None;
            row.AddHandler(UIElement.PointerPressedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is null || Group is null || Tag is null) return;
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
                row.DispatcherQueue.TryEnqueue(() => { if (_pressed?.Pointer == pointerId) Cancel(); });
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
            grip.AddHandler(UIElement.PointerPressedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is null || Group is null || Tag is null) return;
                var point = args.GetCurrentPoint(null);
                if (point.Properties.IsLeftButtonPressed) _pressed = (point.PointerId, point.Position);
            }), handledEventsToo: true);
            grip.AddHandler(UIElement.PointerMovedEvent, (PointerEventHandler)((_, args) =>
            {
                if (Owner is not { } owner || Group is null || Tag is null || _pressed is not { } press
                    || press.Pointer != args.Pointer.PointerId) return;
                var point = args.GetCurrentPoint(null);
                if (!point.Properties.IsLeftButtonPressed) { Cancel(); return; }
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
                grip.DispatcherQueue.TryEnqueue(() => { if (_pressed?.Pointer == pointerId) Cancel(); });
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
