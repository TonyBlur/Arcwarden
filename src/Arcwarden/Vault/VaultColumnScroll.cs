using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using Microsoft.UI;
using Microsoft.UI.Composition;
using DispatcherQueue = Microsoft.UI.Dispatching.DispatcherQueue;
using DispatcherQueueTimer = Microsoft.UI.Dispatching.DispatcherQueueTimer;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.System;
using Windows.UI.ViewManagement;

namespace Arcwarden;

// Coordinates horizontal scrolling for middle vault columns (Date modified / Date added)
// while keeping Checkbox + Name pinned left and Actions pinned right.
internal sealed class VaultColumnScroll
{
    private const float FadeWidth = 18f;
    private const double ScrollThreshold = 0.5;
    private const double WheelStepFactor = 0.65;
    private const double SmoothDurationMs = 110;

    private static readonly ConditionalWeakTable<Grid, ViewportBinding> Viewports = new();
    private static readonly ConditionalWeakTable<UIElement, WheelBinding> WheelHosts = new();
    private static readonly ConditionalWeakTable<ScrollBar, ScrollBarBinding> ScrollBars = new();

    private readonly HashSet<ViewportBinding> _activeViewports = [];
    private ScrollBar? _scrollBar;
    private DispatcherQueueTimer? _smoothTimer;
    private double _viewportWidth;
    private double _contentWidth;
    private double _offset;
    private double _startOffset;
    private double _targetOffset;
    private long _smoothStartTick;

    public double ViewportWidth => _viewportWidth;
    public double ContentWidth => _contentWidth;
    public double MaxOffset => Math.Max(0, _contentWidth - _viewportWidth);
    public double Offset => _offset;
    public bool CanScroll => MaxOffset > ScrollThreshold;

    public void UpdateMetrics(double viewportWidth, double contentWidth)
    {
        viewportWidth = Math.Max(0, viewportWidth);
        contentWidth = Math.Max(0, contentWidth);
        var changed = Math.Abs(_viewportWidth - viewportWidth) > 0.25
            || Math.Abs(_contentWidth - contentWidth) > 0.25;
        _viewportWidth = viewportWidth;
        _contentWidth = contentWidth;

        var max = MaxOffset;
        if (_offset > max || _targetOffset > max)
        {
            StopSmoothScroll();
            _offset = Math.Clamp(_offset, 0, max);
            _targetOffset = _offset;
            changed = true;
        }
        if (changed) ApplyToAll();
    }

    public void AttachWheelHost(UIElement host) =>
        WheelHosts.GetValue(host, static element => new WheelBinding(element)).Bind(this);

    public void AttachScrollBar(ScrollBar bar) =>
        ScrollBars.GetValue(bar, static control => new ScrollBarBinding(control)).Bind(this);

    public void AttachViewport(Grid viewport) =>
        Viewports.GetValue(viewport, static host => new ViewportBinding(host)).Bind(this);

    internal void Register(ViewportBinding binding)
    {
        _activeViewports.Add(binding);
        binding.Apply(_offset, MaxOffset);
    }

    internal void Unregister(ViewportBinding binding)
    {
        _activeViewports.Remove(binding);
        if (_activeViewports.Count == 0) StopSmoothScroll();
    }

    internal void RegisterScrollBar(ScrollBar bar)
    {
        _scrollBar = bar;
        SyncScrollBar();
    }

    internal void UnregisterScrollBar(ScrollBar bar)
    {
        if (ReferenceEquals(_scrollBar, bar)) _scrollBar = null;
    }

    internal void SetOffsetImmediate(double value)
    {
        StopSmoothScroll();
        var clamped = Math.Clamp(value, 0, MaxOffset);
        if (Math.Abs(clamped - _offset) <= 0.1) return;
        _offset = _targetOffset = clamped;
        ApplyToAll();
    }

    internal bool HandleWheel(PointerRoutedEventArgs args, DispatcherQueue dispatcher)
    {
        if (!CanScroll) return false;
        var properties = args.GetCurrentPoint(null).Properties;
        var horizontalWheel = properties.IsHorizontalMouseWheel;
        if (!horizontalWheel && !VaultListKeyboard.IsDown(VirtualKey.Shift)) return false;

        var wheelDelta = properties.MouseWheelDelta;
        if (wheelDelta == 0) return false;

        // Horizontal wheel/touchpad reports positive right; Shift + vertical wheel rolls down (negative) to go right.
        var pixelDelta = (horizontalWheel ? wheelDelta : -wheelDelta) * WheelStepFactor;
        var desired = Math.Clamp(_targetOffset + pixelDelta, 0, MaxOffset);
        args.Handled = true;
        if (Math.Abs(desired - _offset) <= 0.1 && Math.Abs(desired - _targetOffset) <= 0.1) return true;

        if (horizontalWheel || !SystemMotion.AnimationsEnabled)
        {
            SetOffsetImmediate(desired);
            return true;
        }

        StartSmoothScroll(desired, dispatcher);
        return true;
    }

    private void StartSmoothScroll(double desired, DispatcherQueue dispatcher)
    {
        _startOffset = _offset;
        _targetOffset = desired;
        _smoothStartTick = Stopwatch.GetTimestamp();
        if (_smoothTimer is not null) return;

        var timer = dispatcher.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(16);
        timer.IsRepeating = true;
        timer.Tick += (sender, _) =>
        {
            if (!ReferenceEquals(_smoothTimer, sender)) { sender.Stop(); return; }
            var t = Math.Clamp(Stopwatch.GetElapsedTime(_smoothStartTick).TotalMilliseconds / SmoothDurationMs, 0, 1);
            var eased = 1 - Math.Pow(1 - t, 3);
            _offset = Math.Clamp(_startOffset + (_targetOffset - _startOffset) * eased, 0, MaxOffset);
            ApplyToAll();
            if (t >= 1)
            {
                StopSmoothScroll();
                _offset = Math.Clamp(_targetOffset, 0, MaxOffset);
                ApplyToAll();
            }
        };
        _smoothTimer = timer;
        timer.Start();
    }

    private void StopSmoothScroll()
    {
        if (_smoothTimer is not { } timer) return;
        _smoothTimer = null;
        timer.Stop();
    }

    private void ApplyToAll()
    {
        var max = MaxOffset;
        foreach (var viewport in _activeViewports)
            viewport.Apply(_offset, max);
        SyncScrollBar();
    }

    private void SyncScrollBar()
    {
        if (_scrollBar is not { IsLoaded: true } bar) return;
        var max = MaxOffset;
        bar.Maximum = max;
        bar.ViewportSize = _viewportWidth;
        bar.SmallChange = 24;
        bar.LargeChange = Math.Max(48, _viewportWidth * 0.8);
        if (Math.Abs(bar.Value - _offset) > 0.25) bar.Value = _offset;
    }

    private sealed class WheelBinding
    {
        private readonly UIElement _element;
        private VaultColumnScroll? _controller;

        public WheelBinding(UIElement element)
        {
            _element = element;
            element.AddHandler(UIElement.PointerWheelChangedEvent,
                new PointerEventHandler(OnWheel), handledEventsToo: false);
        }

        public void Bind(VaultColumnScroll controller) => _controller = controller;

        private void OnWheel(object sender, PointerRoutedEventArgs args)
        {
            if (args.Handled || _controller is not { } controller || _element.DispatcherQueue is not { } dispatcher) return;
            _ = controller.HandleWheel(args, dispatcher);
        }
    }

    private sealed class ScrollBarBinding
    {
        private readonly ScrollBar _bar;
        private VaultColumnScroll? _controller;
        private bool _updating;

        public ScrollBarBinding(ScrollBar bar)
        {
            _bar = bar;
            bar.ValueChanged += OnValueChanged;
            bar.Loaded += (_, _) => _controller?.RegisterScrollBar(_bar);
            bar.Unloaded += (_, _) => _controller?.UnregisterScrollBar(_bar);
        }

        public void Bind(VaultColumnScroll controller)
        {
            if (ReferenceEquals(_controller, controller))
            {
                if (_bar.IsLoaded) controller.RegisterScrollBar(_bar);
                return;
            }
            _controller?.UnregisterScrollBar(_bar);
            _controller = controller;
            if (_bar.IsLoaded) controller.RegisterScrollBar(_bar);
        }

        private void OnValueChanged(object sender, RangeBaseValueChangedEventArgs args)
        {
            if (_updating || _controller is not { } controller) return;
            _updating = true;
            try { controller.SetOffsetImmediate(args.NewValue); }
            finally { _updating = false; }
        }
    }

    internal sealed class ViewportBinding : IDisposable
    {
        private readonly Grid _viewport;
        private RectangleGeometry? _activeClip;
        private readonly TranslateTransform _transform = new();
        private readonly HorizontalEdge _left;
        private readonly HorizontalEdge _right;
        private Border? _clipHost;
        private FrameworkElement? _sampleSource;
        private FrameworkElement? _strip;
        private Border? _overlayAnchor;
        private ContainerVisual? _overlay;
        private VaultColumnScroll? _controller;
        private double _lastOffset;
        private double _lastMaxOffset;
        private bool _disposed;

        public ViewportBinding(Grid viewport)
        {
            _viewport = viewport;
            _left = new HorizontalEdge(this, left: true);
            _right = new HorizontalEdge(this, left: false);
            viewport.ManipulationMode = ManipulationModes.TranslateX | ManipulationModes.System;
            viewport.ManipulationDelta += (_, args) =>
            {
                if (_controller is not { CanScroll: true } controller) return;
                var dx = args.Delta.Translation.X;
                if (Math.Abs(dx) <= 0.1) return;
                controller.SetOffsetImmediate(controller.Offset - dx);
                args.Handled = true;
            };
            viewport.Loaded += (_, _) => OnLoaded();
            viewport.Unloaded += (_, _) => OnUnloaded();
            viewport.SizeChanged += (_, _) => RefreshVisuals();
            if (viewport.IsLoaded) OnLoaded();
        }

        public void Bind(VaultColumnScroll controller)
        {
            if (ReferenceEquals(_controller, controller))
            {
                ResolveChildren();
                if (_viewport.IsLoaded) controller.Register(this);
                return;
            }
            _controller?.Unregister(this);
            _controller = controller;
            ResolveChildren();
            if (_viewport.IsLoaded) controller.Register(this);
        }

        public void Apply(double offset, double maxOffset)
        {
            _lastOffset = offset;
            _lastMaxOffset = maxOffset;
            if (_clipHost is null || _strip is null || _overlayAnchor is null)
                ResolveChildren();
            if (_strip is not null)
            {
                if (!ReferenceEquals(_strip.RenderTransform, _transform))
                    _strip.RenderTransform = _transform;
                _transform.X = -offset;
            }
            RefreshVisuals();
        }

        private void OnLoaded()
        {
            _disposed = false;
            ResolveChildren();
            _controller?.Register(this);
            RefreshVisuals();
        }

        private void OnUnloaded()
        {
            _disposed = true;
            _controller?.Unregister(this);
            _left.Dispose();
            _right.Dispose();
            UpdateClip();
            ReleaseOverlay();
            _clipHost = null;
            _sampleSource = null;
            _strip = null;
            _overlayAnchor = null;
        }

        private void ReleaseOverlay()
        {
            if (_overlay is null) return;
            if (_overlayAnchor is not null)
            {
                try { ElementCompositionPreview.SetElementChildVisual(_overlayAnchor, null); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException) { }
            }
            try { _overlay.Dispose(); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                or System.Runtime.InteropServices.COMException) { }
            _overlay = null;
        }

        private void ResolveChildren()
        {
            if (_viewport.Children.Count < 2) return;
            var prevSampleSource = _sampleSource;
            var prevOverlayAnchor = _overlayAnchor;
            if (_viewport.Children[0] is Border clipHost)
            {
                _clipHost = clipHost;
                _sampleSource = clipHost.Child as FrameworkElement;
                _strip = (_sampleSource as Border)?.Child as FrameworkElement;
            }
            if (_viewport.Children[1] is Border anchor)
                _overlayAnchor = anchor;
            if (!ReferenceEquals(prevSampleSource, _sampleSource) || !ReferenceEquals(prevOverlayAnchor, _overlayAnchor))
            {
                _left.Dispose();
                _right.Dispose();
                if (!ReferenceEquals(prevOverlayAnchor, _overlayAnchor))
                {
                    if (_overlay is not null && prevOverlayAnchor is not null)
                    {
                        try { ElementCompositionPreview.SetElementChildVisual(prevOverlayAnchor, null); }
                        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                            or System.Runtime.InteropServices.COMException) { }
                    }
                    try { _overlay?.Dispose(); }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
                    _overlay = null;
                }
            }
        }

        private void RefreshVisuals()
        {
            if (_disposed || !_viewport.IsLoaded || _clipHost is null || _sampleSource is null || _overlayAnchor is null) return;
            var width = (float)_viewport.ActualWidth;
            var height = (float)_viewport.ActualHeight;
            if (width <= 2 * FadeWidth || height <= 0)
            {
                _left.Reset();
                _right.Reset();
                UpdateClip();
                return;
            }

            var canScroll = _lastMaxOffset > ScrollThreshold;
            var showLeft = canScroll && _lastOffset > ScrollThreshold;
            var showRight = canScroll && _lastOffset < _lastMaxOffset - ScrollThreshold;
            if (!showLeft && !showRight && !_left.IsActive && !_right.IsActive)
            {
                UpdateClip();
                return;
            }

            var size = new Vector2(FadeWidth, Math.Max(height, 1));
            _left.Update(showLeft, size, offsetX: 0);
            _right.Update(showRight, size, offsetX: width - FadeWidth);
            UpdateClip();
        }

        private void UpdateClip()
        {
            if (_clipHost is null) return;
            var width = Math.Max(_viewport.ActualWidth, 0);
            var height = Math.Max(_viewport.ActualHeight, 0);
            if (_disposed || width <= 0 || height <= 0)
            {
                if (_activeClip is not null && ReferenceEquals(_clipHost.Clip, _activeClip))
                    _clipHost.Clip = null;
                _activeClip = null;
                return;
            }
            var left = _left.IsActive ? FadeWidth : 0;
            var right = _right.IsActive ? FadeWidth : 0;
            var rect = new Rect(left, 0, Math.Max(width - left - right, 0), height);
            if (_activeClip is not null && _activeClip.Rect == rect && ReferenceEquals(_clipHost.Clip, _activeClip))
                return;
            _activeClip = new RectangleGeometry { Rect = rect };
            _clipHost.Clip = _activeClip;
        }

        private ContainerVisual Overlay()
        {
            if (_overlay is not null) return _overlay;
            _overlay = ElementCompositionPreview.GetElementVisual(_overlayAnchor!).Compositor.CreateContainerVisual();
            ElementCompositionPreview.SetElementChildVisual(_overlayAnchor!, _overlay);
            return _overlay;
        }

        public void Dispose()
        {
            _disposed = true;
            OnUnloaded();
        }

        private sealed class HorizontalEdge(ViewportBinding owner, bool left) : IDisposable
        {
            private CompositionVisualSurface? _surface;
            private CompositionSurfaceBrush? _source;
            private CompositionLinearGradientBrush? _gradient;
            private CompositionColorGradientStop? _startStop;
            private CompositionColorGradientStop? _edgeStop;
            private CompositionMaskBrush? _mask;
            private SpriteVisual? _visual;
            private CompositionScopedBatch? _activeBatch;
            private bool _wanted;
            private int _generation;

            public bool IsActive { get; private set; }

            public void Update(bool wanted, Vector2 size, float offsetX)
            {
                if (!wanted && !IsActive) return;
                try
                {
                    EnsureVisual();
                    if (_surface is null || _visual is null || _edgeStop is null) return;
                    var sourceOffset = new Vector2(offsetX, 0);
                    var placement = new Vector3(offsetX, 0, 0);
                    if (_surface.SourceOffset != sourceOffset) _surface.SourceOffset = sourceOffset;
                    if (_surface.SourceSize != size) _surface.SourceSize = size;
                    if (_visual.Size != size) _visual.Size = size;
                    if (_visual.Offset != placement) _visual.Offset = placement;
                    if (_wanted == wanted) return;

                    _wanted = wanted;
                    var generation = ++_generation;
                    IsActive = true;
                    _visual.IsVisible = true;
                    var color = wanted ? Colors.Transparent : Colors.White;
                    if (!SystemMotion.AnimationsEnabled)
                    {
                        _edgeStop.StopAnimation("Color");
                        _edgeStop.Color = color;
                        if (!wanted) Reset();
                        return;
                    }

                    var compositor = _visual.Compositor;
                    var batch = compositor.CreateScopedBatch(CompositionBatchTypes.Animation);
                    var animation = compositor.CreateColorKeyFrameAnimation();
                    animation.Duration = TimeSpan.FromMilliseconds(140);
                    animation.InsertKeyFrame(1, color);
                    _activeBatch = batch;
                    batch.Completed += (_, _) =>
                    {
                        try
                        {
                            if (ReferenceEquals(_activeBatch, batch)) _activeBatch = null;
                            if (!owner._disposed && generation == _generation && !wanted)
                            {
                                Reset();
                                owner.UpdateClip();
                            }
                        }
                        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                            or System.Runtime.InteropServices.COMException) { }
                        finally
                        {
                            try { animation.Dispose(); } catch { }
                            try { batch.Dispose(); } catch { }
                        }
                    };
                    _edgeStop.StartAnimation("Color", animation);
                    batch.End();
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException)
                {
                    Reset();
                }
            }

            private void EnsureVisual()
            {
                if (_visual is not null) return;
                var overlay = owner.Overlay();
                var compositor = overlay.Compositor;
                _surface = compositor.CreateVisualSurface();
                _surface.SourceVisual = ElementCompositionPreview.GetElementVisual(owner._sampleSource!);
                _source = compositor.CreateSurfaceBrush(_surface);
                _source.Stretch = CompositionStretch.Fill;
                _gradient = compositor.CreateLinearGradientBrush();
                _gradient.StartPoint = new Vector2(left ? 1 : 0, 0);
                _gradient.EndPoint = new Vector2(left ? 0 : 1, 0);
                _startStop = compositor.CreateColorGradientStop(0, Colors.White);
                _gradient.ColorStops.Add(_startStop);
                _edgeStop = compositor.CreateColorGradientStop(1, Colors.White);
                _gradient.ColorStops.Add(_edgeStop);
                _mask = compositor.CreateMaskBrush();
                _mask.Source = _source;
                _mask.Mask = _gradient;
                _visual = compositor.CreateSpriteVisual();
                _visual.Brush = _mask;
                overlay.Children.InsertAtTop(_visual);
            }

            public void Reset()
            {
                ++_generation;
                _wanted = false;
                IsActive = false;
                ReleaseVisual();
            }

            private void ReleaseVisual()
            {
                _activeBatch = null;
                if (_visual is null && _mask is null && _gradient is null && _startStop is null && _edgeStop is null && _source is null && _surface is null) return;
                try { _edgeStop?.StopAnimation("Color"); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException) { }
                try { if (_visual is not null && owner._overlay is not null) owner._overlay.Children.Remove(_visual); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException) { }
                static void SafeDispose(IDisposable? resource)
                {
                    if (resource is null) return;
                    try { resource.Dispose(); }
                    catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                        or System.Runtime.InteropServices.COMException) { }
                }
                SafeDispose(_visual); SafeDispose(_mask); SafeDispose(_gradient); SafeDispose(_startStop);
                SafeDispose(_edgeStop); SafeDispose(_source); SafeDispose(_surface);
                _visual = null; _mask = null; _gradient = null; _startStop = null; _edgeStop = null; _source = null; _surface = null;
            }

            public void Dispose() => Reset();
        }
    }
}
