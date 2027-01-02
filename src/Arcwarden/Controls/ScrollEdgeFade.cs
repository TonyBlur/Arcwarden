using System.Numerics;
using System.Runtime.CompilerServices;
using Microsoft.UI;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;

namespace Arcwarden;

// Sample only the fading strips. Their alpha masks reveal the actual window material.
internal sealed class ScrollEdgeFade : IDisposable
{
    private static readonly ConditionalWeakTable<Border, Lifetime> Lifetimes = new();
    public static void AttachSidebar(Border anchor) => Lifetimes.GetValue(anchor, static target => new(target, sidebar: true)).Load();
    public static void AttachList(Border anchor) => Lifetimes.GetValue(anchor, static target => new(target, sidebar: false)).Load();

    private sealed class Lifetime
    {
        private readonly Border _anchor;
        private readonly bool _sidebar;
        private ScrollEdgeFade? _fade;

        public Lifetime(Border anchor, bool sidebar)
        {
            _anchor = anchor;
            _sidebar = sidebar;
            anchor.Loaded += (_, _) => Load();
            anchor.Unloaded += (_, _) => { _fade?.Dispose(); _fade = null; };
        }

        public void Load()
        {
            if (_fade is not null || !_anchor.IsLoaded) return;
            if (!_sidebar)
            {
                if (VisualTreeHelper.GetParent(_anchor) is Grid viewport
                    && viewport.Children.Count == 2
                    && ReferenceEquals(viewport.Children[1], _anchor))
                    _fade = new(_anchor, viewport);
                return;
            }
            for (DependencyObject? parent = _anchor; parent is not null; parent = VisualTreeHelper.GetParent(parent))
                if (parent is NavigationView navigation) { _fade = new(_anchor, navigation); break; }
        }
    }

    private const float FadeHeight = 18;
    private const double ScrollThreshold = 0.5;
    private readonly Border _anchor;
    private readonly FrameworkElement _root;
    private readonly Edge _bottom;
    private readonly Edge _top;
    private ScrollViewer? _scroller;
    private FrameworkElement? _host;
    private RectangleGeometry? _originalClip;
    private RectangleGeometry? _activeClip;
    private ContainerVisual? _overlay;
    private long _extentToken;
    private long _paneOpenToken;
    private bool _layoutSubscribed;
    private bool _originValid;
    private Point _cachedOrigin;
    private bool _disposed;

    private ScrollEdgeFade(Border anchor, FrameworkElement root)
    {
        _anchor = anchor;
        _root = root;
        _bottom = new Edge(this, top: false);
        _top = new Edge(this, top: true);
        _layoutSubscribed = true;
        root.LayoutUpdated += Layout;
        Layout(null, EventArgs.Empty);
    }

    private void Layout(object? sender, object args)
    {
        if (_disposed) return;
        if (_scroller is null)
        {
            _scroller = Find<ScrollViewer>(_root, _root is NavigationView ? "MenuItemsScrollViewer" : null);
            if (_scroller is null) return;
            _host = VisualTreeHelper.GetParent(_scroller) as FrameworkElement;
            if (_host is null) { _scroller = null; return; }
            _originalClip = _host.Clip;
            _scroller.ViewChanged += ViewChanged;
            _scroller.SizeChanged += SizeChanged;
            _host.SizeChanged += SizeChanged;
            _anchor.SizeChanged += SizeChanged;
            _extentToken = _scroller.RegisterPropertyChangedCallback(ScrollViewer.ScrollableHeightProperty, (_, _) => Update());
            if (_root is NavigationView navigation)
            {
                _paneOpenToken = navigation.RegisterPropertyChangedCallback(NavigationView.IsPaneOpenProperty, (_, _) =>
                {
                    _originValid = false;
                    Update();
                });
                if (Find<FrameworkElement>(navigation, "VisualItemsSeparator") is { } separator)
                { separator.Opacity = 0; separator.Height = 0; separator.Margin = new Thickness(0); }
            }
            if (_layoutSubscribed)
            {
                _layoutSubscribed = false;
                _root.LayoutUpdated -= Layout;
            }
        }
        Update();
    }

    private void ViewChanged(object? sender, ScrollViewerViewChangedEventArgs args) => Update();
    private void SizeChanged(object sender, SizeChangedEventArgs args)
    {
        _originValid = false;
        Update();
    }

    private void Update()
    {
        if (_disposed || _scroller is not { } scroller || _host is null || !_anchor.IsLoaded) return;
        var height = (float)scroller.ActualHeight;
        if (height <= 2 * FadeHeight)
        {
            _top.Reset();
            _bottom.Reset();
            UpdateClip();
            return;
        }

        var canScroll = (_root is not NavigationView navigation || navigation.IsPaneOpen)
            && scroller.ScrollableHeight > ScrollThreshold;
        var showTop = canScroll && scroller.VerticalOffset > ScrollThreshold;
        var showBottom = canScroll && scroller.VerticalOffset < scroller.ScrollableHeight - ScrollThreshold;
        if (!showTop && !showBottom && !_top.IsActive && !_bottom.IsActive)
        {
            UpdateClip();
            return;
        }

        var size = new Vector2((float)Math.Max(scroller.ActualWidth, 1), FadeHeight);
        if (!_originValid)
        {
            try
            {
                _cachedOrigin = scroller.TransformToVisual(_anchor).TransformPoint(default);
                _originValid = true;
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException)
            { return; }
        }
        _top.Update(showTop, size, _cachedOrigin, offset: 0);
        _bottom.Update(showBottom, size, _cachedOrigin, height - FadeHeight);
        UpdateClip();
    }

    private void UpdateClip()
    {
        if (_host is null) return;
        var top = _top.IsActive ? FadeHeight : 0;
        var bottom = _bottom.IsActive ? FadeHeight : 0;
        if (_disposed || (top == 0 && bottom == 0))
        {
            if (_activeClip is not null && ReferenceEquals(_host.Clip, _activeClip))
                _host.Clip = _originalClip;
            _activeClip = null;
            return;
        }

        var rect = new Rect(0, top, Math.Max(_host.ActualWidth, 0), Math.Max(_host.ActualHeight - top - bottom, 0));
        if (_activeClip is not null && _activeClip.Rect == rect && ReferenceEquals(_host.Clip, _activeClip))
            return;

        // Reassign a fresh RectangleGeometry when clip bounds change so WinUI 3 always
        // pushes the updated Composition InsetClip instead of keeping a stale narrow width.
        _activeClip = new RectangleGeometry { Rect = rect };
        _host.Clip = _activeClip;
    }

    private ContainerVisual Overlay()
    {
        if (_overlay is not null) return _overlay;
        _overlay = ElementCompositionPreview.GetElementVisual(_anchor).Compositor.CreateContainerVisual();
        ElementCompositionPreview.SetElementChildVisual(_anchor, _overlay);
        return _overlay;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_layoutSubscribed)
        {
            _layoutSubscribed = false;
            _root.LayoutUpdated -= Layout;
        }
        if (_scroller is not null)
        {
            _scroller.ViewChanged -= ViewChanged;
            _scroller.SizeChanged -= SizeChanged;
            if (_host is not null) _host.SizeChanged -= SizeChanged;
            _anchor.SizeChanged -= SizeChanged;
            _scroller.UnregisterPropertyChangedCallback(ScrollViewer.ScrollableHeightProperty, _extentToken);
        }
        if (_paneOpenToken != 0 && _root is NavigationView navigation)
            navigation.UnregisterPropertyChangedCallback(NavigationView.IsPaneOpenProperty, _paneOpenToken);
        _top.Dispose();
        _bottom.Dispose();
        UpdateClip();
        if (_overlay is not null)
        {
            try { ElementCompositionPreview.SetElementChildVisual(_anchor, null); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            try { _overlay.Dispose(); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            _overlay = null;
        }
    }

    private sealed class Edge(ScrollEdgeFade owner, bool top) : IDisposable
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

        public void Update(bool wanted, Vector2 size, Point origin, float offset)
        {
            if (!wanted && !IsActive) return;
            try
            {
                EnsureVisual();
                if (_surface is null || _visual is null || _edgeStop is null) return;
                var sourceOffset = new Vector2(0, offset);
                var placement = new Vector3((float)origin.X, (float)origin.Y + offset, 0);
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
            _surface.SourceVisual = ElementCompositionPreview.GetElementVisual(owner._scroller!);
            _source = compositor.CreateSurfaceBrush(_surface);
            _source.Stretch = CompositionStretch.Fill;
            _gradient = compositor.CreateLinearGradientBrush();
            _gradient.StartPoint = new Vector2(0, top ? 1 : 0);
            _gradient.EndPoint = new Vector2(0, top ? 0 : 1);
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
            try { if (_visual is not null) owner._overlay?.Children.Remove(_visual); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                or System.Runtime.InteropServices.COMException) { }
            static void SafeDispose(IDisposable? resource)
            {
                if (resource is null) return;
                try { resource.Dispose(); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException) { }
            }
            SafeDispose(_visual); _visual = null;
            SafeDispose(_mask); _mask = null;
            SafeDispose(_gradient); _gradient = null;
            SafeDispose(_startStop); _startStop = null;
            SafeDispose(_edgeStop); _edgeStop = null;
            SafeDispose(_source); _source = null;
            SafeDispose(_surface); _surface = null;
        }

        public void Dispose() => Reset();
    }

    private static T? Find<T>(DependencyObject root, string? name) where T : FrameworkElement
    {
        if (root is T element && (name is null || element.Name == name)) return element;
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
            if (Find<T>(VisualTreeHelper.GetChild(root, index), name) is { } found) return found;
        return null;
    }
}
