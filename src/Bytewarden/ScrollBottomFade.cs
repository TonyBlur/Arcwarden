using System.Numerics;
using System.Runtime.CompilerServices;
using Microsoft.UI;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.UI.ViewManagement;

namespace Bytewarden;

// Capture only the viewport's final 18 DIPs before its parent clip. An alpha
// mask reveals the actual window material instead of painting over the rows.
internal sealed class ScrollBottomFade : IDisposable
{
    private static readonly ConditionalWeakTable<Border, Lifetime> Lifetimes = new();
    public static void AttachSidebar(Border anchor) => Lifetimes.GetValue(anchor, static target => new(target, sidebar: true)).Load();
    public static void AttachList(Border anchor) => Lifetimes.GetValue(anchor, static target => new(target, sidebar: false)).Load();

    private sealed class Lifetime
    {
        private readonly Border _anchor;
        private readonly bool _sidebar;
        private ScrollBottomFade? _fade;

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
                if (VisualTreeHelper.GetParent(_anchor) is Grid viewport) _fade = new(_anchor, viewport);
                return;
            }
            for (DependencyObject? parent = _anchor; parent is not null; parent = VisualTreeHelper.GetParent(parent))
                if (parent is NavigationView navigation) { _fade = new(_anchor, navigation); break; }
        }
    }
    private const float FadeHeight = 18;
    private readonly Border _anchor;
    private readonly FrameworkElement _root;
    private ScrollViewer? _scroller;
    private FrameworkElement? _host;
    private RectangleGeometry? _originalClip;
    private readonly RectangleGeometry _clip = new();
    private CompositionVisualSurface? _surface;
    private CompositionSurfaceBrush? _source;
    private CompositionLinearGradientBrush? _gradient;
    private CompositionColorGradientStop? _end;
    private CompositionMaskBrush? _mask;
    private SpriteVisual? _visual;
    private long _extentToken;
    private bool? _wanted;
    private int _generation;
    private bool _disposed;

    private ScrollBottomFade(Border anchor, FrameworkElement root)
    {
        _anchor = anchor;
        _root = root;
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
            _extentToken = _scroller.RegisterPropertyChangedCallback(ScrollViewer.ScrollableHeightProperty, (_, _) => Update());
            if (_root is NavigationView navigation && Find<FrameworkElement>(navigation, "VisualItemsSeparator") is { } separator)
            { separator.Opacity = 0; separator.Height = 0; separator.Margin = new Thickness(0); }
        }
        Update();
    }

    private void ViewChanged(object? sender, ScrollViewerViewChangedEventArgs args) => Update();

    private void Update()
    {
        if (_disposed || _scroller is not { } scroller || _host is null || !_anchor.IsLoaded) return;
        if (scroller.ActualHeight <= FadeHeight)
        {
            if (_wanted is null) return;
            _wanted = null;
            ++_generation;
            RemoveMask();
            return;
        }
        var wanted = (_root is not NavigationView navigation || navigation.IsPaneOpen)
            && scroller.ScrollableHeight > 0.5 && scroller.VerticalOffset < scroller.ScrollableHeight - 0.5;
        if (_surface is null && !wanted) { _wanted = false; return; }
        EnsureVisual();
        var width = (float)Math.Max(scroller.ActualWidth, 1);
        var size = new Vector2(width, FadeHeight);
        var offset = new Vector2(0, (float)scroller.ActualHeight - FadeHeight);
        var position = scroller.TransformToVisual(_anchor).TransformPoint(new Point(0, offset.Y));
        if (_surface!.SourceOffset != offset) _surface.SourceOffset = offset;
        if (_surface.SourceSize != size) _surface.SourceSize = size;
        if (_visual!.Size != size) _visual.Size = size;
        var placement = new Vector3((float)position.X, (float)position.Y, 0);
        if (_visual.Offset != placement) _visual.Offset = placement;
        var rect = new Rect(0, 0, Math.Max(_host.ActualWidth, 0), Math.Max(_host.ActualHeight - FadeHeight, 0));
        if (_clip.Rect != rect) _clip.Rect = rect;
        if (_wanted == wanted) return;
        _wanted = wanted;
        var generation = ++_generation;
        _host.Clip = _clip;
        _visual.Opacity = 1;
        var color = wanted ? Colors.Transparent : Colors.White;
        if (!new UISettings().AnimationsEnabled)
        {
            _end!.Color = color;
            if (!wanted) RemoveMask();
            return;
        }
        var compositor = _visual.Compositor;
        var batch = compositor.CreateScopedBatch(CompositionBatchTypes.Animation);
        var animation = compositor.CreateColorKeyFrameAnimation();
        animation.Duration = TimeSpan.FromMilliseconds(140);
        animation.InsertKeyFrame(1, color);
        batch.Completed += (_, _) =>
        {
            if (!_disposed && generation == _generation && !wanted) RemoveMask();
            animation.Dispose();
            batch.Dispose();
        };
        _end!.StartAnimation("Color", animation);
        batch.End();
    }

    private void EnsureVisual()
    {
        if (_surface is not null) return;
        var compositor = ElementCompositionPreview.GetElementVisual(_anchor).Compositor;
        _surface = compositor.CreateVisualSurface();
        _surface.SourceVisual = ElementCompositionPreview.GetElementVisual(_scroller!);
        _source = compositor.CreateSurfaceBrush(_surface);
        _source.Stretch = CompositionStretch.Fill;
        _gradient = compositor.CreateLinearGradientBrush();
        _gradient.StartPoint = new Vector2(0, 0);
        _gradient.EndPoint = new Vector2(0, 1);
        _gradient.ColorStops.Add(compositor.CreateColorGradientStop(0, Colors.White));
        _end = compositor.CreateColorGradientStop(1, Colors.White);
        _gradient.ColorStops.Add(_end);
        _mask = compositor.CreateMaskBrush();
        _mask.Source = _source;
        _mask.Mask = _gradient;
        _visual = compositor.CreateSpriteVisual();
        _visual.Brush = _mask;
        ElementCompositionPreview.SetElementChildVisual(_anchor, _visual);
    }

    private void RemoveMask()
    {
        if (_host is not null && ReferenceEquals(_host.Clip, _clip)) _host.Clip = _originalClip;
        if (_visual is not null) _visual.Opacity = 0;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        ++_generation;
        _root.LayoutUpdated -= Layout;
        if (_scroller is not null)
        {
            _scroller.ViewChanged -= ViewChanged;
            _scroller.UnregisterPropertyChangedCallback(ScrollViewer.ScrollableHeightProperty, _extentToken);
        }
        RemoveMask();
        ElementCompositionPreview.SetElementChildVisual(_anchor, null);
        _visual?.Dispose(); _mask?.Dispose(); _gradient?.Dispose(); _source?.Dispose(); _surface?.Dispose();
    }

    private static T? Find<T>(DependencyObject root, string? name) where T : FrameworkElement
    {
        if (root is T element && (name is null || element.Name == name)) return element;
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
            if (Find<T>(VisualTreeHelper.GetChild(root, index), name) is { } found) return found;
        return null;
    }
}
