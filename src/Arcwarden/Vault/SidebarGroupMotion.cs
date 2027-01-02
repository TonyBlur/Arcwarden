using System.Diagnostics;
using System.Runtime.CompilerServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal sealed class SidebarGroupMotion
{
    private static readonly ConditionalWeakTable<NavigationViewItem, SidebarGroupMotion> Behaviors = new();
    private readonly NavigationViewItem _item;
    private FrameworkElement? _children;
    private DispatcherQueueTimer? _timer;
    private TypedEventHandler<DispatcherQueueTimer, object>? _tick;
    private RectangleGeometry? _originalClip;
    private bool _originalHitTesting;
    private long _visibilityToken;
    private bool _changingVisibility;
    private bool _expanding;
    private bool _preservingExpansion;

    public static void Attach(NavigationViewItem item) => Behaviors.GetValue(item, static target => new(target)).Wire();

    public static void PreserveExpansionOnInvoke(NavigationViewItem item, Action complete)
    {
        var behavior = Behaviors.GetValue(item, static target => new(target));
        var expanded = item.IsExpanded;
        // WinUI toggles an invoked parent after raising ItemInvoked. Restore its
        // state before layout and leave expander clicks and keyboard expansion intact.
        behavior._preservingExpansion = true;
        if (item.DispatcherQueue is not { } dispatcher || !dispatcher.TryEnqueue(DispatcherQueuePriority.High, () =>
        {
            try
            {
                if (item.IsExpanded != expanded) item.IsExpanded = expanded;
            }
            finally
            {
                behavior._preservingExpansion = false;
                complete();
            }
        }))
        {
            behavior._preservingExpansion = false;
            complete();
        }
    }

    private SidebarGroupMotion(NavigationViewItem item)
    {
        _item = item;
        item.Loaded += (_, _) => Wire();
        item.Unloaded += (_, _) => Unwire();
        item.RegisterPropertyChangedCallback(NavigationViewItem.IsExpandedProperty, (_, _) => Change());
    }

    private void Wire()
    {
        if (_children is not null || !_item.IsLoaded) return;
        if (FindChildren(_item) is not { } children) return;
        _children = children;
        _originalClip = children.Clip;
        _originalHitTesting = children.IsHitTestVisible;
        _visibilityToken = children.RegisterPropertyChangedCallback(UIElement.VisibilityProperty, (_, _) =>
        {
            if (!_changingVisibility) Change();
        });
    }

    private void Change()
    {
        if (_preservingExpansion) return;
        Wire();
        if (_children is not { } children || !_item.IsLoaded) return;
        var expanding = _item.IsExpanded;
        if (_timer is not null && _expanding == expanding)
        {
            SetVisibility(Visibility.Visible);
            return;
        }
        var wasAnimating = _timer is not null;
        var fromHeight = wasAnimating ? children.Clip?.Rect.Height ?? 0 : expanding ? 0 : SlotHeight(children);
        var fromOpacity = wasAnimating ? children.Opacity : expanding ? 0 : 1;
        StopMotion();
        if (!SystemMotion.AnimationsEnabled || !InOpenPane(_item) || _item.DispatcherQueue is not { } dispatcher)
        {
            Reset();
            return;
        }

        _expanding = expanding;
        var clip = new RectangleGeometry();
        children.Clip = clip;
        children.IsHitTestVisible = false;
        children.Opacity = fromOpacity;
        SetClip(AvailableHeight(children, fromHeight));
        // Reveal within the space the native layout has already made. On collapse,
        // keep that space until the children have disappeared.
        SetVisibility(Visibility.Visible);

        var layoutStarted = Stopwatch.GetTimestamp();
        long? animationStart = null;
        var duration = expanding ? 200.0 : 155.0;
        _tick = (_, _) =>
        {
            if (!_item.IsLoaded || !InOpenPane(_item) || Stopwatch.GetElapsedTime(layoutStarted).TotalSeconds >= 1)
            {
                Reset();
                return;
            }

            var height = SlotHeight(children);
            var available = AvailableHeight(children, height);
            if (expanding && animationStart is null && available <= 0) return;

            animationStart ??= Stopwatch.GetTimestamp();
            var fraction = Math.Min(Stopwatch.GetElapsedTime(animationStart.Value).TotalMilliseconds / duration, 1);
            var easing = 1 - Math.Pow(1 - fraction, 3);
            var animatedHeight = fromHeight + ((expanding ? height : 0) - fromHeight) * easing;
            SetClip(Math.Min(animatedHeight, available));
            children.Opacity = fromOpacity + ((expanding ? 1 : 0) - fromOpacity) * easing;
            if (fraction == 1 && (!expanding || height > 0 && clip.Rect.Height + 0.5 >= height)) Reset();
        };
        _timer = dispatcher.CreateTimer();
        _timer.Interval = TimeSpan.FromMilliseconds(16);
        _timer.IsRepeating = true;
        _timer.Tick += _tick;
        _timer.Start();

        void SetClip(double height)
        {
            var rect = new Rect(0, 0, children.ActualWidth, height);
            if (clip.Rect != rect) clip.Rect = rect;
        }
    }

    private static double SlotHeight(FrameworkElement element) =>
        Math.Max(0, Math.Min(element.ActualHeight, LayoutInformation.GetLayoutSlot(element).Height));

    private double AvailableHeight(FrameworkElement children, double height)
    {
        height = Math.Min(height, SlotHeight(children));
        if (FollowingRow(_item) is { } next && children.XamlRoot?.Content is UIElement root && next.XamlRoot?.Content == root)
        {
            try
            {
                var childrenY = children.TransformToVisual(root).TransformPoint(default).Y;
                var nextY = next.TransformToVisual(root).TransformPoint(default).Y;
                height = Math.Min(height, nextY - childrenY);
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException) { }
        }
        return Math.Max(height, 0);
    }

    private static FrameworkElement? FollowingRow(NavigationViewItem item)
    {
        for (NavigationViewItem? current = item; current is not null;)
        {
            if (VisualTreeHelper.GetParent(current) is not ItemsRepeater repeater) return null;
            var index = repeater.GetElementIndex(current);
            if (index >= 0 && repeater.ItemsSourceView is { } source && index + 1 < source.Count
                && repeater.TryGetElement(index + 1) is FrameworkElement { IsLoaded: true } following)
                return following;

            current = null;
            for (var ancestor = VisualTreeHelper.GetParent(repeater); ancestor is not null; ancestor = VisualTreeHelper.GetParent(ancestor))
                if (ancestor is NavigationViewItem group) { current = group; break; }
        }
        return null;
    }

    private void StopMotion()
    {
        if (_timer is not { } timer) return;
        _timer = null;
        timer.Stop();
        timer.Tick -= _tick;
        _tick = null;
    }

    private void SetVisibility(Visibility visibility)
    {
        if (_children is null) return;
        _changingVisibility = true;
        try { _children.Visibility = visibility; }
        finally { _changingVisibility = false; }
    }

    private void Reset()
    {
        StopMotion();
        if (_children is not { } children) return;
        SetVisibility(_item.IsExpanded ? Visibility.Visible : Visibility.Collapsed);
        children.Opacity = 1;
        children.Clip = _originalClip;
        children.IsHitTestVisible = _originalHitTesting;
    }

    private void Unwire()
    {
        Reset();
        if (_children is not { } children) return;
        children.UnregisterPropertyChangedCallback(UIElement.VisibilityProperty, _visibilityToken);
        _children = null;
    }

    private static bool InOpenPane(DependencyObject element)
    {
        for (DependencyObject? current = element; current is not null; current = VisualTreeHelper.GetParent(current))
            if (current is NavigationView navigation) return navigation.IsPaneOpen;
        return false;
    }

    private static FrameworkElement? FindChildren(DependencyObject element)
    {
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(element); index++)
        {
            var child = VisualTreeHelper.GetChild(element, index);
            if (child is FrameworkElement { Name: "NavigationViewItemMenuItemsHost" } found) return found;
            if (child is not NavigationViewItem && FindChildren(child) is { } nested) return nested;
        }
        return null;
    }
}
