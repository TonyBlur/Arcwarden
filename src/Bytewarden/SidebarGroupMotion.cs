using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Foundation;
using Windows.UI.ViewManagement;

namespace Bytewarden;

// NavigationView animates its chevron but changes the child repeater's
// Visibility immediately. Animate that repeater without replacing native items,
// selection, keyboard navigation, or the logical IsExpanded state.
internal sealed class SidebarGroupMotion
{
    private static readonly ConditionalWeakTable<NavigationViewItem, SidebarGroupMotion> Behaviors = new();
    private readonly NavigationViewItem _item;
    private FrameworkElement? _children;
    private Storyboard? _motion;
    private RectangleGeometry? _originalClip;
    private bool _originalHitTesting;
    private double _originalHeight;
    private double _originalMaxHeight;
    private long _visibilityToken;
    private bool _changingVisibility;
    private bool _expanding;
    private int _generation;

    public static void Attach(NavigationViewItem item) => Behaviors.GetValue(item, static target => new(target)).Wire();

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
        _originalHeight = children.Height;
        _originalMaxHeight = children.MaxHeight;
        _originalHitTesting = children.IsHitTestVisible;
        _visibilityToken = children.RegisterPropertyChangedCallback(UIElement.VisibilityProperty, (_, _) =>
        {
            if (!_changingVisibility) Change();
        });
        children.SizeChanged += ResizeClip;
    }

    private void Change()
    {
        Wire();
        if (_children is not { } children || !_item.IsLoaded) return;
        var expanding = _item.IsExpanded;
        if (_motion is not null && _expanding == expanding)
        {
            SetVisibility(Visibility.Visible);
            return;
        }
        var currentHeight = Math.Min(children.ActualHeight, children.MaxHeight);
        var currentOpacity = children.Opacity;
        var wasAnimating = _motion is not null;
        var generation = ++_generation;
        _motion?.Stop();
        _motion = null;
        if (!new UISettings().AnimationsEnabled || !InOpenPane(_item))
        {
            Reset();
            return;
        }

        _expanding = expanding;
        SetVisibility(Visibility.Visible);
        children.Height = _originalHeight;
        children.MaxHeight = _originalMaxHeight;
        if (expanding)
        {
            children.Measure(new Size(Math.Max(_item.ActualWidth, 1), double.PositiveInfinity));
            if (!wasAnimating) { currentHeight = 0; currentOpacity = 0; }
        }
        var targetHeight = expanding ? children.DesiredSize.Height : 0;
        if (!double.IsFinite(targetHeight) || targetHeight < 0 || !double.IsFinite(currentHeight) || currentHeight < 0)
        {
            Reset();
            return;
        }
        children.MaxHeight = currentHeight;
        children.Opacity = currentOpacity;
        children.IsHitTestVisible = expanding && _originalHitTesting;
        children.Clip = new RectangleGeometry { Rect = new Rect(0, 0, Math.Max(children.ActualWidth, 1), currentHeight) };
        var motion = new Storyboard();
        Add("MaxHeight", currentHeight, targetHeight, dependent: true);
        Add("Opacity", currentOpacity, expanding ? 1 : 0, dependent: false);
        motion.Completed += (_, _) => { if (generation == _generation) Reset(); };
        _motion = motion;
        motion.Begin();

        void Add(string property, double from, double to, bool dependent)
        {
            var animation = new DoubleAnimation
            {
                From = from, To = to, EnableDependentAnimation = dependent,
                Duration = new Duration(TimeSpan.FromMilliseconds(expanding ? 220 : 170)),
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
            };
            Storyboard.SetTarget(animation, children);
            Storyboard.SetTargetProperty(animation, property);
            motion.Children.Add(animation);
        }
    }

    private void ResizeClip(object sender, SizeChangedEventArgs args)
    {
        if (_motion is not null && _children?.Clip is RectangleGeometry clip)
            clip.Rect = new Rect(0, 0, Math.Max(args.NewSize.Width, 0), Math.Max(args.NewSize.Height, 0));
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
        ++_generation;
        _motion?.Stop();
        _motion = null;
        if (_children is not { } children) return;
        SetVisibility(_item.IsExpanded ? Visibility.Visible : Visibility.Collapsed);
        children.Height = _originalHeight;
        children.MaxHeight = _originalMaxHeight;
        children.Opacity = 1;
        children.Clip = _originalClip;
        children.IsHitTestVisible = _originalHitTesting;
    }

    private void Unwire()
    {
        Reset();
        if (_children is not { } children) return;
        children.UnregisterPropertyChangedCallback(UIElement.VisibilityProperty, _visibilityToken);
        children.SizeChanged -= ResizeClip;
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
            // Do not attach this group's animation to a nested group's repeater.
            if (child is not NavigationViewItem && FindChildren(child) is { } nested) return nested;
        }
        return null;
    }
}
