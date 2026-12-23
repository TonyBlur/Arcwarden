using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Foundation;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal sealed class FlyoutMotion
{
    private const double CloseDurationMs = 120;
    private const double CloseTravelDips = 6;
    private static readonly ConditionalWeakTable<Flyout, FlyoutMotion> Attachments = new();

    private readonly Flyout _flyout;
    private FrameworkElement? _target;
    private Storyboard? _closeMotion;
    private bool _closing;
    private bool _allowClose;

    public static void Attach(Flyout flyout) => _ = Attachments.GetValue(flyout, static item => new FlyoutMotion(item));

    public static void HideImmediate(Flyout flyout)
    {
        if (Attachments.TryGetValue(flyout, out var motion))
            motion.ForceHide();
        else
            flyout.Hide();
    }

    private FlyoutMotion(Flyout flyout)
    {
        _flyout = flyout;
        _flyout.Opening += OnOpening;
        _flyout.Opened += OnOpened;
        _flyout.Closing += OnClosing;
        _flyout.Closed += OnClosed;
    }

    private void ForceHide()
    {
        StopCloseMotion();
        _closing = false;
        _allowClose = true;
        try
        {
            _flyout.Hide();
        }
        finally
        {
            _allowClose = false;
            ResetTarget(_target);
        }
    }

    private void OnOpening(object? sender, object args)
    {
        StopCloseMotion();
        _closing = false;
        _allowClose = false;
        ResetTarget(_target);
    }

    private void OnOpened(object? sender, object args)
    {
        _target = ResolveTarget();
        ResetTarget(_target);
    }

    private void OnClosing(FlyoutBase sender, FlyoutBaseClosingEventArgs args)
    {
        if (_allowClose) return;
        if (_closing)
        {
            args.Cancel = true;
            return;
        }
        if (!new UISettings().AnimationsEnabled) return;

        var target = ResolveTarget();
        if (target is null || !target.IsLoaded || target.XamlRoot is null) return;

        args.Cancel = true;
        _closing = true;
        _target = target;
        target.IsHitTestVisible = false;
        StartCloseAnimation(target);
    }

    private void OnClosed(object? sender, object args)
    {
        StopCloseMotion();
        _closing = false;
        _allowClose = false;
        ResetTarget(_target);
    }

    private FrameworkElement? ResolveTarget()
    {
        if (_target is { IsLoaded: true } cached) return cached;
        if (_flyout.Content is not DependencyObject content) return null;
        for (DependencyObject? current = content; current is not null; current = VisualTreeHelper.GetParent(current))
        {
            if (current is FlyoutPresenter presenter)
            {
                _target = presenter;
                return presenter;
            }
        }
        return content as FrameworkElement;
    }

    private double ResolveCloseTravel(FrameworkElement target)
    {
        if (_flyout.Target is { IsLoaded: true } anchor
            && target.XamlRoot is not null && anchor.XamlRoot == target.XamlRoot)
        {
            try
            {
                var flyoutTop = target.TransformToVisual(null).TransformPoint(new Point(0, 0)).Y;
                var anchorTop = anchor.TransformToVisual(null).TransformPoint(new Point(0, 0)).Y;
                if (flyoutTop < anchorTop) return CloseTravelDips;
            }
            catch (ArgumentException) { }
            catch (System.Runtime.InteropServices.COMException) { }
        }
        return -CloseTravelDips;
    }

    private void StartCloseAnimation(FrameworkElement target)
    {
        StopCloseMotion();

        var travel = ResolveCloseTravel(target);
        var transform = new TranslateTransform();
        target.RenderTransform = transform;

        var duration = new Duration(TimeSpan.FromMilliseconds(CloseDurationMs));
        var motion = new Storyboard();

        var fade = new DoubleAnimation
        {
            From = target.Opacity,
            To = 0,
            Duration = duration,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
        };
        Storyboard.SetTarget(fade, target);
        Storyboard.SetTargetProperty(fade, "Opacity");
        motion.Children.Add(fade);

        var slide = new DoubleAnimation
        {
            From = 0,
            To = travel,
            Duration = duration,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
        };
        Storyboard.SetTarget(slide, transform);
        Storyboard.SetTargetProperty(slide, nameof(TranslateTransform.Y));
        motion.Children.Add(slide);

        void OnTargetUnloaded(object sender, RoutedEventArgs args)
        {
            target.Unloaded -= OnTargetUnloaded;
            if (!ReferenceEquals(_closeMotion, motion)) return;
            ForceHide();
        }

        target.Unloaded += OnTargetUnloaded;
        motion.Completed += (_, _) =>
        {
            target.Unloaded -= OnTargetUnloaded;
            if (!ReferenceEquals(_closeMotion, motion) || !_closing) return;
            _closeMotion = null;
            _allowClose = true;
            try
            {
                _flyout.Hide();
            }
            finally
            {
                _allowClose = false;
                _closing = false;
                if (!_flyout.IsOpen)
                {
                    motion.Stop();
                    ResetTarget(target);
                }
            }
        };

        _closeMotion = motion;
        motion.Begin();
    }

    private void StopCloseMotion()
    {
        if (_closeMotion is not { } motion) return;
        _closeMotion = null;
        motion.Stop();
    }

    private static void ResetTarget(FrameworkElement? target)
    {
        if (target is null) return;
        target.Opacity = 1;
        target.RenderTransform = null;
        target.IsHitTestVisible = true;
    }
}
