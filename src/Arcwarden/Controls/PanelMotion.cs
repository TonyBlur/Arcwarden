using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal static class PanelMotion
{
    private static readonly ConditionalWeakTable<FrameworkElement, Storyboard> ActiveTabTransitions = new();

    public static void PlayTabSlide(FrameworkElement element, int direction)
    {
        if (ActiveTabTransitions.TryGetValue(element, out var previous))
        {
            previous.Stop();
            ActiveTabTransitions.Remove(element);
        }

        if (!new UISettings().AnimationsEnabled)
        {
            element.RenderTransform = null;
            element.Opacity = 1;
            return;
        }

        var offset = direction >= 0 ? 28d : -28d;
        var transform = new TranslateTransform { X = offset };
        element.RenderTransform = transform;
        element.Opacity = 0;

        var duration = new Duration(TimeSpan.FromMilliseconds(210));
        var motion = new Storyboard();
        var fade = new DoubleAnimation
        {
            From = 0,
            To = 1,
            Duration = duration,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
        };
        Storyboard.SetTarget(fade, element);
        Storyboard.SetTargetProperty(fade, "Opacity");
        motion.Children.Add(fade);

        var slide = new DoubleAnimation
        {
            From = offset,
            To = 0,
            Duration = duration,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
        };
        Storyboard.SetTarget(slide, transform);
        Storyboard.SetTargetProperty(slide, nameof(TranslateTransform.X));
        motion.Children.Add(slide);

        ActiveTabTransitions.Add(element, motion);
        motion.Completed += (_, _) =>
        {
            if (ActiveTabTransitions.TryGetValue(element, out var current) && ReferenceEquals(current, motion))
                ActiveTabTransitions.Remove(element);
            element.Opacity = 1;
            element.RenderTransform = null;
        };
        motion.Begin();
    }
    public static void Reset(FrameworkElement? element)
    {
        if (element is null) return;
        element.RenderTransform = null;
        element.Opacity = 1;
    }

    public static void EnterWhenLoaded(FrameworkElement element, bool horizontal = true)
    {
        if (element.IsLoaded)
        {
            Play(element, showing: true, horizontal: horizontal);
            return;
        }

        if (new UISettings().AnimationsEnabled) element.Opacity = 0;
        element.Loaded += Enter;
        element.Unloaded += Cleanup;
        void Enter(object sender, RoutedEventArgs args)
        {
            element.Loaded -= Enter;
            element.Unloaded -= Cleanup;
            Play(element, showing: true, horizontal: horizontal);
        }
        void Cleanup(object sender, RoutedEventArgs args)
        {
            element.Loaded -= Enter;
            element.Unloaded -= Cleanup;
            Reset(element);
        }
    }

    public static Storyboard? Play(FrameworkElement element, bool showing, bool horizontal, Action? completed = null)
    {
        if (!new UISettings().AnimationsEnabled)
        {
            element.RenderTransform = null;
            element.Opacity = showing ? 1 : 0;
            completed?.Invoke();
            return null;
        }

        var distance = horizontal ? 32 : 16;
        var property = horizontal ? nameof(TranslateTransform.X) : nameof(TranslateTransform.Y);
        var transform = new TranslateTransform
        {
            X = horizontal && showing ? distance : 0,
            Y = !horizontal && showing ? distance : 0,
        };
        element.RenderTransform = transform;
        element.Opacity = showing ? 0 : 1;

        var duration = new Duration(TimeSpan.FromMilliseconds(showing ? (horizontal ? 220 : 180) : 135));
        var motion = new Storyboard();
        Add(element, "Opacity", showing ? 0 : 1, showing ? 1 : 0);
        Add(transform, property, showing ? distance : 0, showing ? 0 : distance);
        motion.Completed += (_, _) =>
        {
            if (showing) Reset(element);
            completed?.Invoke();
        };
        motion.Begin();
        return motion;

        void Add(DependencyObject target, string path, double from, double to)
        {
            var animation = new DoubleAnimation
            {
                From = from,
                To = to,
                Duration = duration,
                EasingFunction = new CubicEase { EasingMode = showing ? EasingMode.EaseOut : EasingMode.EaseIn },
            };
            Storyboard.SetTarget(animation, target);
            Storyboard.SetTargetProperty(animation, path);
            motion.Children.Add(animation);
        }
    }
}
