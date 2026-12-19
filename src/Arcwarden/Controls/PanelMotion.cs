using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal static class PanelMotion
{
    public static void EnterWhenLoaded(FrameworkElement element)
    {
        if (element.IsLoaded)
        {
            Play(element, showing: true, horizontal: true);
            return;
        }

        if (new UISettings().AnimationsEnabled) element.Opacity = 0;
        element.Loaded += Enter;
        element.Unloaded += Cleanup;
        void Enter(object sender, RoutedEventArgs args)
        {
            element.Loaded -= Enter;
            element.Unloaded -= Cleanup;
            Play(element, showing: true, horizontal: true);
        }
        void Cleanup(object sender, RoutedEventArgs args)
        {
            element.Loaded -= Enter;
            element.Unloaded -= Cleanup;
            element.Opacity = 1;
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
        if (completed is not null) motion.Completed += (_, _) => completed();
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
