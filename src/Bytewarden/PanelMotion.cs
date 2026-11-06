using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.UI.ViewManagement;

namespace Bytewarden;

internal static class PanelMotion
{
    public static void EnterWhenLoaded(FrameworkElement element)
    {
        if (element.IsLoaded)
        {
            Play(element, showing: true, horizontal: true);
            return;
        }

        element.Loaded += Enter;
        void Enter(object sender, RoutedEventArgs args)
        {
            element.Loaded -= Enter;
            Play(element, showing: true, horizontal: true);
        }
    }

    public static Storyboard? Play(FrameworkElement element, bool showing, bool horizontal, Action? completed = null)
    {
        var transform = new TranslateTransform();
        element.RenderTransform = transform;
        element.Opacity = 1;
        if (!new UISettings().AnimationsEnabled)
        {
            completed?.Invoke();
            return null;
        }

        var distance = horizontal ? 48 : 18;
        var property = horizontal ? nameof(TranslateTransform.X) : nameof(TranslateTransform.Y);
        var duration = new Duration(TimeSpan.FromMilliseconds(showing ? (horizontal ? 260 : 185) : 145));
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
