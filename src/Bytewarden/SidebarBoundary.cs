using Microsoft.UI;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record SidebarBoundaryProps(Func<Microsoft.UI.Xaml.Controls.NavigationView?> Navigation);

    private sealed class SidebarBoundary : Component<SidebarBoundaryProps>
    {
        public override Element Render()
        {
            var (overflow, setOverflow) = UseState(false);
            var previous = UseRef(false);
            UseEffect(() =>
            {
                var navigation = Props.Navigation();
                if (navigation is null) return () => { };
                ScrollViewer? scroller = null;
                long? extentChanged = null;
                void Measure()
                {
                    var next = scroller?.ScrollableHeight > 0.5;
                    if (previous.Current == next) return;
                    previous.Current = next;
                    setOverflow(next);
                }
                void ViewChanged(object? sender, ScrollViewerViewChangedEventArgs args) => Measure();
                void SizeChanged(object sender, SizeChangedEventArgs args) => Measure();
                void FindScroller(object? sender, object args)
                {
                    if (FindSidebarScroller(navigation) is not { } found) return;
                    scroller = found;
                    navigation.LayoutUpdated -= FindScroller;
                    scroller.ViewChanged += ViewChanged;
                    scroller.SizeChanged += SizeChanged;
                    extentChanged = scroller.RegisterPropertyChangedCallback(Microsoft.UI.Xaml.Controls.ScrollViewer.ScrollableHeightProperty, (_, _) => Measure());
                    Measure();
                }
                navigation.LayoutUpdated += FindScroller;
                FindScroller(null, EventArgs.Empty);
                return () =>
                {
                    navigation.LayoutUpdated -= FindScroller;
                    if (scroller is null) return;
                    scroller.ViewChanged -= ViewChanged;
                    scroller.SizeChanged -= SizeChanged;
                    if (extentChanged is { } token) scroller.UnregisterPropertyChangedCallback(Microsoft.UI.Xaml.Controls.ScrollViewer.ScrollableHeightProperty, token);
                };
            }, []);

            // PaneFooter is between the scrolling menu and native fixed footer
            // items. This decoration never receives focus or pointer input.
            var fade = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0), EndPoint = new Point(0, 1),
                GradientStops =
                {
                    new GradientStop { Offset = 0, Color = Colors.Transparent },
                    new GradientStop { Offset = 1, Color = Windows.UI.Color.FromArgb(24, 0, 0, 0) },
                },
            };
            return VStack(0,
                overflow ? Border(null).Height(12).Background(fade) : null,
                overflow ? Border(null).Height(1).Background(Theme.Ref("DividerStrokeColorDefaultBrush")).Margin(8, 0) : null)
                .Height(overflow ? 20 : 8).IsHitTestVisible(false).AccessibilityHidden();
        }

        private static ScrollViewer? FindSidebarScroller(DependencyObject root)
        {
            if (root is ScrollViewer { Name: "MenuItemsScrollViewer" } scroller) return scroller;
            for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
                if (FindSidebarScroller(VisualTreeHelper.GetChild(root, index)) is { } found) return found;
            return null;
        }
    }
}
