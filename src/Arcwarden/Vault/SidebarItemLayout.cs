using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Arcwarden;

internal sealed class SidebarItemLayout
{
    private const double NativeIndent = 31;
    private const double Indent = 12;
    private const double MaxIndent = 72;
    private static readonly ConditionalWeakTable<NavigationViewItem, SidebarItemLayout> Bindings = new();

    private readonly NavigationViewItem _item;
    private FrameworkElement? _presenter;
    private long _marginToken;
    private bool _adjusting;
    private bool _waiting;

    public static void Attach(NavigationViewItem item) => Bindings.GetValue(item, static value => new(value)).Connect();

    private SidebarItemLayout(NavigationViewItem item)
    {
        _item = item;
        item.Loaded += (_, _) => Connect();
        item.Unloaded += (_, _) => Disconnect();
    }

    private void Connect()
    {
        if (!_item.IsLoaded || _presenter is not null) return;
        if (FindPresenter(_item) is { } presenter)
        {
            StopWaiting();
            _presenter = presenter;
            _marginToken = presenter.RegisterPropertyChangedCallback(FrameworkElement.MarginProperty, (_, _) => FitIndentation());
            presenter.Unloaded += PresenterUnloaded;
            FitIndentation();
        }
        else if (!_waiting)
        {
            _waiting = true;
            _item.LayoutUpdated += AfterLayout;
        }
    }

    private void AfterLayout(object? sender, object args) => Connect();

    private void PresenterUnloaded(object sender, RoutedEventArgs args)
    {
        Disconnect();
        _item.DispatcherQueue?.TryEnqueue(Connect);
    }

    private void StopWaiting()
    {
        if (!_waiting) return;
        _item.LayoutUpdated -= AfterLayout;
        _waiting = false;
    }

    private void Disconnect()
    {
        StopWaiting();
        if (_presenter is not { } presenter) return;
        presenter.Unloaded -= PresenterUnloaded;
        presenter.UnregisterPropertyChangedCallback(FrameworkElement.MarginProperty, _marginToken);
        _presenter = null;
    }

    private void FitIndentation()
    {
        if (_adjusting || _presenter is not { } presenter) return;
        var margin = presenter.Margin;
        var depth = Math.Round(margin.Left / NativeIndent);
        // WinUI overwrites the margin when a branch is reparented. Preserve zero and the other edges.
        if (depth < 1 || Math.Abs(margin.Left - depth * NativeIndent) > 0.5) return;
        _adjusting = true;
        presenter.Margin = new Thickness(Math.Min(depth * Indent, MaxIndent), margin.Top, margin.Right, margin.Bottom);
        _adjusting = false;
    }

    internal static FrameworkElement? FindPresenter(DependencyObject element) => FindPart(element, "PresenterContentRootGrid");

    internal static FrameworkElement? FindPart(DependencyObject element, string name)
    {
        if (element is FrameworkElement part && part.Name == name) return part;
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(element); index++)
        {
            var child = VisualTreeHelper.GetChild(element, index);
            if (child is not NavigationViewItem && FindPart(child, name) is { } match) return match;
        }
        return null;
    }
}
