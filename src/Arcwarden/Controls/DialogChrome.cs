using System.Runtime.CompilerServices;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.System;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal static class DialogChrome
{
    private const string CloseGlyph = AppIcons.Dismiss;
    private const double HeaderSpacing = 12;
    private const double DialogOuterChromeWidth = 80;
    private const double DialogMinContentWidth = 220;
    private const double DialogMaxContentWidth = 500;
    internal static double WorkspaceZoom { get; set; } = 1.0;

    private sealed class LayoutState
    {
        public double? PreferredWidth;
        public double MaxContentWidth = DialogMaxContentWidth;
        public XamlRoot? TrackedRoot;
        public TypedEventHandler<XamlRoot, XamlRootChangedEventArgs>? RootChangedHandler;
    }

    private static readonly ConditionalWeakTable<ContentDialog, LayoutState> LayoutStates = new();

    internal static ContentDialogElement Create(UiText text, string title, Element content, ElementTheme theme,
        string primaryButton = "", Action<ContentDialog>? configure = null, Func<bool>? canShow = null,
        double? preferredWidth = null, double? maxWidth = null)
    {
        ContentDialog? native = null;
        var header = Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            Subtitle(title).TextWrapping().Margin(0, 0, HeaderSpacing, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
            ActionGlyph(text.Get("Common.Close"), CloseGlyph, () => native?.Hide()).Grid(row: 0, column: 1));
        return (ContentDialog("", VStack(HeaderSpacing, header, content), primaryButton) with { IsOpen = true })
            .Set((ContentDialog dialog) =>
            {
                native = dialog;
                dialog.Title = null;
                dialog.RequestedTheme = theme;
                AutomationProperties.SetName(dialog, title);
                AttachLayout(dialog, preferredWidth, maxWidth);
                configure?.Invoke(dialog);
            }).Opened(() =>
            {
                if (canShow?.Invoke() != false || native is null)
                {
                    if (native is not null) ApplyLayout(native);
                    return;
                }
                native.Content = null;
                native.Hide();
            }).OnKeyDown(CloseDialogWithEscape);
    }

    internal static void SetContent(ContentDialog dialog, UiText text, string title, FrameworkElement content,
        double? preferredWidth = null)
    {
        AutomationProperties.SetName(dialog, title);
        var header = new Grid { ColumnSpacing = HeaderSpacing };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var heading = new TextBlock { Text = title, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
        if (Application.Current.Resources.TryGetValue("SubtitleTextBlockStyle", out var headingResource) && headingResource is Style headingStyle)
            heading.Style = headingStyle;
        var close = new Button
        {
            Content = WindowsIcons.Create(CloseGlyph), Width = ActionGlyphSize, Height = ActionGlyphSize,
            CornerRadius = new CornerRadius(Radius), Padding = new Thickness(4),
        };
        if (Application.Current.Resources.TryGetValue("SubtleButtonStyle", out var buttonResource) && buttonResource is Style buttonStyle)
            close.Style = buttonStyle;
        var label = text.Get("Common.Close");
        AutomationProperties.SetName(close, label);
        ToolTipService.SetToolTip(close, label);
        close.Click += (_, _) => dialog.Hide();
        Microsoft.UI.Xaml.Controls.Grid.SetColumn(close, 1);
        header.Children.Add(heading);
        header.Children.Add(close);
        var body = new StackPanel { Spacing = HeaderSpacing };
        body.Children.Add(header);
        body.Children.Add(content);
        dialog.Content = body;
        dialog.KeyDown += CloseDialogWithEscape;
        AttachLayout(dialog, preferredWidth);
        dialog.Opened += (_, _) => ApplyLayout(dialog);
    }

    private static void AttachLayout(ContentDialog dialog, double? preferredWidth, double? maxWidth = null)
    {
        var maxContent = maxWidth is { } m and > DialogMinContentWidth ? m : DialogMaxContentWidth;
        if (!LayoutStates.TryGetValue(dialog, out var state))
        {
            state = new LayoutState { PreferredWidth = preferredWidth, MaxContentWidth = maxContent };
            LayoutStates.Add(dialog, state);
            dialog.Loaded += (sender, _) =>
            {
                if (sender is ContentDialog d) ApplyLayout(d);
            };
            dialog.SizeChanged += (sender, _) =>
            {
                if (sender is ContentDialog d) ApplyLayout(d);
            };
            dialog.Closed += (sender, _) =>
            {
                if (sender is ContentDialog d) DetachRoot(d);
            };
            dialog.Unloaded += (sender, _) =>
            {
                if (sender is ContentDialog d) DetachRoot(d);
            };
        }
        else
        {
            state.PreferredWidth = preferredWidth;
            state.MaxContentWidth = maxContent;
        }
        ApplyLayout(dialog);
    }

    private static void DetachRoot(ContentDialog dialog)
    {
        if (!LayoutStates.TryGetValue(dialog, out var state) || state.TrackedRoot is null) return;
        if (state.RootChangedHandler is { } handler)
        {
            try { state.TrackedRoot.Changed -= handler; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            state.RootChangedHandler = null;
        }
        state.TrackedRoot = null;
    }

    private static void EnsureRootTracking(ContentDialog dialog, LayoutState state)
    {
        var root = dialog.XamlRoot;
        if (root is null || ReferenceEquals(state.TrackedRoot, root)) return;
        DetachRoot(dialog);
        state.TrackedRoot = root;
        var weak = new WeakReference<ContentDialog>(dialog);
        TypedEventHandler<XamlRoot, XamlRootChangedEventArgs>? handler = null;
        handler = (sender, _) =>
        {
            if (weak.TryGetTarget(out var target) && LayoutStates.TryGetValue(target, out var s)
                && ReferenceEquals(s.TrackedRoot, sender))
            {
                ApplyLayout(target);
            }
            else if (handler is not null)
            {
                try { sender.Changed -= handler; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or System.Runtime.InteropServices.COMException) { }
            }
        };
        state.RootChangedHandler = handler;
        root.Changed += handler;
    }

    private static void ApplyLayout(ContentDialog dialog)
    {
        if (LayoutStates.TryGetValue(dialog, out var state))
        {
            EnsureRootTracking(dialog, state);
            ApplyResponsiveWidth(dialog, state.PreferredWidth, state.MaxContentWidth);
        }
        ApplyZoom(dialog);
    }

    private static void ApplyResponsiveWidth(ContentDialog dialog, double? preferredWidth, double maxContentWidth)
    {
        if (dialog.Content is not FrameworkElement body) return;
        // Require a live XamlRoot width; falling back to dialog.ActualWidth creates a shrinking feedback loop.
        if (dialog.XamlRoot is not { Size.Width: > 0 and var rootWidth }) return;

        // ContentDialog has 24px horizontal padding per side (48px) plus viewport margin (~16px per side).
        var effectiveMax = Math.Min(maxContentWidth, Math.Max(DialogMinContentWidth, Math.Floor(rootWidth - DialogOuterChromeWidth)));
        if (double.IsNaN(body.MaxWidth) || Math.Abs(body.MaxWidth - effectiveMax) > 0.5)
            body.MaxWidth = effectiveMax;
        if (preferredWidth is { } desired)
        {
            var effectiveMin = Math.Min(desired, effectiveMax);
            if (Math.Abs(body.MinWidth - effectiveMin) > 0.5)
                body.MinWidth = effectiveMin;
        }
    }

    internal static void ApplyZoom(ContentDialog dialog)
    {
        var requested = WorkspaceZoom;
        if (Math.Abs(requested - 1.0) <= 0.001)
        {
            if (dialog.RenderTransform is ScaleTransform existing && (Math.Abs(existing.ScaleX - 1.0) > 0.002 || Math.Abs(existing.ScaleY - 1.0) > 0.002))
                existing.ScaleX = existing.ScaleY = 1.0;
            return;
        }

        var effective = requested;
        if (dialog.XamlRoot is { Size: { Width: > 0, Height: > 0 } root }
            && dialog.ActualWidth > 0 && dialog.ActualHeight > 0)
        {
            var maxScaleX = Math.Max(0.75, (root.Width - 24) / dialog.ActualWidth);
            var maxScaleY = Math.Max(0.75, (root.Height - 24) / dialog.ActualHeight);
            effective = Math.Min(requested, Math.Min(maxScaleX, maxScaleY));
        }

        dialog.RenderTransformOrigin = new Point(0.5, 0.5);
        if (dialog.RenderTransform is not ScaleTransform scale)
            dialog.RenderTransform = scale = new ScaleTransform();
        if (Math.Abs(scale.ScaleX - effective) > 0.002 || Math.Abs(scale.ScaleY - effective) > 0.002)
            scale.ScaleX = scale.ScaleY = effective;
    }

    private static void CloseDialogWithEscape(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key != VirtualKey.Escape || args.Handled || sender is not ContentDialog dialog) return;
        args.Handled = true;
        dialog.Hide();
    }
}
