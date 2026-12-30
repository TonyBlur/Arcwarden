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
    internal static double WorkspaceZoom { get; set; } = 1.0;

    internal static ContentDialogElement Create(UiText text, string title, Element content, ElementTheme theme,
        string primaryButton = "", Action<ContentDialog>? configure = null, Func<bool>? canShow = null)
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
                AttachZoom(dialog);
                configure?.Invoke(dialog);
            }).Opened(() =>
            {
                if (canShow?.Invoke() != false || native is null)
                {
                    if (native is not null) ApplyZoom(native);
                    return;
                }
                native.Content = null;
                native.Hide();
            }).OnKeyDown(CloseDialogWithEscape);
    }

    internal static void SetContent(ContentDialog dialog, UiText text, string title, FrameworkElement content)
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
        AttachZoom(dialog);
        dialog.Opened += (_, _) => ApplyZoom(dialog);
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ContentDialog, object> ZoomListeners = new();

    private static void AttachZoom(ContentDialog dialog)
    {
        if (!ZoomListeners.TryGetValue(dialog, out _))
        {
            ZoomListeners.Add(dialog, new object());
            dialog.SizeChanged += (sender, _) =>
            {
                if (sender is ContentDialog d) ApplyZoom(d);
            };
        }
        ApplyZoom(dialog);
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
