using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal static class FileDropZone
{
    private const double RestingOutlineOpacity = 0.55;
    private const double HoverOutlineOpacity = 0.85;
    private const double ActiveWashOpacity = 0.08;

    private sealed class State
    {
        public Func<bool> CanDrop = static () => false;
        public Func<string> Caption = static () => "";
        public Action<string[]> OnDrop = static _ => { };
        public Action? OnClick;
        public Rectangle? DashedOutline;
        public Rectangle? AccentOutline;
        public Border? HoverLayer;
        public Border? AccentWash;
        public Brush? OriginalBorder;
        public Thickness OriginalThickness;
        public bool Highlighted;
        public bool Hovered;
    }

    private static readonly ConditionalWeakTable<UIElement, State> Attached = new();

    public static string FileIconFor(string? fileName)
    {
        var ext = System.IO.Path.GetExtension(fileName ?? "");
        if (string.IsNullOrEmpty(ext)) return AppIcons.Attach;
        return ext.ToLowerInvariant() switch
        {
            ".png" or ".jpg" or ".jpeg" or ".gif" or ".webp" or ".bmp" or ".svg" or ".ico" or ".heic" => AppIcons.Camera,
            ".zip" or ".7z" or ".rar" or ".tar" or ".gz" or ".tgz" or ".xz" => AppIcons.Archive,
            ".pem" or ".pub" or ".key" or ".ppk" or ".p12" or ".pfx" or ".cer" or ".crt" or ".kdbx" => AppIcons.Key,
            ".txt" or ".md" or ".pdf" or ".doc" or ".docx" or ".csv" or ".json" or ".xml" or ".yaml" or ".yml"
                or ".log" or ".ini" or ".conf" or ".env" or ".rtf" => AppIcons.DocumentText,
            _ => AppIcons.Attach,
        };
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        double value = bytes;
        string[] units = ["KB", "MB", "GB"];
        var index = -1;
        while (value >= 1024 && index < units.Length - 1)
        {
            value /= 1024;
            index++;
        }
        return value >= 100 ? $"{value:0} {units[index]}" : $"{value:0.#} {units[index]}";
    }

    public static Element FileIconBadge(string? fileName, double boxSize = 34, double iconSize = 16) =>
        Border(Glyph(FileIconFor(fileName), iconSize).Foreground(Theme.SecondaryText))
            .Width(boxSize).Height(boxSize).CornerRadius(6)
            .Background(Theme.Ref("SubtleFillColorSecondaryBrush"))
            .VAlign(VerticalAlignment.Center);

    public static Element Surface(
        Element content,
        Func<bool> canDrop,
        Func<string> caption,
        Action<string[]> onDrop,
        Action? onClick = null)
    {
        return Grid(columns: [GridSize.Star()], rows: [GridSize.Auto],
                Border(null).CornerRadius(Radius)
                    .Background(Theme.Ref("CardBackgroundFillColorSecondaryBrush"))
                    .IsHitTestVisible(false).Grid(row: 0, column: 0),
                Border(null).CornerRadius(Radius)
                    .Background(Theme.Ref("SubtleFillColorSecondaryBrush"))
                    .Opacity(0).IsHitTestVisible(false).Grid(row: 0, column: 0),
                Border(null).CornerRadius(Radius)
                    .Background(Theme.Ref("AccentFillColorDefaultBrush"))
                    .Opacity(0).IsHitTestVisible(false).Grid(row: 0, column: 0),
                new XamlHostElement(static () => CreateDashedOutline())
                    .IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0),
                new XamlHostElement(static () => CreateAccentOutline())
                    .IsHitTestVisible(false).AccessibilityHidden().Grid(row: 0, column: 0),
                content.Grid(row: 0, column: 0))
            .Background(Theme.Ref("SubtleFillColorTransparentBrush"))
            .Set(grid => AttachSurface(grid, canDrop, caption, onDrop, onClick));
    }

    public static Element HeroContent(
        string title,
        string? subtitle,
        Element actionButton,
        string iconGlyph = AppIcons.Upload)
    {
        return VStack(10,
                Border(Glyph(iconGlyph, 20).Foreground(Theme.SecondaryText))
                    .Width(44).Height(44).CornerRadius(22)
                    .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                    .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"))
                    .HAlign(HorizontalAlignment.Center),
                VStack(3,
                    BodyStrong(title).TextWrapping()
                        .Set(tb => tb.TextAlignment = TextAlignment.Center)
                        .HAlign(HorizontalAlignment.Center),
                    string.IsNullOrWhiteSpace(subtitle) ? null
                        : Caption(subtitle).Foreground(Theme.SecondaryText).TextWrapping()
                            .Set(tb => tb.TextAlignment = TextAlignment.Center)
                            .HAlign(HorizontalAlignment.Center)),
                Border(actionButton).HAlign(HorizontalAlignment.Center).Margin(0, 2, 0, 0))
            .HAlign(HorizontalAlignment.Stretch)
            .Padding(20, 22);
    }

    public static Element CompactContent(
        string title,
        string? subtitle,
        Element actionButton,
        string iconGlyph = AppIcons.Upload)
    {
        return Grid(columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Border(Glyph(iconGlyph, 16).Foreground(Theme.SecondaryText))
                    .Width(34).Height(34).CornerRadius(6)
                    .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                    .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                VStack(1,
                    BodyStrong(title).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(title),
                    string.IsNullOrWhiteSpace(subtitle) ? null
                        : Caption(subtitle).Foreground(Theme.SecondaryText)
                            .TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(subtitle))
                    .VAlign(VerticalAlignment.Center).Margin(12, 0, 12, 0).Grid(row: 0, column: 1),
                actionButton.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2))
            .Padding(12, 10);
    }

    private static Rectangle CreateDashedOutline() => (Rectangle)XamlReader.Load("""
        <Rectangle xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                   RadiusX="8" RadiusY="8"
                   Stroke="{ThemeResource ControlStrongStrokeColorDefaultBrush}"
                   StrokeThickness="1.25"
                   StrokeDashArray="4,3"
                   Opacity="0.55"
                   IsHitTestVisible="False"
                   HorizontalAlignment="Stretch"
                   VerticalAlignment="Stretch" />
        """);

    private static Rectangle CreateAccentOutline() => (Rectangle)XamlReader.Load("""
        <Rectangle xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                   RadiusX="8" RadiusY="8"
                   Stroke="{ThemeResource AccentFillColorDefaultBrush}"
                   StrokeThickness="2"
                   Opacity="0"
                   IsHitTestVisible="False"
                   HorizontalAlignment="Stretch"
                   VerticalAlignment="Stretch" />
        """);

    private static void AttachSurface(Grid grid, Func<bool> canDrop, Func<string> caption, Action<string[]> onDrop, Action? onClick)
    {
        var state = Attached.GetValue(grid, static target =>
        {
            var created = new State();
            if (target is Grid host)
            {
                if (host.Children.Count > 1 && host.Children[1] is Border hover) created.HoverLayer = hover;
                if (host.Children.Count > 2 && host.Children[2] is Border wash) created.AccentWash = wash;
                if (host.Children.Count > 3 && host.Children[3] is Rectangle dashed) created.DashedOutline = dashed;
                if (host.Children.Count > 4 && host.Children[4] is Rectangle accent) created.AccentOutline = accent;
                host.PointerEntered += OnPointerEntered;
                host.PointerExited += OnPointerExited;
                host.Tapped += OnTapped;
            }
            target.AllowDrop = true;
            target.DragOver += OnDragOver;
            target.DragLeave += OnDragLeave;
            target.Drop += OnDrop;
            return created;
        });
        state.CanDrop = canDrop;
        state.Caption = caption;
        state.OnDrop = onDrop;
        state.OnClick = onClick;
        UpdateVisualState(state);
    }

    public static void Attach(UIElement element, Func<bool> canDrop, Func<string> caption, Action<string[]> onDrop)
    {
        var state = Attached.GetValue(element, static target =>
        {
            var created = new State();
            target.AllowDrop = true;
            target.DragOver += OnDragOver;
            target.DragLeave += OnDragLeave;
            target.Drop += OnDrop;
            return created;
        });
        state.CanDrop = canDrop;
        state.Caption = caption;
        state.OnDrop = onDrop;
    }

    private static void OnPointerEntered(object sender, PointerRoutedEventArgs e)
    {
        if (sender is not UIElement element || !Attached.TryGetValue(element, out var state)) return;
        state.Hovered = true;
        UpdateVisualState(state);
    }

    private static void OnPointerExited(object sender, PointerRoutedEventArgs e)
    {
        if (sender is not UIElement element || !Attached.TryGetValue(element, out var state)) return;
        state.Hovered = false;
        UpdateVisualState(state);
    }

    private static void OnTapped(object sender, TappedRoutedEventArgs e)
    {
        if (sender is not DependencyObject host || sender is not UIElement element
            || !Attached.TryGetValue(element, out var state) || state.OnClick is null || !state.CanDrop())
            return;
        if (IsInsideButton(e.OriginalSource as DependencyObject, host)) return;
        e.Handled = true;
        state.OnClick();
    }

    private static bool IsInsideButton(DependencyObject? source, DependencyObject stopAt)
    {
        var current = source;
        while (current is not null && !ReferenceEquals(current, stopAt))
        {
            if (current is ButtonBase) return true;
            current = VisualTreeHelper.GetParent(current);
        }
        return false;
    }

    private static void OnDragOver(object sender, DragEventArgs e)
    {
        if (sender is not UIElement element || !Attached.TryGetValue(element, out var state)) return;
        if (!state.CanDrop() || !e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.None;
            SetHighlight(element, state, active: false);
            return;
        }
        e.AcceptedOperation = DataPackageOperation.Copy;
        e.DragUIOverride.Caption = state.Caption();
        e.DragUIOverride.IsCaptionVisible = true;
        e.DragUIOverride.IsGlyphVisible = true;
        e.DragUIOverride.IsContentVisible = false;
        e.Handled = true;
        SetHighlight(element, state, active: true);
    }

    private static void OnDragLeave(object sender, DragEventArgs e)
    {
        if (sender is UIElement element && Attached.TryGetValue(element, out var state))
            SetHighlight(element, state, active: false);
    }

    private static void OnDrop(object sender, DragEventArgs e)
    {
        if (sender is not UIElement element || !Attached.TryGetValue(element, out var state)) return;
        SetHighlight(element, state, active: false);
        if (!state.CanDrop() || !e.DataView.Contains(StandardDataFormats.StorageItems)) return;

        e.Handled = true;
        var deferral = e.GetDeferral();
        CrashGuard.Run("FileDropZone.Drop", async () =>
        {
            try
            {
                var items = await e.DataView.GetStorageItemsAsync();
                var paths = items.OfType<StorageFile>()
                    .Select(file => file.Path)
                    .Where(path => !string.IsNullOrWhiteSpace(path))
                    .ToArray();
                if (paths.Length > 0 && state.CanDrop())
                    state.OnDrop(paths);
            }
            catch (Exception error) when (error is COMException or UnauthorizedAccessException or IOException) { }
            finally
            {
                deferral.Complete();
            }
        });
    }

    private static void SetHighlight(UIElement element, State state, bool active)
    {
        if (state.Highlighted == active) return;
        state.Highlighted = active;
        if (state.DashedOutline is not null)
        {
            UpdateVisualState(state);
            return;
        }
        if (element is not Border border) return;
        if (active)
        {
            state.OriginalBorder = border.BorderBrush;
            state.OriginalThickness = border.BorderThickness;
            if (Application.Current.Resources.TryGetValue("AccentFillColorDefaultBrush", out var brush) && brush is Brush accent)
                border.BorderBrush = accent;
            border.BorderThickness = new Thickness(2);
        }
        else
        {
            border.BorderBrush = state.OriginalBorder;
            border.BorderThickness = state.OriginalThickness;
        }
    }

    private static void UpdateVisualState(State state)
    {
        var active = state.Highlighted;
        var interactive = state.CanDrop();
        var hovered = !active && state.Hovered && interactive;

        if (state.DashedOutline is { } dashed)
            dashed.Opacity = active ? 0.0 : hovered ? HoverOutlineOpacity : interactive ? RestingOutlineOpacity : 0.25;
        if (state.AccentOutline is { } accent)
            accent.Opacity = active ? 1.0 : 0.0;
        if (state.HoverLayer is { } hoverLayer)
            hoverLayer.Opacity = hovered ? 1.0 : 0.0;
        if (state.AccentWash is { } wash)
            wash.Opacity = active ? ActiveWashOpacity : 0.0;
    }
}
