using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Windows.System;

namespace Arcwarden;

internal sealed partial class VaultPaneSplitter : UserControl
{
    internal const double Gutter = 16;
    private const double MinimumList = 280;
    private const double MinimumPane = 300;
    internal const double MinimumWorkspaceWidth = MinimumList + Gutter + MinimumPane;
    private static readonly Lazy<ControlTemplate> GripTemplate = new(() => (ControlTemplate)XamlReader.Load("""
        <ControlTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Thumb">
            <Grid Background="Transparent">
                <Border Width="3" Height="36" CornerRadius="1.5" VerticalAlignment="Center"
                        HorizontalAlignment="Center" Background="{ThemeResource ControlStrongFillColorDefaultBrush}" />
            </Grid>
        </ControlTemplate>
        """));

    [ThreadStatic]
    private static InputSystemCursor? _sharedResizeCursor;
    private Grid? _grid;
    private readonly Thumb _thumb = new()
    {
        Template = GripTemplate.Value,
        IsTabStop = true,
        UseSystemFocusVisuals = true,
        ManipulationMode = Microsoft.UI.Xaml.Input.ManipulationModes.TranslateX,
    };
    private double? _preferred;
    private double? _dragWidth;
    private double? _dragStartWidth;
    private Action<double?>? _onDragging;
    private Action<double>? _save;

    internal static double ComputeWidth(double workspaceWidth, double? preferred)
    {
        if (workspaceWidth <= 0) return preferred ?? MinimumPane;
        var max = Math.Max(0, workspaceWidth - Gutter - MinimumList);
        var desired = preferred ?? (workspaceWidth - Gutter) / 2.18;
        return Math.Round(Math.Clamp(desired, Math.Min(MinimumPane, max), max));
    }

    public VaultPaneSplitter()
    {
        ProtectedCursor = _sharedResizeCursor ??= InputSystemCursor.Create(InputSystemCursorShape.SizeWestEast);
        Content = _thumb;
        Loaded += (_, _) =>
        {
            if (_grid is not null) return;
            for (DependencyObject? parent = VisualTreeHelper.GetParent(this); parent is not null; parent = VisualTreeHelper.GetParent(parent))
            {
                if (parent is not Grid { ColumnDefinitions.Count: 3 } grid) continue;
                _grid = grid;
                break;
            }
        };
        Unloaded += (_, _) =>
        {
            _grid = null;
            _dragWidth = null;
            _dragStartWidth = null;
            _onDragging?.Invoke(null);
        };
        _thumb.DragStarted += (_, _) => _dragStartWidth = _dragWidth = Pane?.ActualWidth;
        _thumb.DragDelta += (_, args) =>
        {
            if (_dragWidth is not { } width) return;
            var clamped = Clamp(width - args.HorizontalChange);
            _dragWidth = clamped;
            if (Pane is { } pane) pane.Width = clamped;
            _onDragging?.Invoke(clamped);
        };
        _thumb.DragCompleted += (_, args) =>
        {
            if (_dragWidth is not { } width) return;
            var changed = _dragStartWidth is { } initial && Math.Abs(initial - width) >= 1;
            var startWidth = _dragStartWidth;
            _dragWidth = null;
            _dragStartWidth = null;
            if (args.Canceled && startWidth is { } restore && Pane is { } pane) pane.Width = restore;
            _onDragging?.Invoke(null);
            if (!args.Canceled && changed) Save(width);
        };
        _thumb.KeyDown += (_, args) =>
        {
            if (Pane is not { } pane || args.Key is not (VirtualKey.Left or VirtualKey.Right)) return;
            var next = Clamp(pane.ActualWidth + (args.Key == VirtualKey.Left ? 16 : -16));
            Save(next);
            args.Handled = true;
        };
    }

    internal void Configure(double? preferred, Action<double?> onDragging, Action<double> save, string label)
    {
        _preferred = preferred;
        _onDragging = onDragging;
        _save = save;
        AutomationProperties.SetName(_thumb, label);
        ToolTipService.SetToolTip(_thumb, label);
    }

    private FrameworkElement? Pane
    {
        get
        {
            if (_grid is null) return null;
            foreach (var child in _grid.Children)
                if (child is FrameworkElement element && Grid.GetColumn(element) == 2)
                    return element;
            return null;
        }
    }

    private double Clamp(double width)
    {
        var max = Math.Max(0, (_grid?.ActualWidth ?? 0) - Gutter - MinimumList);
        return Math.Round(Math.Clamp(width, Math.Min(MinimumPane, max), max));
    }

    private void Save(double width)
    {
        if (width <= 0) return;
        _preferred = Math.Round(width);
        _save?.Invoke(_preferred.Value);
    }

}
