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

    private Grid? _grid;
    private readonly Thumb _thumb = new() { Template = GripTemplate.Value, IsTabStop = true, UseSystemFocusVisuals = true };
    private double? _preferred;
    private double? _dragWidth;
    private double? _dragStartWidth;
    private Action<double>? _save;

    public VaultPaneSplitter()
    {
        ProtectedCursor = InputSystemCursor.Create(InputSystemCursorShape.SizeWestEast);
        Content = _thumb;
        Loaded += (_, _) =>
        {
            if (_grid is not null) return;
            for (DependencyObject? parent = VisualTreeHelper.GetParent(this); parent is not null; parent = VisualTreeHelper.GetParent(parent))
            {
                if (parent is not Grid { ColumnDefinitions.Count: 3 } grid) continue;
                _grid = grid;
                grid.SizeChanged += OnGridSizeChanged;
                Apply();
                break;
            }
        };
        Unloaded += (_, _) =>
        {
            if (_grid is { } grid) grid.SizeChanged -= OnGridSizeChanged;
            _grid = null;
            _dragWidth = null;
            _dragStartWidth = null;
        };
        _thumb.DragStarted += (_, _) => _dragStartWidth = _dragWidth = Track?.ActualWidth;
        _thumb.DragDelta += (_, args) =>
        {
            if (_dragWidth is not { } width) return;
            _dragWidth = Clamp(width - args.HorizontalChange);
            Apply();
        };
        _thumb.DragCompleted += (_, args) =>
        {
            if (_dragWidth is not { } width) return;
            var changed = _dragStartWidth is { } initial && Math.Abs(initial - width) >= 1;
            _dragWidth = null;
            _dragStartWidth = null;
            if (!args.Canceled && changed) Save(width);
            Apply();
        };
        _thumb.KeyDown += (_, args) =>
        {
            if (Track is not { } track || args.Key is not (VirtualKey.Left or VirtualKey.Right)) return;
            Save(Clamp(track.ActualWidth + (args.Key == VirtualKey.Left ? 16 : -16)));
            Apply();
            args.Handled = true;
        };
    }

    internal void Configure(double? preferred, Action<double> save, string label)
    {
        _preferred = preferred;
        _save = save;
        AutomationProperties.SetName(_thumb, label);
        ToolTipService.SetToolTip(_thumb, label);
        Apply();
    }

    private ColumnDefinition? Track => _grid?.ColumnDefinitions is { Count: 3 } columns ? columns[2] : null;

    private bool _applyQueued;

    private void OnGridSizeChanged(object sender, SizeChangedEventArgs args)
    {
        if (_applyQueued || _grid is null) return;
        _applyQueued = true;
        DispatcherQueue.TryEnqueue(() =>
        {
            _applyQueued = false;
            if (_grid is not null) Apply();
        });
    }

    private void Apply()
    {
        if (Track is not { } track || _grid!.ActualWidth <= 0) return;
        var width = Clamp(_dragWidth ?? _preferred ?? (_grid.ActualWidth - Gutter) / 2.18);
        if (!track.Width.IsAbsolute || Math.Abs(track.Width.Value - width) > 0.5)
            track.Width = new GridLength(width);
    }

    private double Clamp(double width)
    {
        var max = Math.Max(0, (_grid?.ActualWidth ?? 0) - Gutter - MinimumList);
        return Math.Clamp(width, Math.Min(MinimumPane, max), max);
    }

    private void Save(double width)
    {
        if (width <= 0) return;
        _preferred = Math.Round(width);
        _save?.Invoke(_preferred.Value);
    }

}
