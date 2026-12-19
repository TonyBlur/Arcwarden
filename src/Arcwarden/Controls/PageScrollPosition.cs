using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Arcwarden;

// Page navigation replaces the WinUI tree. Keep just the offset for the next visit.
internal sealed class PageScrollPosition
{
    private static readonly ConditionalWeakTable<FrameworkElement, Binding> Bindings = new();
    private double? _offset;

    internal void Attach(FrameworkElement host, bool ready = true) =>
        Bindings.GetValue(host, static control => new Binding(control)).Update(this, ready);

    private sealed class Binding
    {
        private readonly FrameworkElement _host;
        private PageScrollPosition? _position;
        private ScrollView? _scrollView;
        private ScrollViewer? _scrollViewer;
        private bool _ready;
        private bool _waitingForLayout;
        private int _restoreId = -1;
        private double? _legacyRestoreOffset;

        internal Binding(FrameworkElement host)
        {
            _host = host;
            host.Loaded += (_, _) => WaitForLayout();
            host.Unloaded += (_, _) => Detach();
        }

        internal void Update(PageScrollPosition position, bool ready)
        {
            if (ReferenceEquals(_position, position) && _ready == ready) return;

            Detach();
            _position = position;
            _ready = ready;
            WaitForLayout();
        }

        private void WaitForLayout()
        {
            if (!_ready || !_host.IsLoaded || _waitingForLayout) return;

            _host.LayoutUpdated += Restore;
            _waitingForLayout = true;
            _host.InvalidateMeasure();
        }

        private void Restore(object? sender, object args)
        {
            if (!_host.IsLoaded || _host.ActualHeight <= 0 || _position is not { } position) return;

            var modern = _host as ScrollView;
            var legacy = _host as ScrollViewer ?? (_host as Border)?.Child as ScrollViewer;
            if (modern is null && legacy is null) return;
            if ((modern?.ViewportHeight ?? legacy!.ViewportHeight) <= 0) return;

            // Vault rows have native flyouts and image sources. Cache just half
            // a viewport around the visible list instead of two full viewports.
            if (legacy?.Content is ItemsRepeater repeater) repeater.VerticalCacheLength = 0.5;

            StopWaiting();
            _scrollView = modern;
            _scrollViewer = legacy;
            if (modern is not null)
            {
                var target = Math.Min(position._offset ?? modern.VerticalOffset, modern.ScrollableHeight);
                if (Math.Abs(modern.VerticalOffset - target) > 0.5)
                    _restoreId = modern.ScrollTo(modern.HorizontalOffset, target,
                        new ScrollingScrollOptions(ScrollingAnimationMode.Disabled, ScrollingSnapPointsMode.Ignore));
                modern.ViewChanged += ModernViewChanged;
                modern.ScrollCompleted += RestoreCompleted;
            }
            else
            {
                legacy!.ViewChanged += LegacyViewChanged;
                if (position._offset is { } offset)
                {
                    var target = Math.Min(offset, legacy.ScrollableHeight);
                    if (Math.Abs(legacy.VerticalOffset - target) > 0.5)
                    {
                        _legacyRestoreOffset = offset;
                        legacy.LayoutUpdated += FinishLegacyRestore;
                        if (!legacy.ChangeView(null, target, null, disableAnimation: true))
                            FinishLegacyRestore(legacy, EventArgs.Empty);
                    }
                }
            }
        }

        private void ModernViewChanged(ScrollView sender, object args)
        {
            if (_restoreId < 0) Capture(sender.VerticalOffset);
        }

        private void RestoreCompleted(ScrollView sender, ScrollingScrollCompletedEventArgs args)
        {
            if (args.CorrelationId != _restoreId) return;

            _restoreId = -1;
            Capture(sender.VerticalOffset);
        }

        private void LegacyViewChanged(object? sender, ScrollViewerViewChangedEventArgs args)
        {
            if (_legacyRestoreOffset is null && sender is ScrollViewer viewer) Capture(viewer.VerticalOffset);
        }

        private void FinishLegacyRestore(object? sender, object args)
        {
            if (_scrollViewer is not { } viewer || _legacyRestoreOffset is not { } offset) return;

            viewer.LayoutUpdated -= FinishLegacyRestore;
            _legacyRestoreOffset = null;
            // ItemsRepeater may revise the estimated extent when it realizes rows at the saved offset.
            var target = Math.Min(offset, viewer.ScrollableHeight);
            if (Math.Abs(viewer.VerticalOffset - target) > 0.5)
                viewer.ChangeView(null, target, null, disableAnimation: true);
            Capture(viewer.VerticalOffset);
        }

        private void Capture(double offset)
        {
            // Unmounting an ItemsRepeater can report zero before the host's Unloaded event.
            if (_host.IsLoaded && _host.ActualHeight > 0 && _position is { } position
                && (_scrollView?.ScrollableHeight ?? _scrollViewer?.ScrollableHeight) > 0.5
                && double.IsFinite(offset) && offset >= 0)
                position._offset = offset;
        }

        private void StopWaiting()
        {
            if (!_waitingForLayout) return;

            _host.LayoutUpdated -= Restore;
            _waitingForLayout = false;
        }

        private void Detach()
        {
            StopWaiting();
            if (_scrollView is { } modern)
            {
                modern.ViewChanged -= ModernViewChanged;
                modern.ScrollCompleted -= RestoreCompleted;
            }
            if (_scrollViewer is { } legacy)
            {
                legacy.ViewChanged -= LegacyViewChanged;
                legacy.LayoutUpdated -= FinishLegacyRestore;
            }
            _legacyRestoreOffset = null;
            _scrollView = null;
            _scrollViewer = null;
            _restoreId = -1;
        }
    }
}
