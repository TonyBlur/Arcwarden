using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.UI.ViewManagement;

namespace Arcwarden;

internal sealed partial class FlyoutMotion
{
    private const double CloseDurationMs = 115;
    private const float CloseTravelDips = 6f;
    private const int WindowStyleIndex = -16;
    private const int ExtendedStyleIndex = -20;
    private const int PopupStyle = unchecked((int)0x80000000);
    private const int LayeredStyle = 0x00080000;
    private const uint LayeredAlpha = 0x02;
    private const uint MoveNoActivate = 0x0015; // NOSIZE, NOZORDER, NOACTIVATE
    private const uint GetOwnerWindow = 4;

    private static readonly ConditionalWeakTable<Flyout, FlyoutMotion> Attachments = new();

    private readonly Flyout _flyout;
    private FrameworkElement? _target;
    private nint _popupHwnd;
    private CompositionScopedBatch? _activeBatch;
    private DispatcherQueueTimer? _hwndTimer;
    private Action? _cancelCleanup;
    private int _generation;
    private bool _closing;
    private bool _allowClose;
    private bool _dimmed;

    public static void Attach(Flyout flyout) => _ = Attachments.GetValue(flyout, static item => new FlyoutMotion(item));

    public static void HideImmediate(Flyout flyout)
    {
        if (Attachments.TryGetValue(flyout, out var motion))
            motion.ForceHide();
        else
            flyout.Hide();
    }

    private FlyoutMotion(Flyout flyout)
    {
        _flyout = flyout;
        _flyout.Opening += OnOpening;
        _flyout.Opened += OnOpened;
        _flyout.Closing += OnClosing;
        _flyout.Closed += OnClosed;
    }

    private void ForceHide()
    {
        CancelCloseAnimations();
        _closing = false;
        _allowClose = true;
        try
        {
            _flyout.Hide();
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        finally
        {
            _allowClose = false;
            if (_target is not null) _target.IsHitTestVisible = true;
            RestorePopupAlphaIfHidden();
        }
    }

    private void OnOpening(object? sender, object args)
    {
        CancelCloseAnimations();
        _closing = false;
        _allowClose = false;
        // Always restore hit-testing (windowed closes also disable it in OnClosing without setting _dimmed).
        if (_target is not null) _target.IsHitTestVisible = true;
        // Restore neutral visual state ONLY right before opening so closing never flashes a bright frame.
        if (_dimmed)
        {
            ResetCompositionVisual(_target);
            _dimmed = false;
        }
        if (_popupHwnd != 0 && IsWindow(_popupHwnd))
            _ = SetLayeredWindowAttributes(_popupHwnd, 0, 255, LayeredAlpha);
    }

    private void OnOpened(object? sender, object args)
    {
        _target = ResolveTarget();
        if (_target is not null) _target.IsHitTestVisible = true;
        if (_dimmed)
        {
            ResetCompositionVisual(_target);
            _dimmed = false;
        }
        if (!_flyout.ShouldConstrainToRootBounds)
        {
            _popupHwnd = FindVisiblePopupWindow(_target);
            if (_popupHwnd != 0)
                _ = SetLayeredWindowAttributes(_popupHwnd, 0, 255, LayeredAlpha);
        }
        else
        {
            _popupHwnd = 0;
        }
    }

    private void OnClosing(FlyoutBase sender, FlyoutBaseClosingEventArgs args)
    {
        if (_allowClose) return;
        if (_closing)
        {
            args.Cancel = true;
            return;
        }
        if (!SystemMotion.AnimationsEnabled) return;

        var target = ResolveTarget();
        if (target is null || !target.IsLoaded || target.XamlRoot is null) return;

        args.Cancel = true;
        _closing = true;
        _target = target;
        target.IsHitTestVisible = false;

        if (!_flyout.ShouldConstrainToRootBounds)
        {
            var hwnd = _popupHwnd != 0 && IsWindowVisible(_popupHwnd) ? _popupHwnd : FindVisiblePopupWindow(target);
            if (hwnd != 0)
            {
                _popupHwnd = hwnd;
                StartWindowedClose(target, hwnd);
                return;
            }
        }

        StartCompositionClose(target);
    }

    private void OnClosed(object? sender, object args)
    {
        CancelCloseAnimations();
        _closing = false;
        _allowClose = false;
        // Never reset Composition Opacity synchronously here — WinUI may commit one final frame
        // as the popup closes, which would flash at full opacity. OnOpening resets it cleanly.
        RestorePopupAlphaIfHidden();
    }

    private void StartCompositionClose(FrameworkElement target)
    {
        CancelCloseAnimations();
        var generation = ++_generation;
        _dimmed = true;

        CompositionEasingFunction? ease = null;
        ScalarKeyFrameAnimation? fade = null;
        ScalarKeyFrameAnimation? slide = null;
        CompositionScopedBatch? batch = null;
        Visual? visual = null;
        var cleaned = false;

        void OnUnloaded(object s, RoutedEventArgs e)
        {
            target.Unloaded -= OnUnloaded;
            if (_generation != generation) return;
            ForceHide();
        }

        void CleanupResources()
        {
            if (cleaned) return;
            cleaned = true;
            try { target.Unloaded -= OnUnloaded; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            try { ease?.Dispose(); } catch (COMException) { }
            try { fade?.Dispose(); } catch (COMException) { }
            try { slide?.Dispose(); } catch (COMException) { }
        }
        Action cleanupAction = CleanupResources;

        try
        {
            ElementCompositionPreview.SetIsTranslationEnabled(target, true);
            visual = ElementCompositionPreview.GetElementVisual(target);
            var compositor = visual.Compositor;

            var startY = visual.Properties.TryGetVector3("Translation", out var currentTranslation) == CompositionGetValueStatus.Succeeded
                ? currentTranslation.Y : 0f;
            var travel = ResolveCloseTravel(target);
            var duration = TimeSpan.FromMilliseconds(CloseDurationMs);
            ease = compositor.CreateCubicBezierEasingFunction(new Vector2(0.4f, 0f), new Vector2(1f, 1f));

            fade = compositor.CreateScalarKeyFrameAnimation();
            fade.Duration = duration;
            fade.InsertKeyFrame(0f, visual.Opacity);
            fade.InsertKeyFrame(1f, 0f, ease);
            fade.StopBehavior = AnimationStopBehavior.LeaveCurrentValue;

            slide = compositor.CreateScalarKeyFrameAnimation();
            slide.Duration = duration;
            slide.InsertKeyFrame(0f, startY);
            slide.InsertKeyFrame(1f, startY + travel, ease);
            slide.StopBehavior = AnimationStopBehavior.LeaveCurrentValue;

            batch = compositor.CreateScopedBatch(CompositionBatchTypes.Animation);
            _activeBatch = batch;
            _cancelCleanup = cleanupAction;

            target.Unloaded += OnUnloaded;
            batch.Completed += (_, _) =>
            {
                if (ReferenceEquals(_cancelCleanup, cleanupAction)) _cancelCleanup = null;
                CleanupResources();
                if (_generation != generation || !_closing) return;
                if (ReferenceEquals(_activeBatch, batch)) _activeBatch = null;
                try { batch.Dispose(); } catch (COMException) { }
                try
                {
                    visual.Opacity = 0f;
                    target.Opacity = 0;
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                FinishHide();
            };

            visual.StartAnimation("Opacity", fade);
            visual.StartAnimation("Translation.Y", slide);
            batch.End();
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException)
        {
            if (ReferenceEquals(_cancelCleanup, cleanupAction)) _cancelCleanup = null;
            CleanupResources();
            if (ReferenceEquals(_activeBatch, batch)) _activeBatch = null;
            try { batch?.Dispose(); } catch (COMException) { }
            FinishHide();
        }
    }

    private void StartWindowedClose(FrameworkElement target, nint hwnd)
    {
        CancelCloseAnimations();
        if (target.DispatcherQueue is not { } dispatcher)
        {
            FinishHide();
            return;
        }
        var generation = ++_generation;

        var exStyle = GetWindowLong(hwnd, ExtendedStyleIndex);
        if ((exStyle & LayeredStyle) == 0)
            _ = SetWindowLong(hwnd, ExtendedStyleIndex, exStyle | LayeredStyle);

        var hasBounds = GetWindowRect(hwnd, out var rect);
        var scale = target.XamlRoot?.RasterizationScale ?? (Math.Max(96u, GetDpiForWindow(hwnd)) / 96.0);
        var travelPx = (int)Math.Round(ResolveCloseTravel(target) * scale);
        var startTick = Stopwatch.GetTimestamp();

        var timer = dispatcher.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(10);
        timer.IsRepeating = true;

        void OnUnloaded(object s, RoutedEventArgs e)
        {
            target.Unloaded -= OnUnloaded;
            if (_generation != generation) return;
            ForceHide();
        }

        void CleanupUnloaded()
        {
            try { target.Unloaded -= OnUnloaded; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        }
        Action cleanupAction = CleanupUnloaded;

        _cancelCleanup = cleanupAction;
        target.Unloaded += OnUnloaded;
        timer.Tick += (sender, _) =>
        {
            if (_generation != generation || !ReferenceEquals(_hwndTimer, sender) || !_closing)
            {
                sender.Stop();
                CleanupUnloaded();
                return;
            }
            if (!IsWindow(hwnd) || !IsWindowVisible(hwnd))
            {
                sender.Stop();
                if (ReferenceEquals(_cancelCleanup, cleanupAction)) _cancelCleanup = null;
                CleanupUnloaded();
                _hwndTimer = null;
                FinishHide();
                return;
            }

            var progress = Math.Clamp(Stopwatch.GetElapsedTime(startTick).TotalMilliseconds / CloseDurationMs, 0, 1);
            var eased = progress * progress;
            var alpha = (byte)Math.Clamp(Math.Round(255 * (1 - eased)), 0, 255);
            _ = SetLayeredWindowAttributes(hwnd, 0, alpha, LayeredAlpha);
            if (hasBounds)
            {
                var y = rect.Top + (int)Math.Round(travelPx * eased);
                _ = SetWindowPos(hwnd, 0, rect.Left, y, 0, 0, MoveNoActivate);
            }

            if (progress >= 1)
            {
                sender.Stop();
                if (ReferenceEquals(_cancelCleanup, cleanupAction)) _cancelCleanup = null;
                CleanupUnloaded();
                _hwndTimer = null;
                _ = SetLayeredWindowAttributes(hwnd, 0, 0, LayeredAlpha);
                FinishHide();
                RestorePopupAlphaIfHidden();
            }
        };

        _hwndTimer = timer;
        timer.Start();
    }

    private void FinishHide()
    {
        _allowClose = true;
        try
        {
            _flyout.Hide();
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        finally
        {
            _allowClose = false;
            _closing = false;
        }
    }

    private void CancelCloseAnimations()
    {
        _generation++;
        if (_cancelCleanup is { } cleanup)
        {
            _cancelCleanup = null;
            cleanup();
        }
        if (_activeBatch is { } batch)
        {
            _activeBatch = null;
            try { batch.Dispose(); } catch (COMException) { }
        }
        if (_hwndTimer is { } timer)
        {
            _hwndTimer = null;
            timer.Stop();
        }
    }

    private void RestorePopupAlphaIfHidden()
    {
        if (_popupHwnd != 0 && IsWindow(_popupHwnd) && !IsWindowVisible(_popupHwnd))
            _ = SetLayeredWindowAttributes(_popupHwnd, 0, 255, LayeredAlpha);
    }

    private FrameworkElement? ResolveTarget()
    {
        if (_target is { IsLoaded: true } cached) return cached;
        if (_flyout.Content is not DependencyObject content) return null;
        for (DependencyObject? current = content; current is not null; current = VisualTreeHelper.GetParent(current))
        {
            if (current is FlyoutPresenter presenter)
            {
                _target = presenter;
                return presenter;
            }
        }
        return content as FrameworkElement;
    }

    private float ResolveCloseTravel(FrameworkElement target)
    {
        if (_flyout.Target is { IsLoaded: true } anchor
            && target.XamlRoot is not null && anchor.XamlRoot == target.XamlRoot)
        {
            try
            {
                var flyoutTop = target.TransformToVisual(null).TransformPoint(new Point(0, 0)).Y;
                var anchorTop = anchor.TransformToVisual(null).TransformPoint(new Point(0, 0)).Y;
                if (flyoutTop < anchorTop) return CloseTravelDips;
            }
            catch (ArgumentException) { }
            catch (COMException) { }
        }
        return -CloseTravelDips;
    }

    private static void ResetCompositionVisual(FrameworkElement? target)
    {
        if (target is null) return;
        try
        {
            ElementCompositionPreview.SetIsTranslationEnabled(target, true);
            var visual = ElementCompositionPreview.GetElementVisual(target);
            visual.StopAnimation("Opacity");
            visual.StopAnimation("Translation");
            visual.StopAnimation("Translation.Y");
            visual.Opacity = 1f;
            var z = visual.Properties.TryGetVector3("Translation", out var current) == CompositionGetValueStatus.Succeeded
                ? current.Z : 0f;
            visual.Properties.InsertVector3("Translation", new Vector3(0f, 0f, z));
            target.Opacity = 1;
            target.IsHitTestVisible = true;
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
    }

    private struct PopupSearchState
    {
        public nint OwnerHwnd;
        public nint FoundHwnd;
    }

    private static unsafe nint FindVisiblePopupWindow(FrameworkElement? target)
    {
        var ownerHwnd = target?.XamlRoot?.ContentIslandEnvironment?.AppWindowId is { Value: > 0 } appId
            ? Microsoft.UI.Win32Interop.GetWindowFromWindowId(appId)
            : 0;
        if (ownerHwnd == 0) return 0;
        var state = new PopupSearchState { OwnerHwnd = ownerHwnd };
        _ = EnumThreadWindows(GetCurrentThreadId(), &OnEnumThreadWindow, (nint)(&state));
        return state.FoundHwnd;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe int OnEnumThreadWindow(nint hwnd, nint lParam)
    {
        if (!IsWindowVisible(hwnd)) return 1;
        var state = (PopupSearchState*)lParam;
        if (state->OwnerHwnd != 0 && hwnd == state->OwnerHwnd) return 1;
        var style = GetWindowLong(hwnd, WindowStyleIndex);
        if ((style & PopupStyle) == 0) return 1;
        if (state->OwnerHwnd != 0 && GetWindow(hwnd, GetOwnerWindow) != state->OwnerHwnd) return 1;
        state->FoundHwnd = hwnd;
        return 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumThreadWindows(uint threadId, delegate* unmanaged[Stdcall]<nint, nint, int> lpfn, nint lParam);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hwnd);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint hwnd);

    [LibraryImport("user32.dll")]
    private static partial nint GetWindow(nint hwnd, uint cmd);

    [LibraryImport("user32.dll", EntryPoint = "GetWindowLongW")]
    private static partial int GetWindowLong(nint hwnd, int index);

    [LibraryImport("user32.dll", EntryPoint = "SetWindowLongW")]
    private static partial int SetWindowLong(nint hwnd, int index, int value);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetLayeredWindowAttributes(nint hwnd, uint key, byte alpha, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint hwnd, out WindowRect rect);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(nint hwnd, nint insertAfter, int x, int y, int width, int height, uint flags);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint hwnd);
}
