using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Hosting;

namespace Arcwarden;

internal static class PanelMotion
{
    private const double WatchdogGraceMs = 80;
    private static readonly ConditionalWeakTable<FrameworkElement, AnimationHandle> ActiveAnimations = new();
    private static readonly ConditionalWeakTable<FrameworkElement, Action> PendingEnters = new();
    private static readonly HashSet<AnimationHandle> Running = [];

    internal sealed class AnimationHandle
    {
        private readonly FrameworkElement _element;
        private readonly Visual _visual;
        private readonly string _axisProperty;
        private readonly bool _showing;
        private readonly Action? _completed;
        private readonly CompositionScopedBatch? _batch;
        private readonly CompositionEasingFunction? _ease;
        private readonly ScalarKeyFrameAnimation? _fade;
        private readonly ScalarKeyFrameAnimation? _slide;
        private readonly DispatcherQueueTimer? _watchdog;
        private bool _finished;

        internal bool IsActive => !_finished;

        internal AnimationHandle(
            FrameworkElement element,
            Visual visual,
            string axisProperty,
            bool showing,
            double durationMs,
            float fromOpacity,
            float toOpacity,
            float fromOffset,
            float toOffset,
            Action? completed)
        {
            _element = element;
            _visual = visual;
            _axisProperty = axisProperty;
            _showing = showing;
            _completed = completed;

            var compositor = visual.Compositor;
            var duration = TimeSpan.FromMilliseconds(durationMs);
            _ease = showing
                ? compositor.CreateCubicBezierEasingFunction(new Vector2(0.0f, 0.0f), new Vector2(0.2f, 1.0f))
                : compositor.CreateCubicBezierEasingFunction(new Vector2(0.4f, 0.0f), new Vector2(1.0f, 1.0f));

            _fade = compositor.CreateScalarKeyFrameAnimation();
            _fade.Duration = duration;
            _fade.InsertKeyFrame(0f, fromOpacity);
            _fade.InsertKeyFrame(1f, toOpacity, _ease);
            _fade.StopBehavior = AnimationStopBehavior.LeaveCurrentValue;

            _slide = compositor.CreateScalarKeyFrameAnimation();
            _slide.Duration = duration;
            _slide.InsertKeyFrame(0f, fromOffset);
            _slide.InsertKeyFrame(1f, toOffset, _ease);
            _slide.StopBehavior = AnimationStopBehavior.LeaveCurrentValue;

            if ((element.DispatcherQueue ?? DispatcherQueue.GetForCurrentThread()) is { } dispatcher)
            {
                _watchdog = dispatcher.CreateTimer();
                _watchdog.Interval = TimeSpan.FromMilliseconds(durationMs + WatchdogGraceMs);
                _watchdog.IsRepeating = false;
                _watchdog.Tick += OnWatchdogTick;
            }

            element.Unloaded += OnUnloaded;
            Running.Add(this);

            _batch = compositor.CreateScopedBatch(CompositionBatchTypes.Animation);
            _batch.Completed += OnBatchCompleted;
            visual.StartAnimation("Opacity", _fade);
            visual.StartAnimation(axisProperty, _slide);
            _batch.End();
            if (!_finished) _watchdog?.Start();
        }

        public void Stop() => Finish(cancelled: true);

        private void OnBatchCompleted(object sender, CompositionBatchCompletedEventArgs args) =>
            Finish(cancelled: false);

        private void OnWatchdogTick(DispatcherQueueTimer sender, object args) =>
            Finish(cancelled: false);

        private void OnUnloaded(object sender, RoutedEventArgs args) =>
            // If a closing pane detaches early, still complete the close callback so state/layout are released.
            Finish(cancelled: _showing);

        private void Finish(bool cancelled)
        {
            if (_finished) return;
            _finished = true;

            Running.Remove(this);
            if (ActiveAnimations.TryGetValue(_element, out var current) && ReferenceEquals(current, this))
                ActiveAnimations.Remove(_element);

            try { _element.Unloaded -= OnUnloaded; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }

            if (_watchdog is not null)
            {
                try
                {
                    _watchdog.Tick -= OnWatchdogTick;
                    _watchdog.Stop();
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            }

            if (_batch is not null)
            {
                try { _batch.Completed -= OnBatchCompleted; }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                try { _batch.Dispose(); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            }

            try
            {
                if (cancelled || _showing)
                {
                    _visual.StopAnimation("Opacity");
                    _visual.StopAnimation(_axisProperty);
                    _visual.StopAnimation("Translation");
                    _visual.Opacity = 1f;
                    _visual.Properties.InsertVector3("Translation", Vector3.Zero);
                    _element.IsHitTestVisible = true;
                }
                else
                {
                    _visual.StopAnimation("Opacity");
                    _visual.StopAnimation(_axisProperty);
                    _visual.Opacity = 0f;
                }
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }

            try { _fade?.Dispose(); } catch (COMException) { }
            try { _slide?.Dispose(); } catch (COMException) { }
            try { _ease?.Dispose(); } catch (COMException) { }

            if (!cancelled) _completed?.Invoke();
        }
    }

    public static void PlayTabSlide(FrameworkElement element, int direction)
    {
        Cancel(element);
        if (!SystemMotion.AnimationsEnabled || !element.IsLoaded)
        {
            Reset(element);
            return;
        }

        var offset = direction >= 0 ? 28f : -28f;
        StartComposition(element, showing: true, axisProperty: "Translation.X",
            durationMs: 210, fromOpacity: 0f, toOpacity: 1f, fromOffset: offset, toOffset: 0f, completed: null);
    }

    public static void Cancel(FrameworkElement? element)
    {
        if (element is null) return;
        if (PendingEnters.TryGetValue(element, out var cancelEnter))
            cancelEnter();
        if (ActiveAnimations.TryGetValue(element, out var active))
            active.Stop();
    }

    public static void Reset(FrameworkElement? element)
    {
        if (element is null) return;
        Cancel(element);
        element.RenderTransform = null;
        element.Opacity = 1;
        element.IsHitTestVisible = true;
        try
        {
            ElementCompositionPreview.SetIsTranslationEnabled(element, true);
            var visual = ElementCompositionPreview.GetElementVisual(element);
            visual.StopAnimation("Opacity");
            visual.StopAnimation("Translation");
            visual.StopAnimation("Translation.X");
            visual.StopAnimation("Translation.Y");
            visual.Opacity = 1f;
            visual.Properties.InsertVector3("Translation", Vector3.Zero);
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
    }

    public static void EnterWhenLoaded(FrameworkElement element, bool horizontal = true)
    {
        Cancel(element);
        if (element.IsLoaded)
        {
            Play(element, showing: true, horizontal: horizontal);
            return;
        }

        if (!SystemMotion.AnimationsEnabled)
        {
            Reset(element);
            return;
        }

        try
        {
            ElementCompositionPreview.SetIsTranslationEnabled(element, true);
            ElementCompositionPreview.GetElementVisual(element).Opacity = 0f;
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }

        var settled = false;
        DispatcherQueueTimer? fallback = null;
        if ((element.DispatcherQueue ?? DispatcherQueue.GetForCurrentThread()) is { } dispatcher)
        {
            fallback = dispatcher.CreateTimer();
            fallback.Interval = TimeSpan.FromMilliseconds(300);
            fallback.IsRepeating = false;
            fallback.Tick += Fallback;
        }

        void Detach()
        {
            PendingEnters.Remove(element);
            element.Loaded -= Enter;
            element.Unloaded -= Cleanup;
            if (fallback is not null)
            {
                try
                {
                    fallback.Tick -= Fallback;
                    fallback.Stop();
                }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
                fallback = null;
            }
        }

        void CancelPending()
        {
            if (settled) return;
            settled = true;
            Detach();
        }

        PendingEnters.AddOrUpdate(element, CancelPending);
        element.Loaded += Enter;
        element.Unloaded += Cleanup;
        fallback?.Start();

        void Enter(object sender, RoutedEventArgs args)
        {
            if (settled) return;
            settled = true;
            Detach();
            Play(element, showing: true, horizontal: horizontal);
        }

        void Fallback(DispatcherQueueTimer sender, object args)
        {
            if (settled) return;
            settled = true;
            Detach();
            if (element.IsLoaded) Play(element, showing: true, horizontal: horizontal);
            else Reset(element);
        }

        void Cleanup(object sender, RoutedEventArgs args)
        {
            if (settled) return;
            settled = true;
            Detach();
            Reset(element);
        }
    }

    public static AnimationHandle? Play(FrameworkElement element, bool showing, bool horizontal, Action? completed = null)
    {
        Cancel(element);

        if (!SystemMotion.AnimationsEnabled || !element.IsLoaded)
        {
            element.RenderTransform = null;
            element.Opacity = 1;
            element.IsHitTestVisible = showing;
            try
            {
                ElementCompositionPreview.SetIsTranslationEnabled(element, true);
                var visual = ElementCompositionPreview.GetElementVisual(element);
                visual.StopAnimation("Opacity");
                visual.StopAnimation("Translation");
                visual.Opacity = showing ? 1f : 0f;
                visual.Properties.InsertVector3("Translation", Vector3.Zero);
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
            completed?.Invoke();
            return null;
        }

        var distance = horizontal ? 32f : 16f;
        var axis = horizontal ? "Translation.X" : "Translation.Y";
        var durationMs = showing ? (horizontal ? 220d : 180d) : 135d;
        return StartComposition(element, showing, axis, durationMs,
            fromOpacity: showing ? 0f : 1f,
            toOpacity: showing ? 1f : 0f,
            fromOffset: showing ? distance : 0f,
            toOffset: showing ? 0f : distance,
            completed);
    }

    private static AnimationHandle? StartComposition(
        FrameworkElement element,
        bool showing,
        string axisProperty,
        double durationMs,
        float fromOpacity,
        float toOpacity,
        float fromOffset,
        float toOffset,
        Action? completed)
    {
        try
        {
            element.RenderTransform = null;
            element.Opacity = 1;
            element.IsHitTestVisible = showing;

            ElementCompositionPreview.SetIsTranslationEnabled(element, true);
            var visual = ElementCompositionPreview.GetElementVisual(element);
            visual.StopAnimation("Opacity");
            visual.StopAnimation("Translation");
            visual.StopAnimation("Translation.X");
            visual.StopAnimation("Translation.Y");
            var effectiveFromOpacity = showing ? fromOpacity : Math.Clamp(visual.Opacity, 0f, 1f);
            visual.Opacity = effectiveFromOpacity;
            visual.Properties.InsertVector3("Translation",
                axisProperty == "Translation.X" ? new Vector3(fromOffset, 0f, 0f) : new Vector3(0f, fromOffset, 0f));

            var handle = new AnimationHandle(
                element, visual, axisProperty, showing, durationMs,
                effectiveFromOpacity, toOpacity, fromOffset, toOffset, completed);
            if (handle.IsActive) ActiveAnimations.AddOrUpdate(element, handle);
            return handle;
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException)
        {
            Reset(element);
            completed?.Invoke();
            return null;
        }
    }
}
