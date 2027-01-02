using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal sealed class WindowEfficiencyMode : IDisposable
{
    private readonly Window _window;
    private readonly DispatcherQueue _dispatcher;
    private readonly SessionActivity _activity;
    private readonly TimeSpan _idleAfter;
    private readonly Action? _onEnterBackground;
    private readonly DispatcherQueueTimer _timer;
    private readonly ProcessEfficiencyMode _process = new();
    private int _interactiveOperations;
    private bool _wasInBackground;
    private volatile bool _disposed;

    internal WindowEfficiencyMode(Window window, SessionActivity activity, TimeSpan idleAfter, Action? onEnterBackground = null)
    {
        _window = window;
        _dispatcher = window.DispatcherQueue;
        _activity = activity;
        _idleAfter = idleAfter;
        _onEnterBackground = onEnterBackground;
        _timer = _dispatcher.CreateTimer();
        _timer.IsRepeating = false;
        _timer.Tick += OnTimer;
        _window.AppWindow.Changed += OnWindowChanged;
        _window.Activated += OnActivated;
        _activity.InputReceived += OnInput;
        Update();
    }

    private bool InBackground
    {
        get
        {
            try
            {
                return !_window.AppWindow.IsVisible ||
                    _window.AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized };
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException)
            {
                return true;
            }
        }
    }

    internal void PrepareForInteraction()
    {
        TrayMemory.CancelBackgroundTrim();
        _process.SetEnabled(false);
        _activity.Mark();
    }

    internal IDisposable KeepResponsive()
    {
        Interlocked.Increment(ref _interactiveOperations);
        DispatchUpdate();
        return new Interaction(this);
    }

    private void DispatchUpdate()
    {
        if (_disposed) return;
        try
        {
            if (_dispatcher.HasThreadAccess) Update();
            else _ = _dispatcher.TryEnqueue(Update);
        }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
    }

    private sealed class Interaction(WindowEfficiencyMode owner) : IDisposable
    {
        private WindowEfficiencyMode? _owner = owner;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _owner, null) is not { } current) return;
            Interlocked.Decrement(ref current._interactiveOperations);
            current.DispatchUpdate();
        }
    }

    private void OnInput()
    {
        if (InBackground) return;
        _process.SetEnabled(false);
        if (!_timer.IsRunning) Update();
    }

    private void OnActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState != WindowActivationState.Deactivated)
        {
            _activity.Mark();
            Update();
        }
    }

    private void OnWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (args.DidVisibilityChange || args.DidPresenterChange || args.DidSizeChange) Update();
    }

    private void OnTimer(DispatcherQueueTimer sender, object args) => Update();

    private void Update()
    {
        if (_disposed) return;
        _timer.Stop();
        if (Volatile.Read(ref _interactiveOperations) > 0)
        {
            _process.SetEnabled(false);
            return;
        }
        var remaining = _idleAfter - _activity.Inactivity;
        var inBackground = InBackground;
        if (inBackground != _wasInBackground)
        {
            _wasInBackground = inBackground;
            if (inBackground)
            {
                _onEnterBackground?.Invoke();
                TrayMemory.ScheduleBackgroundTrim(aggressive: true);
            }
            else
            {
                TrayMemory.CancelBackgroundTrim();
            }
        }
        var efficient = inBackground || remaining <= TimeSpan.Zero;
        _process.SetEnabled(efficient);
        if (efficient) return;
        _timer.Interval = remaining;
        _timer.Start();
    }

    public void Dispose()
    {
        _disposed = true;
        _activity.InputReceived -= OnInput;
        try { _window.Activated -= OnActivated; }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        try { _window.AppWindow.Changed -= OnWindowChanged; }
        catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException or COMException) { }
        _timer.Stop();
        _timer.Tick -= OnTimer;
        _process.SetEnabled(false);
    }
}

internal sealed partial class ProcessEfficiencyMode
{
    private const int ProcessPowerThrottling = 4;
    private const uint ExecutionSpeed = 1;
    private const uint NormalPriority = 0x20;
    private const uint BelowNormalPriority = 0x4000;
    private static readonly uint StateSize = (uint)Marshal.SizeOf<PowerThrottlingState>();
    private readonly nint _process = GetCurrentProcess();
    private PowerThrottlingState _previousState;
    private bool _restorePriority;
    private bool _enabled;
    private bool _available = true;

    internal void SetEnabled(bool enabled)
    {
        if (!_available || enabled == _enabled) return;

        if (enabled)
        {
            _previousState = new PowerThrottlingState { Version = 1 };
            if (!GetProcessInformation(_process, ProcessPowerThrottling, ref _previousState, StateSize))
            {
                _available = false;
                return;
            }

            var state = _previousState;
            state.ControlMask |= ExecutionSpeed;
            state.StateMask |= ExecutionSpeed;
            if (!SetProcessInformation(_process, ProcessPowerThrottling, in state, StateSize))
            {
                _available = false;
                return;
            }
            _restorePriority = GetPriorityClass(_process) == NormalPriority && SetPriorityClass(_process, BelowNormalPriority);
            _enabled = true;
            return;
        }

        if (_restorePriority && GetPriorityClass(_process) == BelowNormalPriority)
            _ = SetPriorityClass(_process, NormalPriority);
        _restorePriority = false;
        _enabled = !SetProcessInformation(_process, ProcessPowerThrottling, in _previousState, StateSize);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PowerThrottlingState
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessInformation(nint process, int informationClass, ref PowerThrottlingState information, uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetProcessInformation(nint process, int informationClass, in PowerThrottlingState information, uint size);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetPriorityClass(nint process);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetPriorityClass(nint process, uint priority);
}
