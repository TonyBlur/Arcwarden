using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal static partial class ForegroundWindowHelper
{
    private const uint AsfwAny = unchecked((uint)-1);
    private const int SwShow = 5;
    private const int SwRestore = 9;
    private const nint HwndTopMost = -1;
    private const nint HwndNoTopMost = -2;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpShowWindow = 0x0040;
    private const uint InputKeyboard = 1;
    private const ushort VkMenu = 0x12;
    private const uint KeyEventExtendedKey = 0x0001;
    private const uint KeyEventKeyUp = 0x0002;

    public static void AllowForegroundActivation() => _ = AllowSetForegroundWindow(AsfwAny);

    public static void SetAlwaysOnTop(Window window, bool alwaysOnTop)
    {
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
        if (hwnd == 0) return;
        const uint SwpNoActivate = 0x0010;
        _ = SetWindowPos(hwnd, alwaysOnTop ? HwndTopMost : HwndNoTopMost, 0, 0, 0, 0,
            SwpNoMove | SwpNoSize | SwpNoActivate);
    }

    public static void ForceActivate(Window window, bool keepAlwaysOnTop = false)
    {
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
        if (hwnd == 0)
        {
            window.Activate();
            return;
        }

        AllowForegroundActivation();
        _ = ShowWindow(hwnd, IsIconic(hwnd) ? SwRestore : SwShow);

        var fg = GetForegroundWindow();
        var curThread = GetCurrentThreadId();
        var fgThread = fg != 0 ? GetWindowThreadProcessId(fg, out _) : 0;
        var attached = fgThread != 0 && fgThread != curThread && AttachThreadInput(curThread, fgThread, true);
        try
        {
            // Punch above Start Menu / browser windows, then restore non-topmost if not pinned.
            _ = SetWindowPos(hwnd, HwndTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpShowWindow);
            if (!keepAlwaysOnTop)
                _ = SetWindowPos(hwnd, HwndNoTopMost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpShowWindow);

            _ = BringWindowToTop(hwnd);
            if (!SetForegroundWindow(hwnd) && GetForegroundWindow() != hwnd)
            {
                SendAltUnlock();
                _ = SetForegroundWindow(hwnd);
            }
            _ = SetFocus(hwnd);
        }
        finally
        {
            if (attached) _ = AttachThreadInput(curThread, fgThread, false);
        }

        window.Activate();
    }

    private static void SendAltUnlock()
    {
        Span<Input> inputs = stackalloc Input[2];
        inputs[0] = new Input
        {
            Type = InputKeyboard,
            Data = new InputUnion { Keyboard = new KeyboardInput { Vk = VkMenu, Flags = KeyEventExtendedKey } },
        };
        inputs[1] = new Input
        {
            Type = InputKeyboard,
            Data = new InputUnion { Keyboard = new KeyboardInput { Vk = VkMenu, Flags = KeyEventExtendedKey | KeyEventKeyUp } },
        };
        _ = SendInput((uint)inputs.Length, ref inputs[0], Marshal.SizeOf<Input>());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Input
    {
        public uint Type;
        public InputUnion Data;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public KeyboardInput Keyboard;
        [FieldOffset(0)] public MouseInputPadding Padding;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyboardInput
    {
        public ushort Vk;
        public ushort Scan;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    // Matches sizeof(MOUSEINPUT) so Marshal.SizeOf<Input>() equals native Win32 sizeof(INPUT) (40 bytes on x64).
    [StructLayout(LayoutKind.Sequential)]
    private struct MouseInputPadding
    {
        public int Dx;
        public int Dy;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AllowSetForegroundWindow(uint processId);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint hwnd, out uint processId);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AttachThreadInput(uint idAttach, uint idAttachTo, [MarshalAs(UnmanagedType.Bool)] bool attach);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsIconic(nint hwnd);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hwnd, int cmdShow);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(nint hwnd, nint insertAfter, int x, int y, int cx, int cy, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool BringWindowToTop(nint hwnd);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hwnd);

    [LibraryImport("user32.dll")]
    private static partial nint SetFocus(nint hwnd);

    [LibraryImport("user32.dll")]
    private static partial uint SendInput(uint count, ref Input inputs, int size);
}
