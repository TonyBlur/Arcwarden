using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Runtime.Versioning;

namespace Arcwarden;

[GeneratedComInterface(Options = ComInterfaceOptions.ManagedObjectWrapper)]
[Guid("00000001-0000-0000-C000-000000000046")]
internal unsafe partial interface IWindowsPasskeyClassFactory
{
    [PreserveSig] int CreateInstance(nint outer, Guid* interfaceId, nint* instance);
    [PreserveSig] int LockServer(int locked);
}

[SupportedOSPlatform("windows")]
[GeneratedComClass]
internal sealed unsafe partial class WindowsPasskeyClassFactory(WindowsPasskeyAuthenticator authenticator) : IWindowsPasskeyClassFactory
{
    private static readonly StrategyBasedComWrappers Wrappers = new();

    internal nint GetUnknown() => Wrappers.GetOrCreateComInterfaceForObject(this, CreateComInterfaceFlags.None);

    public int CreateInstance(nint outer, Guid* interfaceId, nint* instance)
    {
        const int invalidArgument = unchecked((int)0x80070057);
        const int noAggregation = unchecked((int)0x80040110);
        if (instance == null) return invalidArgument;
        *instance = 0;
        if (interfaceId == null) return invalidArgument;
        if (outer != 0) return noAggregation;
        var unknown = Wrappers.GetOrCreateComInterfaceForObject(authenticator, CreateComInterfaceFlags.None);
        try
        {
            var result = Marshal.QueryInterface(unknown, in *interfaceId, out var pointer);
            *instance = pointer;
            return result;
        }
        finally { Marshal.Release(unknown); }
    }

    public int LockServer(int locked) => 0;
}

[SupportedOSPlatform("windows")]
internal sealed partial class WindowsPasskeyLocalServer : IDisposable
{
    private const uint LocalServer = 4;
    private const uint MultipleUse = 1;
    private readonly Thread _apartment;
    private readonly ManualResetEventSlim _stop = new();

    private WindowsPasskeyLocalServer(Guid classId, WindowsPasskeyAuthenticator authenticator,
        TaskCompletionSource<int> initialized)
    {
        // COM calls can wait for a UI decision without blocking the WinUI dispatcher.
        _apartment = new Thread(() => Run(classId, authenticator, initialized)) { IsBackground = true };
        _apartment.SetApartmentState(ApartmentState.MTA);
        _apartment.Start();
    }

    internal static WindowsPasskeyLocalServer Start(Guid classId, WindowsPasskeyAuthenticator authenticator)
    {
        var initialized = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = new WindowsPasskeyLocalServer(classId, authenticator, initialized);
        try
        {
            Marshal.ThrowExceptionForHR(initialized.Task.GetAwaiter().GetResult());
            return server;
        }
        catch
        {
            server.Dispose();
            throw;
        }
    }

    private void Run(Guid classId, WindowsPasskeyAuthenticator authenticator, TaskCompletionSource<int> initialized)
    {
        try
        {
            var result = CoInitializeEx(0, 0);
            if (result < 0)
            {
                initialized.TrySetResult(result);
                return;
            }
            try
            {
                var factory = new WindowsPasskeyClassFactory(authenticator);
                var unknown = factory.GetUnknown();
                try
                {
                    result = CoRegisterClassObject(in classId, unknown, LocalServer, MultipleUse, out var cookie);
                    initialized.TrySetResult(result);
                    if (result < 0) return;
                    try { _stop.Wait(); }
                    finally { _ = CoRevokeClassObject(cookie); }
                }
                finally { Marshal.Release(unknown); }
            }
            finally { CoUninitialize(); }
        }
        catch (Exception error) { initialized.TrySetException(error); }
    }

    public void Dispose()
    {
        _stop.Set();
        _apartment.Join();
        _stop.Dispose();
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint reserved, uint flags);
    [LibraryImport("ole32.dll")]
    private static partial void CoUninitialize();
    [LibraryImport("ole32.dll")]
    private static partial int CoRegisterClassObject(in Guid classId, nint factory, uint context, uint flags, out uint cookie);
    [LibraryImport("ole32.dll")]
    private static partial int CoRevokeClassObject(uint cookie);
}
