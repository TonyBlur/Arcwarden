using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Arcwarden;

[SupportedOSPlatform("windows")]
internal static unsafe partial class WindowsPasskeyComChecks
{
    internal static void Run()
    {
        var classId = Guid.NewGuid();
        var provider = Guid.NewGuid();
        var unlocked = 0;
        var unexpectedCalls = 0;

        Task<WindowsPasskeyReply?> Unexpected(WindowsPasskeyRequest _, CancellationToken token)
        {
            Interlocked.Increment(ref unexpectedCalls);
            return Task.FromResult<WindowsPasskeyReply?>(new([0xa0], () => true));
        }

        using var server = WindowsPasskeyLocalServer.Start(classId,
            new(provider, () => Volatile.Read(ref unlocked) != 0, Unexpected, Unexpected));
        var initialized = CoInitializeEx(0, 0);
        Marshal.ThrowExceptionForHR(initialized);
        try
        {
            var iid = typeof(IWindowsPasskeyAuthenticator).GUID;
            Marshal.ThrowExceptionForHR(CoCreateInstance(in classId, 0, 4, in iid, out var instance));
            try
            {
                var methods = *(nint**)instance;
                var create = (delegate* unmanaged[Stdcall]<nint, WindowsPasskeyOperation*, WindowsPasskeyOperationResponse*, int>)methods[3];
                var sign = (delegate* unmanaged[Stdcall]<nint, WindowsPasskeyOperation*, WindowsPasskeyOperationResponse*, int>)methods[4];
                var cancel = (delegate* unmanaged[Stdcall]<nint, WindowsPasskeyCancellation*, int>)methods[5];
                var status = (delegate* unmanaged[Stdcall]<nint, int*, int>)methods[6];
                int state = -1;
                Check(status(instance, &state) == 0 && state == 0, "COM must report the locked state.");
                Volatile.Write(ref unlocked, 1);
                Check(status(instance, &state) == 0 && state == 1, "COM must report an unlocked session.");

                var response = new WindowsPasskeyOperationResponse { EncodedLength = 5 };
                Check(create(instance, null, &response) == unchecked((int)0x80070057) && response.EncodedLength == 0
                    && response.Encoded == null, "Invalid COM input must clear the response.");
                byte payload = 0xa0;
                byte signature = 0;
                var request = new WindowsPasskeyOperation
                {
                    Transaction = Guid.NewGuid(), Type = 1,
                    SignatureLength = 1, Signature = &signature, EncodedLength = 1, Encoded = &payload
                };
                Check(create(instance, &request, &response) == unchecked((int)0x80070005)
                    && sign(instance, &request, &response) == unchecked((int)0x80070005)
                    && response.EncodedLength == 0 && response.Encoded == null && unexpectedCalls == 0,
                    "An unregistered Windows broker key must not deliver requests to the vault.");
                var cancellation = new WindowsPasskeyCancellation { Transaction = request.Transaction };
                Check(cancel(instance, &cancellation) == unchecked((int)0x80090011), "An unrelated cancellation must be rejected.");
            }
            finally { Marshal.Release(instance); }
        }
        finally { CoUninitialize(); }
    }

    private static void Check(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint reserved, uint flags);
    [LibraryImport("ole32.dll")]
    private static partial void CoUninitialize();
    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(in Guid classId, nint outer, uint context, in Guid interfaceId, out nint instance);
}
