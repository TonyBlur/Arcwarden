using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Runtime.Versioning;

namespace Arcwarden;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct WindowsPasskeyOperation
{
    internal nint Window;
    internal Guid Transaction;
    internal uint SignatureLength;
    internal byte* Signature;
    internal uint Type, EncodedLength;
    internal byte* Encoded;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct WindowsPasskeyOperationResponse
{
    internal uint EncodedLength;
    internal byte* Encoded;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct WindowsPasskeyCancellation
{
    internal Guid Transaction;
    internal uint SignatureLength;
    internal byte* Signature;
}

[GeneratedComInterface(Options = ComInterfaceOptions.ManagedObjectWrapper)]
[Guid("D26BCF6F-B54C-43FF-9F06-D5BF148625F7")]
internal unsafe partial interface IWindowsPasskeyAuthenticator
{
    [PreserveSig] int MakeCredential(WindowsPasskeyOperation* request, WindowsPasskeyOperationResponse* response);
    [PreserveSig] int GetAssertion(WindowsPasskeyOperation* request, WindowsPasskeyOperationResponse* response);
    [PreserveSig] int CancelOperation(WindowsPasskeyCancellation* request);
    [PreserveSig] int GetLockStatus(int* state);
}

internal sealed record WindowsPasskeyReply(byte[] Payload, Func<bool> IsCurrent);

[SupportedOSPlatform("windows")]
[GeneratedComClass]
internal sealed unsafe partial class WindowsPasskeyAuthenticator(
    Guid provider,
    Func<bool> isUnlocked,
    Func<WindowsPasskeyRequest, CancellationToken, Task<WindowsPasskeyReply?>> makeCredential,
    Func<WindowsPasskeyRequest, CancellationToken, Task<WindowsPasskeyReply?>> getAssertion,
    Action<Exception, string>? onError = null) : IWindowsPasskeyAuthenticator
{
    private const int InvalidArgument = unchecked((int)0x80070057);
    private const int NotFound = unchecked((int)0x80090011);
    private const int AccessDenied = unchecked((int)0x80070005);
    private const int Busy = unchecked((int)0x800700AA);
    private const int Cancelled = unchecked((int)0x800704C7);
    private const int Failed = unchecked((int)0x80004005);
    private const uint Ctap2Cbor = 1;
    private readonly object _gate = new();
    private CancellationTokenSource? _pending;
    private Guid _transaction;
    private bool _shuttingDown;

    internal void CancelPending()
    {
        lock (_gate)
        {
            _shuttingDown = true;
            try { _ = _pending?.CancelAsync(); }
            catch (ObjectDisposedException) { }
        }
    }

    public int MakeCredential(WindowsPasskeyOperation* request, WindowsPasskeyOperationResponse* response) =>
        Execute(request, response, makeCredential);

    public int GetAssertion(WindowsPasskeyOperation* request, WindowsPasskeyOperationResponse* response) =>
        Execute(request, response, getAssertion);

    public int GetLockStatus(int* state)
    {
        if (state == null) return InvalidArgument;
        *state = 0;
        try
        {
            if (isUnlocked()) *state = 1;
            return 0;
        }
        catch (Exception error)
        {
            onError?.Invoke(error, "WindowsPasskeyAuthenticator.GetLockStatus");
            return Failed;
        }
    }

    public int CancelOperation(WindowsPasskeyCancellation* request)
    {
        if (request == null || request->Transaction == Guid.Empty) return InvalidArgument;
        lock (_gate)
        {
            if (_pending is null || _transaction != request->Transaction) return NotFound;
            try { _ = _pending.CancelAsync(); }
            catch (ObjectDisposedException) { }
            return 0;
        }
    }

    private int Execute(WindowsPasskeyOperation* request, WindowsPasskeyOperationResponse* response,
        Func<WindowsPasskeyRequest, CancellationToken, Task<WindowsPasskeyReply?>> perform)
    {
        if (response == null) return InvalidArgument;
        *response = default;
        if (request == null || request->Type != Ctap2Cbor || request->Transaction == Guid.Empty
            || request->Encoded == null || request->EncodedLength is 0 or > WindowsPasskeyRequest.MaximumRequestBytes
            || request->Signature == null || request->SignatureLength is 0 or > WindowsPasskeyRequest.MaximumSignatureBytes)
            return InvalidArgument;

        try
        {
            var transaction = request->Transaction;
            var signed = WindowsPasskeyRequest.Authenticate(provider, transaction,
                new ReadOnlySpan<byte>(request->Encoded, (int)request->EncodedLength),
                new ReadOnlySpan<byte>(request->Signature, (int)request->SignatureLength));
            if (signed is null) return AccessDenied;

            using var pending = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            lock (_gate)
            {
                if (_shuttingDown) return Cancelled;
                if (_pending is not null) return Busy;
                _pending = pending;
                _transaction = transaction;
            }

            try
            {
                var encoded = perform(signed, pending.Token).GetAwaiter().GetResult();
                lock (_gate)
                {
                    pending.Token.ThrowIfCancellationRequested();
                    if (encoded?.Payload is not { Length: > 0 and <= WindowsPasskeyRequest.MaximumRequestBytes } bytes)
                        return NotFound;
                    if (!isUnlocked() || !encoded.IsCurrent()) return AccessDenied;

                    var buffer = (byte*)Marshal.AllocCoTaskMem(bytes.Length);
                    if (buffer == null) return Failed;
                    bytes.CopyTo(new Span<byte>(buffer, bytes.Length));
                    response->Encoded = buffer;
                    response->EncodedLength = (uint)bytes.Length;
                    return 0;
                }
            }
            finally
            {
                lock (_gate)
                {
                    _pending = null;
                    _transaction = Guid.Empty;
                }
            }
        }
        catch (OperationCanceledException) { return Cancelled; }
        catch (Exception error)
        {
            onError?.Invoke(error, "WindowsPasskeyAuthenticator.Execute");
            return Failed;
        }
    }
}
