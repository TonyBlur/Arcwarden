using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Arcwarden.Core;

namespace Arcwarden;

internal sealed unsafe class WindowsPasskeyCredentialCache : IWindowsPasskeyCredentialCache
{
    private static readonly ConcurrentDictionary<nint, Action> Callbacks = new();
    private static long _callbackSequence;
    private readonly WindowsPasskeyRegistration _registration;
    private readonly delegate* unmanaged[Stdcall]<Guid*, uint, Credential*, int> _add;
    private readonly delegate* unmanaged[Stdcall]<Guid*, int> _clear;
    private readonly delegate* unmanaged[Stdcall]<delegate* unmanaged[Stdcall]<nint, void>, nint, Guid*, uint*, int> _subscribe;
    private readonly delegate* unmanaged[Stdcall]<uint*, int> _unsubscribe;

    private WindowsPasskeyCredentialCache(WindowsPasskeyRegistration registration, nint add, nint clear, nint subscribe, nint unsubscribe)
    {
        _registration = registration;
        _add = (delegate* unmanaged[Stdcall]<Guid*, uint, Credential*, int>)add;
        _clear = (delegate* unmanaged[Stdcall]<Guid*, int>)clear;
        _subscribe = (delegate* unmanaged[Stdcall]<delegate* unmanaged[Stdcall]<nint, void>, nint, Guid*, uint*, int>)subscribe;
        _unsubscribe = (delegate* unmanaged[Stdcall]<uint*, int>)unsubscribe;
    }

    internal static WindowsPasskeyCredentialCache? Load(WindowsPasskeyRegistration registration, nint library)
    {
        if (!NativeLibrary.TryGetExport(library, "WebAuthNPluginAuthenticatorAddCredentials", out var add)
            || !NativeLibrary.TryGetExport(library, "WebAuthNPluginAuthenticatorRemoveAllCredentials", out var clear)) return null;
        NativeLibrary.TryGetExport(library, "WebAuthNPluginRegisterStatusChangeCallback", out var subscribe);
        NativeLibrary.TryGetExport(library, "WebAuthNPluginUnregisterStatusChangeCallback", out var unsubscribe);
        return new(registration, add, clear, subscribe, unsubscribe);
    }

    public WindowsPasskeyProviderState ReadState() => _registration.ReadState();

    public bool Clear()
    {
        var id = _registration.ClassId;
        return _clear(&id) == 0;
    }

    public bool Add(IReadOnlyList<VaultSitePasskeyMetadata> credentials)
    {
        const int batchSize = 128;
        for (var offset = 0; offset < credentials.Count; offset += batchSize)
            if (!AddBatch(credentials, offset, Math.Min(batchSize, credentials.Count - offset))) return false;
        return true;
    }

    private bool AddBatch(IReadOnlyList<VaultSitePasskeyMetadata> credentials, int offset, int count)
    {
        var id = _registration.ClassId;
        var items = new Credential[count];
        var pins = new GCHandle[count * 6];
        var pinned = 0;
        nint Pin(object value)
        {
            var handle = GCHandle.Alloc(value, GCHandleType.Pinned);
            pins[pinned++] = handle;
            return handle.AddrOfPinnedObject();
        }

        try
        {
            for (var i = 0; i < items.Length; i++)
            {
                var entry = credentials[offset + i];
                items[i] = new()
                {
                    IdLength = (uint)entry.CredentialId.Length,
                    Id = (byte*)Pin(entry.CredentialId),
                    RelyingPartyId = (char*)Pin(entry.RelyingPartyId),
                    RelyingPartyName = (char*)Pin(entry.RelyingPartyName),
                    UserHandleLength = (uint)entry.UserHandle.Length,
                    UserHandle = (byte*)Pin(entry.UserHandle),
                    UserName = (char*)Pin(entry.UserName),
                    UserDisplayName = (char*)Pin(entry.UserDisplayName),
                };
            }
            fixed (Credential* data = items) return _add(&id, (uint)items.Length, data) == 0;
        }
        finally
        {
            for (var i = 0; i < pinned; i++) pins[i].Free();
        }
    }

    public IDisposable? Subscribe(Action changed)
    {
        if (_subscribe == null || _unsubscribe == null) return null;
        var id = _registration.ClassId;
        var context = (nint)Interlocked.Increment(ref _callbackSequence);
        if (!Callbacks.TryAdd(context, changed)) return null;
        uint cookie = 0;
        if (_subscribe(&Changed, context, &id, &cookie) == 0) return new Subscription(this, cookie, context);
        Callbacks.TryRemove(context, out _);
        return null;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void Changed(nint context)
    {
        if (Callbacks.TryGetValue(context, out var signal)) signal();
    }

    private sealed class Subscription(WindowsPasskeyCredentialCache owner, uint cookie, nint context) : IDisposable
    {
        public void Dispose()
        {
            if (!Callbacks.TryRemove(context, out _)) return;
            var id = cookie;
            _ = owner._unsubscribe(&id);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        internal uint IdLength;
        internal byte* Id;
        internal char* RelyingPartyId, RelyingPartyName;
        internal uint UserHandleLength;
        internal byte* UserHandle;
        internal char* UserName, UserDisplayName;
    }
}
