using System.Formats.Cbor;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Arcwarden;

internal sealed unsafe class WindowsPasskeyRegistration
{
    internal const string ActivationArgument = "--passkey-activated";
    internal const string ClassIdFileName = "passkey-provider.clsid";
    private readonly object _registrationGate = new();
    private readonly delegate* unmanaged[Stdcall]<Guid*, uint*, int> _getState;
    private readonly delegate* unmanaged[Stdcall]<Options*, nint*, int> _add;
    private readonly delegate* unmanaged[Stdcall]<nint, void> _free;

    private WindowsPasskeyRegistration(Guid classId, nint library)
    {
        ClassId = classId;
        _getState = (delegate* unmanaged[Stdcall]<Guid*, uint*, int>)
            NativeLibrary.GetExport(library, "WebAuthNPluginGetAuthenticatorState");
        _add = (delegate* unmanaged[Stdcall]<Options*, nint*, int>)
            NativeLibrary.GetExport(library, "WebAuthNPluginAddAuthenticator");
        _free = (delegate* unmanaged[Stdcall]<nint, void>)
            NativeLibrary.GetExport(library, "WebAuthNPluginFreeAddAuthenticatorResponse");
        CredentialCache = WindowsPasskeyCredentialCache.Load(this, library);
    }

    internal Guid ClassId { get; }
    internal WindowsPasskeyCredentialCache? CredentialCache { get; }

    internal static WindowsPasskeyRegistration? Load()
    {
        if (!AppStorage.IsPackaged || !WindowsPasskeyRequest.IsSupported) return null;
        Guid classId;
        try
        {
            var path = Path.Combine(AppContext.BaseDirectory, ClassIdFileName);
            if (!Guid.TryParse(File.ReadAllText(path), out classId) || classId == Guid.Empty) return null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return null; }

        foreach (var name in new[] { "webauthnplugin.dll", "webauthn.dll" })
        {
            if (!NativeLibrary.TryLoad(name, Assembly.GetExecutingAssembly(), DllImportSearchPath.System32, out var library)) continue;
            try { return new(classId, library); }
            catch (EntryPointNotFoundException) { NativeLibrary.Free(library); }
        }
        return null;
    }

    internal bool IsRegistered() => ReadState() != WindowsPasskeyProviderState.Unavailable;

    internal WindowsPasskeyProviderState ReadState()
    {
        var id = ClassId;
        uint state = 0;
        if (_getState(&id, &state) != 0) return WindowsPasskeyProviderState.Unavailable;
        return state == 1 ? WindowsPasskeyProviderState.Enabled : WindowsPasskeyProviderState.Disabled;
    }

    internal bool Register()
    {
        lock (_registrationGate) return IsRegistered() || RegisterProvider();
    }

    private bool RegisterProvider()
    {
        var info = AuthenticatorInfo();
        var id = ClassId;
        nint response = 0;
        fixed (char* name = "Arcwarden", rp = "arcwarden.invalid")
        fixed (byte* authenticatorInfo = info)
        {
            var options = new Options
            {
                Name = name, ClassId = &id, RelyingParty = rp,
                AuthenticatorInfoLength = (uint)info.Length, AuthenticatorInfo = authenticatorInfo,
            };
            try { return _add(&options, &response) == 0 || IsRegistered(); }
            finally { if (response != 0) _free(response); }
        }
    }

    private static byte[] AuthenticatorInfo()
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);
        writer.WriteStartArray(2);
        writer.WriteTextString("FIDO_2_0");
        writer.WriteTextString("FIDO_2_1");
        writer.WriteEndArray();
        writer.WriteInt32(3);
        writer.WriteByteString(new Guid("7a3a466c-b7f2-4384-bfc5-59997f5f8723").ToByteArray(bigEndian: true));
        writer.WriteInt32(4);
        writer.WriteStartMap(3);
        writer.WriteTextString("rk");
        writer.WriteBoolean(true);
        writer.WriteTextString("up");
        writer.WriteBoolean(true);
        writer.WriteTextString("uv");
        writer.WriteBoolean(true);
        writer.WriteEndMap();
        writer.WriteInt32(9);
        writer.WriteStartArray(1);
        writer.WriteTextString("internal");
        writer.WriteEndArray();
        writer.WriteInt32(10);
        writer.WriteStartArray(1);
        writer.WriteStartMap(2);
        writer.WriteTextString("alg");
        writer.WriteInt32(-7);
        writer.WriteTextString("type");
        writer.WriteTextString("public-key");
        writer.WriteEndMap();
        writer.WriteEndArray();
        writer.WriteEndMap();
        return writer.Encode();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Options
    {
        internal char* Name;
        internal Guid* ClassId;
        internal char* RelyingParty, LightLogo, DarkLogo;
        internal uint AuthenticatorInfoLength;
        internal byte* AuthenticatorInfo;
        internal uint RelyingPartyCount;
        internal char** SupportedRelyingParties;
    }
}
