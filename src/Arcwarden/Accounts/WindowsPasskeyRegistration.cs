using System.Formats.Cbor;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Arcwarden;

internal sealed unsafe class WindowsPasskeyRegistration
{
    internal const string ActivationArgument = "--passkey-activated";
    internal const string ClassIdFileName = "passkey-provider.clsid";

    private const string LogoSvg =
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"96\" height=\"96\" viewBox=\"0 0 96 96\">" +
        "<defs>" +
        "<linearGradient id=\"outer\" x1=\"12%\" y1=\"8%\" x2=\"88%\" y2=\"92%\">" +
        "<stop offset=\"0%\" stop-color=\"#5CE1FF\"/>" +
        "<stop offset=\"48%\" stop-color=\"#0B72FF\"/>" +
        "<stop offset=\"100%\" stop-color=\"#5B2EFF\"/>" +
        "</linearGradient>" +
        "<linearGradient id=\"inner\" x1=\"18%\" y1=\"10%\" x2=\"84%\" y2=\"90%\">" +
        "<stop offset=\"0%\" stop-color=\"#FFFFFF\"/>" +
        "<stop offset=\"58%\" stop-color=\"#DCEAFF\"/>" +
        "<stop offset=\"100%\" stop-color=\"#B0C9FF\"/>" +
        "</linearGradient>" +
        "<linearGradient id=\"keyhole\" x1=\"25%\" y1=\"0%\" x2=\"75%\" y2=\"100%\">" +
        "<stop offset=\"0%\" stop-color=\"#0A54E6\"/>" +
        "<stop offset=\"100%\" stop-color=\"#1D3ED6\"/>" +
        "</linearGradient>" +
        "</defs>" +
        "<path d=\"M48 4 C53 4 62 12 77 16.5 C83 18.5 86 24.5 86 35.5 C86 58 72 78 51.8 90.5 C49.5 92 46.5 92 44.2 90.5 C24 78 10 58 10 35.5 C10 24.5 13 18.5 19 16.5 C34 12 43 4 48 4 Z\" fill=\"url(#outer)\"/>" +
        "<path d=\"M48 21.5 C51 21.5 57 26.2 66.5 29 C70.5 30.2 72 33.2 72 38 C72 52.5 63 65.5 50.5 74.2 C49 75.2 47 75.2 45.5 74.2 C33 65.5 24 52.5 24 38 C24 33.2 25.5 30.2 29.5 29 C39 26.2 45 21.5 48 21.5 Z\" fill=\"url(#inner)\"/>" +
        "<circle cx=\"48\" cy=\"42.5\" r=\"7.2\" fill=\"url(#keyhole)\"/>" +
        "<path d=\"M44.6 46.8 L41.9 57.6 C41.5 59 42.5 60.2 43.9 60.2 L52.1 60.2 C53.5 60.2 54.5 59 54.1 57.6 L51.4 46.8 Z\" fill=\"url(#keyhole)\"/>" +
        "</svg>";

    private static readonly string LogoBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(LogoSvg));

    private readonly object _registrationGate = new();
    private readonly delegate* unmanaged[Stdcall]<Guid*, uint*, int> _getState;
    private readonly delegate* unmanaged[Stdcall]<Options*, nint*, int> _add;
    private readonly delegate* unmanaged[Stdcall]<nint, void> _free;
    private readonly delegate* unmanaged[Stdcall]<UpdateOptions*, int> _update;

    private WindowsPasskeyRegistration(Guid classId, nint library)
    {
        ClassId = classId;
        _getState = (delegate* unmanaged[Stdcall]<Guid*, uint*, int>)
            NativeLibrary.GetExport(library, "WebAuthNPluginGetAuthenticatorState");
        _add = (delegate* unmanaged[Stdcall]<Options*, nint*, int>)
            NativeLibrary.GetExport(library, "WebAuthNPluginAddAuthenticator");
        _free = (delegate* unmanaged[Stdcall]<nint, void>)
            NativeLibrary.GetExport(library, "WebAuthNPluginFreeAddAuthenticatorResponse");
        if (NativeLibrary.TryGetExport(library, "WebAuthNPluginUpdateAuthenticatorDetails", out var update))
            _update = (delegate* unmanaged[Stdcall]<UpdateOptions*, int>)update;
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
        lock (_registrationGate)
        {
            if (IsRegistered())
            {
                UpdateDetails();
                return true;
            }
            return RegisterProvider();
        }
    }

    internal void SyncMetadata()
    {
        lock (_registrationGate)
        {
            if (IsRegistered()) UpdateDetails();
        }
    }

    private bool RegisterProvider()
    {
        var info = AuthenticatorInfo();
        var id = ClassId;
        nint response = 0;
        fixed (char* name = "Arcwarden", rp = "arcwarden.invalid", logo = LogoBase64)
        fixed (byte* authenticatorInfo = info)
        {
            var options = new Options
            {
                Name = name, ClassId = &id, RelyingParty = rp,
                LightLogo = logo, DarkLogo = logo,
                AuthenticatorInfoLength = (uint)info.Length, AuthenticatorInfo = authenticatorInfo,
            };
            try { return _add(&options, &response) == 0 || IsRegistered(); }
            finally { if (response != 0) _free(response); }
        }
    }

    private void UpdateDetails()
    {
        if (_update is null) return;
        var info = AuthenticatorInfo();
        var id = ClassId;
        fixed (char* name = "Arcwarden", logo = LogoBase64)
        fixed (byte* authenticatorInfo = info)
        {
            var details = new UpdateOptions
            {
                Name = name, ClassId = &id, NewClassId = &id,
                LightLogo = logo, DarkLogo = logo,
                AuthenticatorInfoLength = (uint)info.Length, AuthenticatorInfo = authenticatorInfo,
            };
            _ = _update(&details);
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

    [StructLayout(LayoutKind.Sequential)]
    private struct UpdateOptions
    {
        internal char* Name;
        internal Guid* ClassId;
        internal Guid* NewClassId;
        internal char* LightLogo, DarkLogo;
        internal uint AuthenticatorInfoLength;
        internal byte* AuthenticatorInfo;
        internal uint RelyingPartyCount;
        internal char** SupportedRelyingParties;
    }
}
