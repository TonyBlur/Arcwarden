using System.Formats.Cbor;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Arcwarden;

internal sealed unsafe class WindowsPasskeyRegistration
{
    internal const string ActivationArgument = "--passkey-activated";
    internal const string ClassIdFileName = "passkey-provider.clsid";

    private const string OuterShieldPath =
        "M128 6C138 6 151 19 170 29C186 37 203 40 215 46C225 51 230 63 230 82" +
        "C230 144 205 198 140 238C133 242.5 123 242.5 116 238" +
        "C51 198 26 144 26 82C26 63 31 51 41 46C53 40 70 37 86 29C105 19 118 6 128 6Z";

    private const string LogoSvg =
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" viewBox=\"0 0 256 256\">" +
        "<defs>" +
        "<linearGradient id=\"a\" x1=\"16%\" y1=\"4%\" x2=\"86%\" y2=\"86%\">" +
        "<stop offset=\"0%\" style=\"stop-color:#7CE4FC;stop-opacity:1\"/>" +
        "<stop offset=\"28%\" style=\"stop-color:#159BFA;stop-opacity:1\"/>" +
        "<stop offset=\"56%\" style=\"stop-color:#0562F7;stop-opacity:1\"/>" +
        "<stop offset=\"82%\" style=\"stop-color:#4A41F7;stop-opacity:1\"/>" +
        "<stop offset=\"100%\" style=\"stop-color:#713CFA;stop-opacity:1\"/>" +
        "</linearGradient>" +
        "<linearGradient id=\"b\" x1=\"46%\" y1=\"44%\" x2=\"94%\" y2=\"86%\">" +
        "<stop offset=\"0%\" style=\"stop-color:#2048EE;stop-opacity:0\"/>" +
        "<stop offset=\"55%\" style=\"stop-color:#5C3FF8;stop-opacity:0.35\"/>" +
        "<stop offset=\"100%\" style=\"stop-color:#763BFA;stop-opacity:0.82\"/>" +
        "</linearGradient>" +
        "<linearGradient id=\"c\" x1=\"18%\" y1=\"14%\" x2=\"84%\" y2=\"88%\">" +
        "<stop offset=\"0%\" style=\"stop-color:#F8FBFE;stop-opacity:1\"/>" +
        "<stop offset=\"44%\" style=\"stop-color:#D2E2FA;stop-opacity:1\"/>" +
        "<stop offset=\"100%\" style=\"stop-color:#9DB7FA;stop-opacity:1\"/>" +
        "</linearGradient>" +
        "<linearGradient id=\"d\" x1=\"50%\" y1=\"0%\" x2=\"50%\" y2=\"100%\">" +
        "<stop offset=\"0%\" style=\"stop-color:#003EB8;stop-opacity:1\"/>" +
        "<stop offset=\"42%\" style=\"stop-color:#0057DB;stop-opacity:1\"/>" +
        "<stop offset=\"100%\" style=\"stop-color:#0156DC;stop-opacity:1\"/>" +
        "</linearGradient>" +
        "</defs>" +
        "<g>" +
        "<path d=\"" + OuterShieldPath + "\" fill=\"url(#a)\"/>" +
        "<path d=\"" + OuterShieldPath + "\" fill=\"url(#b)\"/>" +
        "<path d=\"M128 58C136 58 146 65 160 71C171 75.5 180 78 186 82.5C190.5 86 192 92 192 102V117C192 151 173.5 179.5 136 202C131 205 125 205 120 202C82.5 179.5 64 151 64 117V102C64 92 65.5 86 70 82.5C76 78 85 75.5 96 71C110 65 120 58 128 58Z\" fill=\"#0B239E\" fill-opacity=\"0.28\"/>" +
        "<path d=\"M128 54C136 54 146 61 160 67C171 71.5 179.5 74 185 78.5C189.5 82.5 191 88 191 98V114C191 148 172.5 176 135.5 198C130.8 200.8 125.2 200.8 120.5 198C83.5 176 65 148 65 114V98C65 88 66.5 82.5 71 78.5C76.5 74 85 71.5 96 67C110 61 120 54 128 54Z\" fill=\"url(#c)\"/>" +
        "<path d=\"M119.5 124.37A18 18 0 1 1 136.5 124.37L142.8 149.8C143.6 153.2 141 156 137.5 156H118.5C115 156 112.4 153.2 113.2 149.8Z\" fill=\"url(#d)\"/>" +
        "</g>" +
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
