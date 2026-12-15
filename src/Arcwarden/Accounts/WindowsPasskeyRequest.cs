using System.Reflection;
using System.Text;
using Arcwarden.Core;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Arcwarden;

// Requests and verification responses come from the per-user Windows WebAuthn broker.
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsPasskeyRequest
{
    internal const int MaximumRequestBytes = 64 * 1024;
    private const int MaximumKeyBytes = 2048;
    internal const int MaximumSignatureBytes = 1024;
    private static readonly Lazy<Broker?> Platform = new(Broker.Load);
    private readonly Guid _provider;
    private readonly Guid _transaction;
    private readonly byte[] _encoded;
    private int _verificationAttempted;

    private WindowsPasskeyRequest(Guid provider, Guid transaction, byte[] encoded) =>
        (_provider, _transaction, _encoded) = (provider, transaction, encoded);

    internal Task<SitePasskeyRegistrationResult?> MakeCredentialAsync(VaultSession session, nint owner, Guid? existingLogin,
        bool replaceExisting, CancellationToken cancellation)
    {
        if (DecodeMakeCredential(_encoded) is not { } request) return Task.FromResult<SitePasskeyRegistrationResult?>(null);
        return session.RegisterSitePasskeyAsync(request.RelyingParty, request.RelyingPartyName, request.UserHandle,
            request.UserName, request.DisplayName, request.ExcludedCredentials, existingLogin, replaceExisting,
            token => Task.FromResult(VerifyUser(owner, request.UserName, request.RelyingParty, token)), cancellation);
    }

    internal MakeCredentialOptions? ReadRegistrationOptions() => DecodeMakeCredential(_encoded);

    internal string? ReadAssertionRelyingParty() => DecodeGetAssertion(_encoded)?.RelyingParty;

    internal IReadOnlyList<VaultSitePasskey> ReadAssertionChoices(VaultSession session) =>
        DecodeGetAssertion(_encoded) is { } request ? session.ReadSitePasskeys(request.RelyingParty, request.AllowedCredentials) : [];

    internal Task<SitePasskeyAssertionResult?> GetAssertionAsync(VaultSession session, nint owner, VaultSitePasskey choice,
        CancellationToken cancellation)
    {
        if (DecodeGetAssertion(_encoded) is not { } request || choice.RelyingPartyId != request.RelyingParty)
            return Task.FromResult<SitePasskeyAssertionResult?>(null);
        return session.AssertSitePasskeyAsync(choice.ItemId, request.RelyingParty, choice.CredentialId,
            request.AllowedCredentials, request.ClientDataHash,
            token => Task.FromResult(VerifyUser(owner, choice.UserName, request.RelyingParty, token)), cancellation);
    }

    internal sealed record MakeCredentialOptions(string RelyingParty, string RelyingPartyName, byte[] UserHandle,
        string UserName, string DisplayName, byte[][] ExcludedCredentials);
    internal sealed record GetAssertionOptions(string RelyingParty, byte[] ClientDataHash, byte[][] AllowedCredentials);

    internal static bool IsSupported => Platform.Value is not null;

    internal static MakeCredentialOptions? DecodeMakeCredential(ReadOnlySpan<byte> payload) =>
        TryDecodeMakeCredential(payload, out var options, out _) ? options : null;

    internal static bool TryDecodeMakeCredential(ReadOnlySpan<byte> payload, out MakeCredentialOptions? options, out string? failure)
    {
        options = null;
        if (payload.Length is < 1 or > MaximumRequestBytes || Platform.Value is not { } broker)
        {
            failure = Platform.Value is null ? "broker-unavailable" : $"payload-length={payload.Length}";
            return false;
        }
        NativeMakeCredential* request = null;
        try
        {
            fixed (byte* encoded = payload)
            {
                var hr = broker.DecodeMakeCredential((uint)payload.Length, encoded, &request);
                if (hr != 0 || request == null)
                {
                    failure = $"hr=0x{unchecked((uint)hr):X8},ptr={(request == null ? "null" : "ok")}";
                    return false;
                }
                if (request->Version != 1 || request->RelyingParty == null || request->User == null
                    || request->ClientDataHashLength != 32 || request->ClientDataHash == null)
                {
                    failure = $"version={request->Version},rp={(request->RelyingParty == null ? "null" : "ok")},user={(request->User == null ? "null" : "ok")},hashLen={request->ClientDataHashLength}";
                    return false;
                }
                if (!SupportsEs256(request->Parameters))
                {
                    failure = $"es256-missing(paramCount={request->Parameters.Count})";
                    return false;
                }
                if (ReadRelyingParty(request->RelyingPartyId, request->RelyingPartyIdLength) is not { } rpId)
                {
                    failure = $"rpId-invalid(len={request->RelyingPartyIdLength},rpInfoId={(request->RelyingParty->Id == null ? "null" : Marshal.PtrToStringUni((nint)request->RelyingParty->Id))})";
                    return false;
                }
                if (ReadCredentials(request->ExcludedCredentials) is not { } excluded)
                {
                    failure = $"excluded-invalid(count={request->ExcludedCredentials.Count})";
                    return false;
                }
                if (request->User->Id == null || request->User->IdLength is < 1 or > 64)
                {
                    failure = $"userId-invalid(len={request->User->IdLength})";
                    return false;
                }

                var userName = Marshal.PtrToStringUni((nint)request->User->Name) ?? "";
                var userDisplayName = Marshal.PtrToStringUni((nint)request->User->DisplayName) ?? "";
                var rpName = Marshal.PtrToStringUni((nint)request->RelyingParty->Name) ?? "";
                if (string.IsNullOrWhiteSpace(userName) || userName.Length > 200 || userDisplayName.Length > 200 || rpName.Length > 200)
                {
                    failure = $"names-invalid(userNameLen={userName.Length},displayLen={userDisplayName.Length},rpNameLen={rpName.Length})";
                    return false;
                }
                options = new(rpId, rpName, new ReadOnlySpan<byte>(request->User->Id, (int)request->User->IdLength).ToArray(),
                    userName, userDisplayName, excluded);
                failure = null;
                return true;
            }
        }
        finally { if (request != null) broker.FreeMakeCredential(request); }
    }

    internal static GetAssertionOptions? DecodeGetAssertion(ReadOnlySpan<byte> payload)
    {
        if (payload.Length is < 1 or > MaximumRequestBytes || Platform.Value is not { } broker) return null;
        NativeGetAssertion* request = null;
        try
        {
            fixed (byte* encoded = payload)
            {
                return broker.DecodeGetAssertion((uint)payload.Length, encoded, &request) == 0 && request != null
                    && request->Version == 1 && request->ClientDataHashLength == 32 && request->ClientDataHash != null
                    && ReadRelyingParty(request->RelyingPartyId, request->RelyingPartyIdLength) is { } rpId
                    && ReadCredentials(request->AllowedCredentials) is { } allowed
                    ? new(rpId, new ReadOnlySpan<byte>(request->ClientDataHash, 32).ToArray(), allowed) : null;
            }
        }
        finally { if (request != null) broker.FreeGetAssertion(request); }
    }

    private static string? ReadRelyingParty(byte* data, uint length)
    {
        if (data == null || length is < 1 or > 253) return null;
        var value = Encoding.UTF8.GetString(new ReadOnlySpan<byte>(data, (int)length));
        var normalized = SitePasskey.NormalizeRelyingPartyId(value);
        return normalized == value ? normalized : null;
    }

    private static bool SupportsEs256(CoseParameters parameters)
    {
        if (parameters.Count is < 1 or > 64 || parameters.Parameters == null) return false;
        for (var i = 0; i < parameters.Count; i++)
            if (parameters.Parameters[i].Algorithm == -7
                && Marshal.PtrToStringUni((nint)parameters.Parameters[i].Type) == "public-key") return true;
        return false;
    }

    private static byte[][]? ReadCredentials(CredentialList list)
    {
        if (list.Count > 128 || (list.Count > 0 && list.Entries == null)) return null;
        var ids = new byte[list.Count][];
        for (var i = 0; i < ids.Length; i++)
        {
            var entry = list.Entries[i];
            if (entry == null || entry->IdLength is < 1 or > 1023 || entry->Id == null
                || Marshal.PtrToStringUni((nint)entry->Type) != "public-key") return null;
            ids[i] = new ReadOnlySpan<byte>(entry->Id, (int)entry->IdLength).ToArray();
        }
        return ids;
    }

    internal static WindowsPasskeyRequest? Authenticate(Guid provider, Guid transaction,
        ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> signature)
    {
        if (provider == Guid.Empty || transaction == Guid.Empty || encoded.Length is < 1 or > MaximumRequestBytes
            || signature.Length is < 1 or > MaximumSignatureBytes || Platform.Value is not { } broker) return null;

        var request = encoded.ToArray();
        var key = broker.ReadSigningKey(provider, userVerification: false);
        return key is not null && VerifySignature(key, request, signature)
            ? new(provider, transaction, request) : null;
    }

    internal bool VerifyUser(nint owner, string userName, string displayHint, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (owner == 0 || userName.Length > 200 || displayHint.Length > 512 || userName.Contains('\0') || displayHint.Contains('\0')
            || Interlocked.Exchange(ref _verificationAttempted, 1) != 0
            || Platform.Value is not { } broker)
            return false;
        byte* response = null;
        try
        {
            var transaction = _transaction;
            fixed (char* name = userName, hint = displayHint)
            {
                var request = new VerificationRequest(owner, &transaction, name, hint);
                uint size = 0;
                var result = broker.PerformVerification(&request, &size, &response);
                cancellation.ThrowIfCancellationRequested();
                return result == 0 && response != null && size is > 0 and <= MaximumSignatureBytes
                    && broker.ReadSigningKey(_provider, userVerification: true) is { } key
                    && VerifySignature(key, _encoded, new ReadOnlySpan<byte>(response, (int)size));
            }
        }
        finally { if (response != null) broker.FreeVerification(response); }
    }

    internal static bool VerifySignature(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length is < 8 or > MaximumKeyBytes || message.Length is < 1 or > MaximumRequestBytes
            || signature.Length is < 1 or > MaximumSignatureBytes) return false;
        try
        {
            using var key = CngKey.Import(publicKey.ToArray(), CngKeyBlobFormat.GenericPublicBlob);
            if (key.AlgorithmGroup == CngAlgorithmGroup.ECDsa)
            {
                using var verifier = new ECDsaCng(key);
                return verifier.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            if (key.AlgorithmGroup == CngAlgorithmGroup.Rsa)
            {
                using var verifier = new RSACng(key);
                return verifier.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }
            return false;
        }
        catch (CryptographicException) { return false; }
    }

    // Prefixes of Microsoft's decoded request structures. Windows owns the buffers.
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeMakeCredential
    {
        internal uint Version, RelyingPartyIdLength;
        internal byte* RelyingPartyId;
        internal uint ClientDataHashLength;
        internal byte* ClientDataHash;
        internal RelyingPartyEntity* RelyingParty;
        internal UserEntity* User;
        internal CoseParameters Parameters;
        internal CredentialList ExcludedCredentials;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeGetAssertion
    {
        internal uint Version;
        internal char* RelyingPartyText;
        internal uint RelyingPartyIdLength;
        internal byte* RelyingPartyId;
        internal uint ClientDataHashLength;
        internal byte* ClientDataHash;
        internal CredentialList AllowedCredentials;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RelyingPartyEntity
    {
        internal uint Version;
        internal char* Id, Name, Icon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UserEntity
    {
        internal uint Version, IdLength;
        internal byte* Id;
        internal char* Name, Icon, DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CoseParameters
    {
        internal uint Count;
        internal CoseParameter* Parameters;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CoseParameter
    {
        internal uint Version;
        internal char* Type;
        internal int Algorithm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialList
    {
        internal uint Count;
        internal Credential** Entries;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        internal uint Version, IdLength;
        internal byte* Id;
        internal char* Type;
        internal uint Transports;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct VerificationRequest(nint owner, Guid* transaction, char* userName, char* hint)
    {
        internal readonly nint Owner = owner;
        internal readonly Guid* Transaction = transaction;
        internal readonly char* UserName = userName;
        internal readonly char* Hint = hint;
    }

    private sealed class Broker
    {
        private readonly delegate* unmanaged[Stdcall]<Guid*, uint*, byte**, int> _operationKey;
        private readonly delegate* unmanaged[Stdcall]<Guid*, uint*, byte**, int> _verificationKey;
        private readonly delegate* unmanaged[Stdcall]<byte*, void> _freeKey;
        internal readonly delegate* unmanaged[Stdcall]<VerificationRequest*, uint*, byte**, int> PerformVerification;
        internal readonly delegate* unmanaged[Stdcall]<byte*, void> FreeVerification;
        internal readonly delegate* unmanaged[Stdcall]<uint, byte*, NativeMakeCredential**, int> DecodeMakeCredential;
        internal readonly delegate* unmanaged[Stdcall]<NativeMakeCredential*, void> FreeMakeCredential;
        internal readonly delegate* unmanaged[Stdcall]<uint, byte*, NativeGetAssertion**, int> DecodeGetAssertion;
        internal readonly delegate* unmanaged[Stdcall]<NativeGetAssertion*, void> FreeGetAssertion;

        private Broker(nint library)
        {
            _operationKey = (delegate* unmanaged[Stdcall]<Guid*, uint*, byte**, int>)
                NativeLibrary.GetExport(library, "WebAuthNPluginGetOperationSigningPublicKey");
            _verificationKey = (delegate* unmanaged[Stdcall]<Guid*, uint*, byte**, int>)
                NativeLibrary.GetExport(library, "WebAuthNPluginGetUserVerificationPublicKey");
            _freeKey = (delegate* unmanaged[Stdcall]<byte*, void>)
                NativeLibrary.GetExport(library, "WebAuthNPluginFreePublicKeyResponse");
            PerformVerification = (delegate* unmanaged[Stdcall]<VerificationRequest*, uint*, byte**, int>)
                NativeLibrary.GetExport(library, "WebAuthNPluginPerformUserVerification");
            FreeVerification = (delegate* unmanaged[Stdcall]<byte*, void>)
                NativeLibrary.GetExport(library, "WebAuthNPluginFreeUserVerificationResponse");
            DecodeMakeCredential = (delegate* unmanaged[Stdcall]<uint, byte*, NativeMakeCredential**, int>)
                NativeLibrary.GetExport(library, "WebAuthNDecodeMakeCredentialRequest");
            FreeMakeCredential = (delegate* unmanaged[Stdcall]<NativeMakeCredential*, void>)
                NativeLibrary.GetExport(library, "WebAuthNFreeDecodedMakeCredentialRequest");
            DecodeGetAssertion = (delegate* unmanaged[Stdcall]<uint, byte*, NativeGetAssertion**, int>)
                NativeLibrary.GetExport(library, "WebAuthNDecodeGetAssertionRequest");
            FreeGetAssertion = (delegate* unmanaged[Stdcall]<NativeGetAssertion*, void>)
                NativeLibrary.GetExport(library, "WebAuthNFreeDecodedGetAssertionRequest");
        }

        internal byte[]? ReadSigningKey(Guid provider, bool userVerification)
        {
            byte* data = null;
            try
            {
                uint size = 0;
                var read = userVerification ? _verificationKey : _operationKey;
                return read(&provider, &size, &data) == 0 && data != null && size is >= 8 and <= MaximumKeyBytes
                    ? new ReadOnlySpan<byte>(data, (int)size).ToArray() : null;
            }
            finally { if (data != null) _freeKey(data); }
        }

        private const int NotImplemented = unchecked((int)0x80004001);
        private const int NotSupported = unchecked((int)0x80090029);
        private const int Win32NotSupported = unchecked((int)0x80070032);

        private bool IsImplemented()
        {
            byte emptyMap = 0xa0;
            NativeMakeCredential* create = null;
            NativeGetAssertion* get = null;
            try
            {
                var createResult = DecodeMakeCredential(1, &emptyMap, &create);
                if (createResult is NotImplemented or NotSupported or Win32NotSupported) return false;
                var getResult = DecodeGetAssertion(1, &emptyMap, &get);
                return getResult is not (NotImplemented or NotSupported or Win32NotSupported);
            }
            finally
            {
                if (create != null) FreeMakeCredential(create);
                if (get != null) FreeGetAssertion(get);
            }
        }

        internal static Broker? Load()
        {
            foreach (var name in new[] { "webauthnplugin.dll", "webauthn.dll" })
            {
                if (!NativeLibrary.TryLoad(name, Assembly.GetExecutingAssembly(), DllImportSearchPath.System32, out var library)) continue;
                try
                {
                    var broker = new Broker(library);
                    if (broker.IsImplemented()) return broker;
                }
                catch (EntryPointNotFoundException) { }
                NativeLibrary.Free(library);
            }
            return null;
        }
    }
}
