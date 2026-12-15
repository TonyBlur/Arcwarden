using System.Runtime.InteropServices;
using Arcwarden.Core;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal static partial class WindowsWebAuthn
{
    internal static bool SupportsEnrollment
    {
        get
        {
            try { return WebAuthNGetApiVersionNumber() >= 1; }
            catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException) { return false; }
        }
    }

    internal static Task<PasskeyAttestation?> CreateCredentialAsync(Window window, WebAuthnCreationRequest challenge,
        CancellationToken cancellation)
    {
        var owner = WinRT.Interop.WindowNative.GetWindowHandle(window);
        return RunCredentialPromptAsync(ct => MakeCredential(owner, challenge, ct), challenge.TimeoutMilliseconds, cancellation);
    }

    private static unsafe PasskeyAttestation? MakeCredential(nint owner, WebAuthnCreationRequest challenge, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (owner == 0 || WebAuthNGetCancellationId(out var operationId) != 0)
            throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
        using var registration = cancellation.Register(() => _ = Task.Run(() => WebAuthNCancelCurrentOperation(in operationId)));

        var combinedIds = new byte[challenge.ExcludedCredentials.Sum(id => id.Length)];
        var excluded = stackalloc Credential[challenge.ExcludedCredentials.Length];
        var algorithms = stackalloc CredentialParameter[challenge.Algorithms.Length];
        var prf = SupportsPrf;
        var cancellationId = operationId;
        fixed (byte* id = challenge.UserId, clientJson = challenge.ClientData, ids = combinedIds)
        fixed (char* origin = challenge.Origin.IdnHost, name = challenge.AccountName, displayName = challenge.DisplayName,
            publicKey = "public-key", algorithm = "SHA-256")
        {
            var offset = 0;
            for (var index = 0; index < challenge.ExcludedCredentials.Length; index++)
            {
                var blocked = challenge.ExcludedCredentials[index];
                blocked.CopyTo(combinedIds, offset);
                excluded[index] = new Credential { Version = 1, Id = (nint)(ids + offset), IdLength = (uint)blocked.Length, Type = (nint)publicKey };
                offset += blocked.Length;
            }
            for (var index = 0; index < challenge.Algorithms.Length; index++)
                algorithms[index] = new CredentialParameter { Version = 1, Type = (nint)publicKey, Algorithm = challenge.Algorithms[index] };

            var rp = new RelyingParty { Version = 1, Id = (nint)origin, Name = (nint)origin };
            var user = new UserEntity { Version = 1, IdLength = (uint)challenge.UserId.Length, Id = (nint)id,
                Name = (nint)name, DisplayName = (nint)displayName };
            var parameters = new NativeList { Count = (uint)challenge.Algorithms.Length, Values = (nint)algorithms };
            var data = new ClientData { Version = 1, Length = (uint)challenge.ClientData.Length,
                Json = (nint)clientJson, HashAlgorithm = (nint)algorithm };
            var options = new MakeCredentialOptions
            {
                Version = prf ? 6u : 2u,
                Timeout = challenge.TimeoutMilliseconds,
                Exclude = new NativeList { Count = (uint)challenge.ExcludedCredentials.Length,
                    Values = challenge.ExcludedCredentials.Length == 0 ? 0 : (nint)excluded },
                Attachment = challenge.Attachment,
                RequireResidentKey = 1,
                UserVerification = 1,
                Attestation = 1,
                CancellationId = (nint)(&cancellationId),
                EnablePrf = prf ? 1 : 0,
            };
            cancellation.ThrowIfCancellationRequested();
            var result = WebAuthNAuthenticatorMakeCredential(owner, in rp, in user, in parameters, in data, in options, out var credential);
            try
            {
                cancellation.ThrowIfCancellationRequested();
                if (result is Cancelled or UserCancelled) return null;
                if (result != 0 || credential == 0) throw new COMException("Windows WebAuthn enrollment failed.", result);
                var value = Marshal.PtrToStructure<CredentialAttestation>(credential);
                var extras = value.Version >= 5 ? Marshal.PtrToStructure<CredentialAttestationExtensions>(credential) : default;
                return challenge.CreateAttestation(Read(value.CredentialId, value.CredentialIdLength),
                    Read(value.AuthenticatorData, value.AuthenticatorDataLength), Read(value.AttestationObject, value.AttestationObjectLength),
                    prf && extras.PrfEnabled != 0, extras.UsedTransport);
            }
            finally
            {
                if (credential != 0) WebAuthNFreeCredentialAttestation(credential);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RelyingParty
    {
        public uint Version;
        public nint Id, Name, Icon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UserEntity
    {
        public uint Version, IdLength;
        public nint Id, Name, Icon, DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialParameter
    {
        public uint Version;
        public nint Type;
        public int Algorithm;
    }

    // Windows WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS through version 6.
    [StructLayout(LayoutKind.Sequential)]
    private struct MakeCredentialOptions
    {
        public uint Version, Timeout;
        public NativeList Exclude, Extensions;
        public uint Attachment;
        public int RequireResidentKey;
        public uint UserVerification, Attestation, Flags;
        public nint CancellationId, ExtendedExclude;
        public uint EnterpriseAttestation, LargeBlobSupport;
        public int PreferResidentKey, PrivateBrowsing, EnablePrf;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialAttestation
    {
        public uint Version;
        public nint Format;
        public uint AuthenticatorDataLength;
        public nint AuthenticatorData;
        public uint AttestationLength;
        public nint Attestation;
        public uint DecodeType;
        public nint Decoded;
        public uint AttestationObjectLength;
        public nint AttestationObject;
        public uint CredentialIdLength;
        public nint CredentialId;
    }

    // Windows WEBAUTHN_CREDENTIAL_ATTESTATION through version 5.
    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialAttestationExtensions
    {
        public CredentialAttestation Base;
        public NativeList Extensions;
        public uint UsedTransport;
        public int EnterpriseAttestation, LargeBlobSupported, ResidentKey, PrfEnabled;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll")]
    private static partial int WebAuthNAuthenticatorMakeCredential(nint owner, in RelyingParty rp, in UserEntity user,
        in NativeList algorithms, in ClientData clientData, in MakeCredentialOptions options, out nint credential);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll")]
    private static partial void WebAuthNFreeCredentialAttestation(nint credential);
}
