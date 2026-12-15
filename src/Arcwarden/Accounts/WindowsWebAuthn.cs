using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal static partial class WindowsWebAuthn
{
    private const int Cancelled = unchecked((int)0x800704C7);
    private const int UserCancelled = unchecked((int)0x80090036);
    private const int MaximumOutputSize = 65_536;
    private static int _operationPending;
    private static readonly Lazy<bool> PrfSupport = new(() =>
    {
        try { return WebAuthNGetApiVersionNumber() >= 6; }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException) { return false; }
    });

    internal static bool SupportsPrf => PrfSupport.Value;

    internal static async Task<VerificationCode?> GetResponseAsync(Window window, WebAuthnRequest challenge, CancellationToken cancellation)
    {
        using var assertion = await GetAssertionAsync(window, challenge, cancellation).ConfigureAwait(false);
        return assertion is null ? null : new VerificationCode(assertion.Json, (int)TwoFactorMethod.WebAuthn);
    }

    internal static Task<WebAuthnAssertion?> GetAssertionAsync(Window window, WebAuthnRequest challenge, CancellationToken cancellation)
    {
        var owner = WinRT.Interop.WindowNative.GetWindowHandle(window);
        return RunCredentialPromptAsync(ct => GetResponse(owner, challenge, ct), challenge.TimeoutMilliseconds, cancellation);
    }

    private static async Task<T?> RunCredentialPromptAsync<T>(Func<CancellationToken, T?> prompt, uint timeout,
        CancellationToken cancellation) where T : class
    {
        cancellation.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(timeout));
        var operationCancellation = deadline.Token;
        if (Interlocked.CompareExchange(ref _operationPending, 1, 0) != 0)
            throw new COMException("A Windows WebAuthn operation is still active.");

        var operation = Task.Run(() =>
        {
            try { return prompt(operationCancellation); }
            finally { Volatile.Write(ref _operationPending, 0); }
        });
        try { return await operation.WaitAsync(operationCancellation).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            _ = DisposeLatePromptAsync(operation);
            if (cancellation.IsCancellationRequested) throw;
            throw new COMException("Windows WebAuthn verification timed out.");
        }
    }

    private static async Task DisposeLatePromptAsync<T>(Task<T?> operation) where T : class
    {
        try
        {
            if (await operation.ConfigureAwait(false) is IDisposable result) result.Dispose();
        }
        catch (Exception error) when (error is OperationCanceledException or COMException or BitwardenException
            or DllNotFoundException or EntryPointNotFoundException) { }
    }

    private static unsafe WebAuthnAssertion? GetResponse(nint owner, WebAuthnRequest challenge, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (owner == 0 || WebAuthNGetCancellationId(out var operationId) != 0)
            throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
        using var cancellationRegistration = cancellation.Register(() =>
        {
            // The broker may block when cancelling. Do not call it from the UI thread.
            _ = Task.Run(() => WebAuthNCancelCurrentOperation(in operationId));
        });

        var credentials = stackalloc Credential[challenge.CredentialIds.Length];
        var combinedIds = new byte[challenge.CredentialIds.Sum(id => id.Length)];
        var cancellationId = operationId;
        int usedAppId = 0;
        // Windows applies the WebAuthn PRF domain separator to this input when the raw HMAC flag is clear.
        var prfInput = challenge.Passkey && SupportsPrf
            ? SHA256.HashData("passwordless-login"u8) : null;
        fixed (byte* ids = combinedIds, clientJson = challenge.ClientData, salt = prfInput)
        fixed (char* publicKey = "public-key", algorithm = "SHA-256", appId = challenge.AppId)
        {
            var offset = 0;
            for (var index = 0; index < challenge.CredentialIds.Length; index++)
            {
                var id = challenge.CredentialIds[index];
                id.CopyTo(combinedIds.AsSpan(offset));
                credentials[index] = new()
                {
                    Version = 1,
                    IdLength = (uint)id.Length,
                    Id = (nint)(ids + offset),
                    Type = (nint)publicKey,
                };
                offset += id.Length;
            }

            var data = new ClientData
            {
                Version = 1,
                Length = (uint)challenge.ClientData.Length,
                Json = (nint)clientJson,
                HashAlgorithm = (nint)algorithm,
            };
            var prfSalt = new HmacSalt { FirstLength = prfInput is null ? 0u : 32u, First = (nint)salt };
            var prfValues = new HmacSaltValues { GlobalSalt = (nint)(&prfSalt) };
            var options = new AssertionOptions
            {
                Version = prfInput is null ? 3u : 6u,
                Timeout = challenge.TimeoutMilliseconds,
                Credentials = new() { Count = (uint)challenge.CredentialIds.Length,
                    Values = challenge.CredentialIds.Length == 0 ? 0 : (nint)credentials },
                UserVerification = challenge.UserVerification,
                AppId = (nint)appId,
                UsedAppId = appId is null ? 0 : (nint)(&usedAppId),
                CancellationId = (nint)(&cancellationId),
                PrfSaltValues = prfInput is null ? 0 : (nint)(&prfValues),
            };
            cancellation.ThrowIfCancellationRequested();

            var result = WebAuthNAuthenticatorGetAssertion(owner, challenge.RelyingPartyId, in data, in options, out var assertion);
            try
            {
                cancellation.ThrowIfCancellationRequested();
                if (result is Cancelled or UserCancelled) return null;
                if (result != 0 || assertion == 0)
                    throw new COMException("Windows WebAuthn assertion failed.", result);

                var value = Marshal.PtrToStructure<Assertion>(assertion);
                var credentialId = Read(value.Credential.Id, value.Credential.IdLength);
                var json = challenge.SerializeAssertion(credentialId,
                    Read(value.AuthenticatorData, value.AuthenticatorDataLength), Read(value.Signature, value.SignatureLength),
                    value.UserIdLength == 0 ? null : Read(value.UserId, value.UserIdLength), usedAppId != 0);
                byte[]? prf = null;
                if (prfInput is not null && value.Version >= 3)
                {
                    var output = Marshal.PtrToStructure<AssertionWithPrf>(assertion).HmacSecret;
                    if (output != 0)
                    {
                        var first = Marshal.PtrToStructure<HmacSalt>(output);
                        if (first.FirstLength == 32) prf = Read(first.First, first.FirstLength);
                    }
                }
                return new(json, prf, challenge, credentialId);
            }
            finally
            {
                if (assertion != 0) WebAuthNFreeAssertion(assertion);
            }
        }
    }

    private static byte[] Read(nint address, uint length)
    {
        if (address == 0 || length is 0 or > MaximumOutputSize)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        var bytes = new byte[(int)length];
        Marshal.Copy(address, bytes, 0, bytes.Length);
        return bytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credential
    {
        public uint Version;
        public uint IdLength;
        public nint Id;
        public nint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeList
    {
        public uint Count;
        public nint Values;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ClientData
    {
        public uint Version;
        public uint Length;
        public nint Json;
        public nint HashAlgorithm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AssertionOptions
    {
        public uint Version;
        public uint Timeout;
        public NativeList Credentials;
        public NativeList Extensions;
        public uint Attachment;
        public uint UserVerification;
        public uint Flags;
        public nint AppId;
        public nint UsedAppId;
        public nint CancellationId;
        public nint AllowCredentialList;
        public uint LargeBlobOperation;
        public uint LargeBlobLength;
        public nint LargeBlob;
        public nint PrfSaltValues;
        public int PrivateBrowsing;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HmacSalt
    {
        public uint FirstLength;
        public nint First;
        public uint SecondLength;
        public nint Second;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HmacSaltValues
    {
        public nint GlobalSalt;
        public uint CredentialCount;
        public nint Credentials;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Assertion
    {
        public uint Version;
        public uint AuthenticatorDataLength;
        public nint AuthenticatorData;
        public uint SignatureLength;
        public nint Signature;
        public Credential Credential;
        public uint UserIdLength;
        public nint UserId;
    }

    // Extension of the version-1 response through version 3.
    [StructLayout(LayoutKind.Sequential)]
    private struct AssertionWithPrf
    {
        public Assertion Base;
        public NativeList Extensions;
        public uint LargeBlobLength;
        public nint LargeBlob;
        public uint LargeBlobStatus;
        public nint HmacSecret;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll")]
    private static partial uint WebAuthNGetApiVersionNumber();

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll")]
    private static partial int WebAuthNGetCancellationId(out Guid cancellationId);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll")]
    private static partial int WebAuthNCancelCurrentOperation(in Guid cancellationId);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int WebAuthNAuthenticatorGetAssertion(nint owner, string rpId, in ClientData clientData,
        in AssertionOptions options, out nint assertion);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [LibraryImport("webauthn.dll")]
    private static partial void WebAuthNFreeAssertion(nint assertion);
}
