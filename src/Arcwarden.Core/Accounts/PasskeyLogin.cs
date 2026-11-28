using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed record PasskeyLoginChallenge(AccountProfile Environment, string Token, WebAuthnRequest Request);

internal sealed class WebAuthnAssertion(string json, byte[]? prfOutput = null,
    WebAuthnRequest? request = null, byte[]? credentialId = null) : IDisposable
{
    internal string Json => json;
    internal WebAuthnRequest? Request => request;
    internal byte[]? CredentialId => credentialId;
    internal byte[]? PrfOutput { get; private set; } = prfOutput;
    public void Dispose()
    {
        if (PrfOutput is { } output) CryptographicOperations.ZeroMemory(output);
        PrfOutput = null;
    }
}

public sealed partial class BitwardenClient
{
    internal async Task<PasskeyLoginChallenge> BeginPasskeyLoginAsync(AccountProfile environment, CancellationToken cancellation)
    {
        if (AccountProfile.GetServerUrl(environment.Server, environment.ServerUrl) != environment.ServerUrl
            || environment.Endpoints is { } endpoints && (environment.Server != AccountServer.SelfHosted
                || !endpoints.TryNormalize(out var normalized) || normalized != endpoints))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        using var request = new HttpRequestMessage(HttpMethod.Get, Identity(environment, "accounts/webauthn/assertion-options"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
            throw new BitwardenException(BitwardenProblem.PasskeyUnavailable);
        var options = await ReadAsync(response, cancellation).ConfigureAwait(false);
        if (options.Text("token") is not { Length: > 0 and <= 32768 } token
            || WebAuthnRequest.Parse(environment, options.Field("options"), passkey: true) is not { } webAuthn)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return new(environment, token, webAuthn);
    }

    internal async Task<AuthenticatedVaultUnlock> AuthenticatePasskeyAsync(PasskeyLoginChallenge challenge,
        Guid device, WebAuthnAssertion assertion, CancellationToken cancellation)
    {
        var environment = challenge.Environment;
        var form = new Dictionary<string, string>
        {
            ["client_id"] = "desktop", ["scope"] = "api offline_access", ["grant_type"] = "webauthn",
            ["token"] = challenge.Token, ["deviceResponse"] = assertion.Json,
            ["deviceIdentifier"] = device.ToString(), ["deviceType"] = "6", ["deviceName"] = "Arcwarden for Windows",
        };
        var tokens = await TokenAsync(environment, form, environment.Email.Length == 0 ? null : environment.Email.ToLowerInvariant(),
            cancellation).ConfigureAwait(false);
        if (tokens.Field("forcePasswordReset").ValueKind == JsonValueKind.True)
            throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
        var access = tokens.Text("access_token");
        if (access is not { Length: > 0 }) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        var profile = await ReadAuthorizedApiAsync(environment, access, "accounts/profile", 1024 * 1024, cancellation).ConfigureAwait(false);
        if (!Guid.TryParse(profile.Text("id"), out var userId) || userId == Guid.Empty
            || profile.Text("email") is not { Length: > 0 and <= 254 } email || !AccountProfile.IsEmailValid(email))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        if (environment.Email.Length != 0 && !StringComparer.OrdinalIgnoreCase.Equals(email, environment.Email))
            throw new BitwardenException(BitwardenProblem.PasskeyAccountMismatch);

        var decryption = tokens.Object("userDecryptionOptions");
        var prf = decryption.Object("webAuthnPrfOption");
        var encryptedKey = prf.Text("encryptedUserKey");
        var encryptedPrivate = prf.Text("encryptedPrivateKey");
        var account = environment with { Email = email };
        var expiry = DateTimeOffset.UtcNow.AddMinutes(10);
        if (assertion.PrfOutput is { } output && encryptedKey is not null && encryptedPrivate is not null)
        {
            var key = OpenPasskeyUserKey(encryptedPrivate, encryptedKey, output);
            try
            {
                cancellation.ThrowIfCancellationRequested();
                return new(account, tokens, expiry, userId, ProcessProtectedKey.Seal(key) ?? throw new CryptographicException());
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        if (!HasMasterPasswordEnvelope(tokens)) throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
        return new(account, tokens, expiry, userId);
    }

    internal static bool SupportsPasskeyEnvelope(string encryptedPrivate, string encryptedKey) =>
        encryptedPrivate.Length is > 2 and <= 16 * 1024 && encryptedPrivate.StartsWith("2.", StringComparison.Ordinal)
        && encryptedKey.Length is >= 3 and <= 1024 && encryptedKey[1] == '.' && encryptedKey[0] is '3' or '4';

    internal static byte[] OpenPasskeyUserKey(string encryptedPrivate, string encryptedKey, byte[] output)
    {
        if (output.Length != 32 || !SupportsPasskeyEnvelope(encryptedPrivate, encryptedKey))
            throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
        Span<byte> wrappingKey = stackalloc byte[64];
        byte[]? privateKey = null;
        try
        {
            BitwardenCrypto.StretchMasterKey(output, wrappingKey);
            privateKey = BitwardenCrypto.Decrypt(encryptedPrivate, wrappingKey);
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(privateKey, out var consumed);
            var ciphertext = Convert.FromBase64String(encryptedKey[2..]);
            if (consumed != privateKey.Length || rsa.KeySize < 2048 || ciphertext.Length != rsa.KeySize / 8)
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var key = rsa.Decrypt(ciphertext, encryptedKey[0] == '3' ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1);
            try
            {
                if (key.Length is not (32 or 64)) BitwardenCoseCrypto.ValidateKey(key);
                return key;
            }
            catch { CryptographicOperations.ZeroMemory(key); throw; }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
            if (privateKey is not null) CryptographicOperations.ZeroMemory(privateKey);
        }
    }
}
