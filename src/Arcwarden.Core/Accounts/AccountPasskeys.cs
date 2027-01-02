using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal enum AccountPasskeyEncryption { Enabled, Available, Unsupported, Unknown }
internal sealed record AccountPasskey(Guid Id, string Name, AccountPasskeyEncryption Encryption);
internal sealed class PasskeyEnrollment(VaultSession session, long epoch, string token, WebAuthnCreationRequest request)
{
    private int _used;
    internal VaultSession Session => session;
    internal long Epoch => epoch;
    internal string Token => token;
    internal WebAuthnCreationRequest Request => request;
    internal bool Consume() => Interlocked.Exchange(ref _used, 1) == 0;
}

public sealed partial class VaultSession
{
    internal bool CanListAccountPasskeys
    {
        get { lock (_state) return _viewActive && _key is not null && !_offline && WebAuthnRequest.WebVaultUri(_account) is not null; }
    }

    internal bool CanEnrollAccountPasskey => CanListAccountPasskeys && HasMasterPassword;

    internal Task<AccountPasskey[]> ReadAccountPasskeysAsync(CancellationToken cancellation)
    {
        long epoch;
        lock (_state)
        {
            if (!CanListAccountPasskeys) throw new BitwardenException(BitwardenProblem.PasskeyUnavailable);
            epoch = _itemAccessEpoch;
        }
        return WithAccessAsync(async token =>
        {
            var credentials = await _client.ReadAccountPasskeysAsync(_account, token, cancellation).ConfigureAwait(false);
            lock (_state) RequirePasskeyEnrollmentView(epoch);
            return credentials;
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }

    internal async Task<PasskeyEnrollment> BeginPasskeyEnrollmentAsync(string password, CancellationToken cancellation)
    {
        long epoch;
        lock (_state)
        {
            if (!CanEnrollAccountPasskey) throw new BitwardenException(BitwardenProblem.PasskeyUnavailable);
            epoch = _itemAccessEpoch;
        }
        if (!await VerifyMasterPasswordAsync(password, cancellation).ConfigureAwait(false))
            throw new BitwardenException(BitwardenProblem.SignInRejected);

        return await WithAccessAsync(async accessToken =>
        {
            lock (_state) RequirePasskeyEnrollmentView(epoch);
            var (token, request) = await _client.GetPasskeyEnrollmentAsync(_account, UserId, accessToken, password, cancellation)
                .ConfigureAwait(false);
            lock (_state) RequirePasskeyEnrollmentView(epoch);
            return new PasskeyEnrollment(this, epoch, token, request);
        }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
    }

    internal WebAuthnRequest? GetEnrollmentPrfRequest(PasskeyEnrollment enrollment, PasskeyAttestation attestation)
    {
        lock (_state)
        {
            if (!ReferenceEquals(this, enrollment.Session) || !ReferenceEquals(attestation.Request, enrollment.Request)
                || !attestation.SupportsPrf) return null;
            RequirePasskeyEnrollmentView(enrollment.Epoch);
            return WebAuthnRequest.CreatePasskeyUnlock(_account, [attestation.CredentialId]);
        }
    }

    internal async Task<AccountPasskey> FinishPasskeyEnrollmentAsync(PasskeyEnrollment enrollment, PasskeyAttestation attestation,
        string name, WebAuthnRequest? prfRequest, WebAuthnAssertion? assertion, CancellationToken cancellation)
    {
        name = name.Trim();
        if (!ReferenceEquals(enrollment.Session, this) || !ReferenceEquals(attestation.Request, enrollment.Request)
            || !IsPasskeyNameValid(name)
            || prfRequest is not null && (!attestation.SupportsPrf || assertion?.PrfOutput is not { Length: 32 }
                || !ReferenceEquals(assertion.Request, prfRequest) || assertion.CredentialId is not { } id
                || !id.AsSpan().SequenceEqual(attestation.CredentialId))
            || !enrollment.Consume()) throw new VaultInputException();

        JsonObject payload = new()
        {
            ["name"] = name,
            ["token"] = enrollment.Token,
            ["deviceResponse"] = attestation.Response,
            ["supportsPrf"] = attestation.SupportsPrf,
        };
        if (prfRequest is not null)
        {
            byte[] userKey;
            lock (_state)
            {
                RequirePasskeyEnrollmentView(enrollment.Epoch);
                userKey = RequireVaultKey();
            }
            try
            {
                await Task.Run(() => AddPasskeyKeySet(payload, userKey, assertion!.PrfOutput!), cancellation).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }

        return await WithAccessAsync(async token =>
        {
            lock (_state) RequirePasskeyEnrollmentView(enrollment.Epoch);
            return await _client.SaveAccountPasskeyAsync(_account, token, payload, cancellation).ConfigureAwait(false);
        }, cancellation, allowV2: true, accessEpoch: enrollment.Epoch).ConfigureAwait(false);
    }

    internal static bool IsPasskeyNameValid(string name) => name.Trim().Length is > 0 and <= 50 && !name.Any(char.IsControl);

    private void RequirePasskeyEnrollmentView(long epoch)
    {
        if (!_viewActive || _key is null || _offline || _itemAccessEpoch != epoch) throw new VaultInputException();
    }

    private static void AddPasskeyKeySet(JsonObject payload, byte[] userKey, byte[] prf)
    {
        Span<byte> wrapping = stackalloc byte[64];
        byte[]? privateKey = null;
        try
        {
            using var rsa = RSA.Create(2048);
            BitwardenCrypto.StretchMasterKey(prf, wrapping);
            privateKey = rsa.ExportPkcs8PrivateKey();
            payload["encryptedPrivateKey"] = BitwardenCrypto.EncryptMessage(privateKey, wrapping);
            var publicKey = rsa.ExportSubjectPublicKeyInfo();
            payload["encryptedPublicKey"] = userKey.Length > 64
                ? BitwardenCoseCrypto.EncryptOctetStream(publicKey, userKey)
                : BitwardenCrypto.EncryptMessage(publicKey, userKey);
            payload["encryptedUserKey"] = "3." + Convert.ToBase64String(rsa.Encrypt(userKey, RSAEncryptionPadding.OaepSHA256));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapping);
            if (privateKey is not null) CryptographicOperations.ZeroMemory(privateKey);
        }
    }
}

internal sealed class PasskeyEnrollmentUnconfirmedException(Exception error)
    : Exception("Reload the account passkeys to verify registration.", error);

public sealed partial class BitwardenClient
{
    internal const int MaximumAccountPasskeys = 5;

    internal async Task<AccountPasskey[]> ReadAccountPasskeysAsync(AccountProfile account, string token, CancellationToken cancellation)
    {
        var body = await SendAccountPasskeyRequestAsync(account, token, HttpMethod.Get, "webauthn", null, cancellation).ConfigureAwait(false);
        if (body.Field("data") is not { ValueKind: JsonValueKind.Array } data || data.GetArrayLength() > MaximumAccountPasskeys)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        var credentials = data.EnumerateArray().Select(ReadAccountPasskey).ToArray();
        if (credentials.Select(passkey => passkey.Id).Distinct().Count() != credentials.Length)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return credentials;
    }

    internal async Task<(string Token, WebAuthnCreationRequest Request)> GetPasskeyEnrollmentAsync(AccountProfile account, Guid userId,
        string token, string password, CancellationToken cancellation)
    {
        var kdf = await PreloginAsync(account, account.Email.Trim().ToLowerInvariant(), cancellation).ConfigureAwait(false);
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        byte[]? masterKey = null;
        string hash;
        try
        {
            masterKey = await BitwardenCrypto.DeriveMasterKeyAsync(passwordBytes, kdf).ConfigureAwait(false);
            hash = PasswordAuthenticationHash(masterKey, passwordBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
        }
        var result = await SendAccountPasskeyRequestAsync(account, token, HttpMethod.Post, "webauthn/attestation-options",
            new JsonObject { ["masterPasswordHash"] = hash }, cancellation).ConfigureAwait(false);
        if (result.Text("token") is not { Length: > 0 and <= 32_768 } challenge)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return (challenge, WebAuthnCreationRequest.Parse(account, userId, result.Object("options")));
    }

    internal async Task<AccountPasskey> SaveAccountPasskeyAsync(AccountProfile account, string token, JsonObject payload,
        CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        try
        {
            var result = await SendAccountPasskeyRequestAsync(account, token, HttpMethod.Post, "webauthn", payload, cancellation)
                .ConfigureAwait(false);
            return ReadAccountPasskey(result);
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or JsonException
            || error is BitwardenException { Problem: BitwardenProblem.InvalidServerResponse }
            || error is HttpRequestException network && (network.StatusCode is null || (int)network.StatusCode >= 500))
        {
            throw new PasskeyEnrollmentUnconfirmedException(error);
        }
    }

    private async Task<JsonElement> SendAccountPasskeyRequestAsync(AccountProfile account, string token, HttpMethod method,
        string path, JsonObject? payload, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(method, Api(account, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        if (payload is not null) request.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(_http.Timeout);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
            throw new BitwardenException(BitwardenProblem.PasskeyUnavailable);
        return await ReadAsync(response, deadline.Token, maximumBytes: 256 * 1024).ConfigureAwait(false);
    }

    private static AccountPasskey ReadAccountPasskey(JsonElement data)
    {
        if (!Guid.TryParse(data.Text("id"), out var id) || id == Guid.Empty
            || data.Text("name") is not { Length: > 0 and <= 256 } name || name.Any(char.IsControl))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        var encryption = data.Field("prfStatus") is { ValueKind: JsonValueKind.Number } status && status.TryGetInt32(out var value)
            ? value switch { 0 => AccountPasskeyEncryption.Enabled, 1 => AccountPasskeyEncryption.Available,
                2 => AccountPasskeyEncryption.Unsupported, _ => AccountPasskeyEncryption.Unknown }
            : AccountPasskeyEncryption.Unknown;
        return new(id, name, encryption);
    }
}
