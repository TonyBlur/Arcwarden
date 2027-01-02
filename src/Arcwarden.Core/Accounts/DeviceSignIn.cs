using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed class DeviceApprovalSignal : IDisposable
{
    private readonly SemaphoreSlim _changed = new(0, 1);
    private int _connected;

    internal void SetConnected(bool connected)
    {
        var value = connected ? 1 : 0;
        if (Interlocked.Exchange(ref _connected, value) != value) Pulse();
    }

    internal void Pulse()
    {
        try { _changed.Release(); }
        catch (SemaphoreFullException) { }
    }

    internal Task WaitAsync(TimeSpan fallback, CancellationToken cancellation) =>
        _changed.WaitAsync(Volatile.Read(ref _connected) != 0 ? TimeSpan.FromSeconds(45) : fallback, cancellation);

    public void Dispose() => _changed.Dispose();
}

internal sealed class DeviceSignInAttempt(AccountProfile account, Guid deviceId, Guid id, string accessCode,
    string publicKey, RSA privateKey) : IDisposable
{
    private readonly object _gate = new();
    private RSA? _privateKey = privateKey;
    private string? _accessCode = accessCode;
    private ProcessProtectedKey? _approvedKey;
    internal AccountProfile Account { get; } = account;
    internal Guid DeviceId { get; } = deviceId;
    internal Guid Id { get; } = id;
    internal string PublicKey { get; } = publicKey;
    internal DateTimeOffset Deadline { get; } = DateTimeOffset.UtcNow.AddMinutes(15);

    internal string Fingerprint(IReadOnlyList<string> words) =>
        BitwardenFingerprint.Create(Convert.FromBase64String(PublicKey), Account.Email, words);

    internal string AccessCode()
    {
        lock (_gate)
            return _accessCode is { } code && DateTimeOffset.UtcNow < Deadline
                ? code : throw new BitwardenException(BitwardenProblem.DeviceLoginExpired);
    }

    internal void Accept(string envelope, CancellationToken cancellation)
    {
        lock (_gate)
        {
            cancellation.ThrowIfCancellationRequested();
            _ = AccessCode();
            if (_privateKey is not { } privateKey) throw new BitwardenException(BitwardenProblem.DeviceLoginExpired);
            if (envelope.Length is < 3 or > 512 || envelope[1] != '.' || envelope[0] is not ('3' or '4'))
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            byte[] ciphertext;
            try { ciphertext = Convert.FromBase64String(envelope[2..]); }
            catch (FormatException) { throw new BitwardenException(BitwardenProblem.InvalidServerResponse); }
            if (ciphertext.Length != privateKey.KeySize / 8)
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var key = privateKey.Decrypt(ciphertext, envelope[0] == '3'
                ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1);
            try
            {
                _approvedKey = ProcessProtectedKey.Seal(key) ?? throw new CryptographicException();
                _privateKey.Dispose();
                _privateKey = null;
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
    }

    internal byte[] OpenApprovedKey()
    {
        lock (_gate)
        {
            _ = AccessCode();
            return _approvedKey?.Open() ?? throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _accessCode = null;
            _privateKey?.Dispose();
            _privateKey = null;
            _approvedKey?.Dispose();
            _approvedKey = null;
        }
    }
}

public sealed partial class BitwardenClient
{
    private const int DeviceRequestBodyLimit = 16 * 1024;

    internal async Task<DeviceSignInAttempt> StartDeviceSignInAsync(AccountProfile account, Guid device,
        CancellationToken cancellation)
    {
        if (!account.IsValid() || device == Guid.Empty) throw new ArgumentException(nameof(account));
        account = account with { Email = account.Email.Trim().ToLowerInvariant() };
        using var known = DeviceSignInRequest(account, device, HttpMethod.Get, "devices/knowndevice");
        known.Headers.Add("X-Device-Identifier", device.ToString("D"));
        known.Headers.Add("X-Request-Email", Base64Url.EncodeToString(Encoding.UTF8.GetBytes(account.Email)));
        using var recognized = await _http.SendAsync(known, HttpCompletionOption.ResponseHeadersRead, cancellation)
            .ConfigureAwait(false);
        if (recognized.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
            throw new BitwardenException(BitwardenProblem.UnknownLoginDevice);
        var deviceStatus = await ReadAsync(recognized, cancellation, maximumBytes: DeviceRequestBodyLimit).ConfigureAwait(false);
        if (deviceStatus.ValueKind == JsonValueKind.False)
            throw new BitwardenException(BitwardenProblem.UnknownLoginDevice);
        if (deviceStatus.ValueKind != JsonValueKind.True)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);

        var privateKey = await Task.Run(() => RSA.Create(2048), cancellation).ConfigureAwait(false);
        try
        {
            var publicKey = Convert.ToBase64String(privateKey.ExportSubjectPublicKeyInfo());
            var entropy = RandomNumberGenerator.GetBytes(24);
            string code;
            try { code = Base64Url.EncodeToString(entropy); }
            finally { CryptographicOperations.ZeroMemory(entropy); }
            using var create = DeviceSignInRequest(account, device, HttpMethod.Post, "auth-requests", new JsonObject
            {
                ["email"] = account.Email,
                ["deviceIdentifier"] = device,
                ["publicKey"] = publicKey,
                ["type"] = 0,
                ["accessCode"] = code,
            });
            using var posted = await _http.SendAsync(create, HttpCompletionOption.ResponseHeadersRead, cancellation)
                .ConfigureAwait(false);
            var body = await ReadAsync(posted, cancellation, maximumBytes: DeviceRequestBodyLimit).ConfigureAwait(false);
            if (!Guid.TryParse(body.Text("id"), out var id) || id == Guid.Empty || body.Text("publicKey") != publicKey ||
                !DeviceRequestMatches(body, publicKey, device) || !DeviceRequestPending(body))
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            return new(account, device, id, code, publicKey, privateKey);
        }
        catch
        {
            privateKey.Dispose();
            throw;
        }
    }

    internal async Task WaitForDeviceApprovalAsync(DeviceSignInAttempt attempt, CancellationToken cancellation,
        TimeSpan? interval = null, DeviceApprovalSignal? signal = null)
    {
        var limit = attempt.Deadline - DateTimeOffset.UtcNow;
        if (limit <= TimeSpan.Zero) throw new BitwardenException(BitwardenProblem.DeviceLoginExpired);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(limit);
        var cadence = interval ?? TimeSpan.FromSeconds(5);
        var retryAfter = TimeSpan.Zero;
        try
        {
            while (true)
            {
                if (retryAfter > TimeSpan.Zero)
                    await Task.Delay(retryAfter, deadline.Token).ConfigureAwait(false);
                else if (signal is null)
                    await Task.Delay(cadence, deadline.Token).ConfigureAwait(false);
                else
                    await signal.WaitAsync(cadence, deadline.Token).ConfigureAwait(false);
                using var poll = DeviceSignInRequest(attempt.Account, attempt.DeviceId, HttpMethod.Get,
                    $"auth-requests/{attempt.Id:D}/response?code={Uri.EscapeDataString(attempt.AccessCode())}");
                using var response = await _http.SendAsync(poll, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
                    .ConfigureAwait(false);
                if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
                    throw new BitwardenException(BitwardenProblem.DeviceLoginExpired);
                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    var retry = response.Headers.RetryAfter;
                    var suggested = retry?.Delta ?? retry?.Date - DateTimeOffset.UtcNow ?? TimeSpan.FromSeconds(20);
                    retryAfter = suggested < cadence ? cadence : suggested > limit ? limit : suggested;
                    continue;
                }
                if (response.StatusCode == HttpStatusCode.BadRequest && attempt.Account.Server == AccountServer.SelfHosted
                    && await IsMissingSelfHostedDeviceRequestAsync(response, deadline.Token).ConfigureAwait(false))
                    throw new BitwardenException(BitwardenProblem.DeviceLoginExpired);
                var body = await ReadAsync(response, deadline.Token, maximumBytes: DeviceRequestBodyLimit).ConfigureAwait(false);
                if (!Guid.TryParse(body.Text("id"), out var id) || id != attempt.Id ||
                    !DeviceRequestMatches(body, attempt.PublicKey, attempt.DeviceId))
                    throw new BitwardenException(BitwardenProblem.InvalidServerResponse);

                if (body.Field("requestApproved").ValueKind == JsonValueKind.True)
                {
                    if (body.Text("key") is not { Length: > 0 } sealedKey)
                        throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                    attempt.Accept(sealedKey, deadline.Token);
                    return;
                }
                if (!DeviceRequestPending(body)) throw new BitwardenException(BitwardenProblem.DeviceLoginExpired);
                retryAfter = TimeSpan.Zero;
                // Notifications only wake the authenticated read, and bursts cannot drive unbounded reads.
                if (signal is not null) await Task.Delay(TimeSpan.FromSeconds(1), deadline.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new BitwardenException(BitwardenProblem.DeviceLoginExpired); }
    }

    internal async Task<VaultSession> SignInWithDeviceAsync(AccountProfile account, DeviceSignInAttempt attempt,
        VerificationCode? verification, CancellationToken cancellation)
    {
        if (!account.IsValid() || !account.Matches(attempt.Account.Email, attempt.Account.ServerUrl) ||
            account.Server != attempt.Account.Server || account.Endpoints != attempt.Account.Endpoints)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        var key = attempt.OpenApprovedKey();
        try
        {
            cancellation.ThrowIfCancellationRequested();
            var email = attempt.Account.Email;
            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["client_id"] = "desktop",
                ["scope"] = "api offline_access",
                ["username"] = email,
                ["deviceType"] = "6",
                ["deviceIdentifier"] = attempt.DeviceId.ToString("D"),
                ["deviceName"] = "Arcwarden for Windows",
                ["password"] = attempt.AccessCode(),
                ["authRequest"] = attempt.Id.ToString("D"),
            };
            if (verification?.Provider is { } provider)
            {
                form["twoFactorProvider"] = provider.ToString(CultureInfo.InvariantCulture);
                form["twoFactorToken"] = verification.Value;
                form["twoFactorRemember"] = "0";
            }
            else if (verification is not null) form["newDeviceOtp"] = verification.Value;

            var tokens = await TokenAsync(account, form, email, cancellation).ConfigureAwait(false);
            var unlock = tokens.Object("userDecryptionOptions").Object("masterPasswordUnlock");
            if (tokens.Field("forcePasswordReset").ValueKind == JsonValueKind.True)
                throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
            var accessToken = tokens.Text("access_token") ?? throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var requiresV2 = key.Length > 64;
            if (requiresV2) VerifyV2KeyId(unlock, "containedKeyId", key);
            var (snapshot, v2Keys) = await FetchAuthenticatedVaultAsync(account, accessToken, requiresV2, cancellation).ConfigureAwait(false);
            if (requiresV2) VerifyV2KeyId(snapshot.Body.Object("userDecryption"), "userKeyId", key);
            var snapshotWrap = SnapshotWrappedKey(snapshot);
            var wrapped = unlock.Text("masterKeyEncryptedUserKey") ?? tokens.Text("key") ?? snapshotWrap
                ?? throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
            if (snapshotWrap is not null && snapshotWrap != wrapped)
                throw new BitwardenException(BitwardenProblem.SessionExpired);
            if (unlock.ValueKind != JsonValueKind.Object)
                unlock = snapshot.Body.Object("userDecryption").Object("masterPasswordUnlock");
            var prelogin = unlock.Field("kdf").ValueKind == JsonValueKind.Object
                ? new KdfParameters(0, 0, 0, 0, email)
                : await PreloginAsync(account, email, cancellation).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            return new VaultSession(this, account, accessToken, tokens.Text("refresh_token"), snapshot, key,
                wrapped, ParseUnlockKdf(unlock, prelogin), v2Keys);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal async Task RequestDeviceSignInVerificationEmailAsync(DeviceSignInAttempt attempt, CancellationToken cancellation)
    {
        using var request = DeviceSignInRequest(attempt.Account, attempt.DeviceId, HttpMethod.Post, "two-factor/send-email-login",
            new JsonObject
            {
                ["email"] = attempt.Account.Email,
                ["deviceIdentifier"] = attempt.DeviceId,
                ["authRequestId"] = attempt.Id,
                ["authRequestAccessCode"] = attempt.AccessCode(),
            });
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

    private static async Task<bool> IsMissingSelfHostedDeviceRequestAsync(HttpResponseMessage response, CancellationToken cancellation)
    {
        // Vaultwarden deletes denied requests and returns this error for missing or invalid requests.
        try
        {
            var problem = await ReadAsync(response, cancellation, allowTokenError: true, maximumBytes: DeviceRequestBodyLimit)
                .ConfigureAwait(false);
            return problem.Text("object") == "error" && problem.Text("message") == "AuthRequest doesn't exist";
        }
        catch (Exception error) when (error is BitwardenException or HttpRequestException) { return false; }
    }

    private static bool DeviceRequestMatches(JsonElement body, string publicKey, Guid device) =>
        (body.Field("publicKey").ValueKind == JsonValueKind.Undefined || body.Text("publicKey") == publicKey)
        && (body.Field("requestDeviceIdentifier").ValueKind == JsonValueKind.Undefined ||
            Guid.TryParse(body.Text("requestDeviceIdentifier"), out var reportedDevice) && reportedDevice == device);

    private static bool DeviceRequestPending(JsonElement response) =>
        response.Field("requestApproved").ValueKind is JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined &&
        response.Field("responseDate").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined &&
        response.Field("key").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

    private static HttpRequestMessage DeviceSignInRequest(AccountProfile account, Guid device, HttpMethod method,
        string path, JsonObject? content = null)
    {
        var request = new HttpRequestMessage(method, Api(account, path));
        if (content is not null) request.Content = new StringContent(content.ToJsonString(), Encoding.UTF8, "application/json");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        request.Headers.TryAddWithoutValidation("Device-Type", "6");
        request.Headers.TryAddWithoutValidation("Device-Identifier", device.ToString("D"));
        return request;
    }
}
