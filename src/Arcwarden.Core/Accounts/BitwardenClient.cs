using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public enum BitwardenProblem
{
    SignInRejected, TwoFactorRequired, NewDeviceRequired, UnsupportedSignIn, UnsupportedKdf,
    UnsupportedEncryption, SessionExpired, InvalidServerResponse, Offline,
    UnknownLoginDevice, DeviceLoginExpired, SsoExpired, SsoAccountMismatch, UnsupportedSsoUnlock,
    PasskeyUnavailable, PasskeyAccountMismatch, PasskeyExpired,
}

public sealed class BitwardenException(BitwardenProblem problem, int? provider = null) : Exception(problem.ToString())
{
    public BitwardenProblem Problem { get; } = problem;
    public int? Provider { get; } = provider;
    public IReadOnlyList<TwoFactorMethod> TwoFactorMethods { get; init; } = [];
    public string? ObscuredEmail { get; init; }
    internal string? SsoEmailSessionToken { get; init; }
    internal WebAuthnRequest? WebAuthn { get; init; }
    internal DuoTwoStep? Duo { get; init; }
    internal DuoTwoStep? OrganizationDuo { get; init; }
    internal bool IsUnsupportedTwoFactorChallenge { get; init; }
}

public enum TwoFactorMethod { Authenticator = 0, Email = 1, Duo = 2, YubiKeyOtp = 3, OrganizationDuo = 6, WebAuthn = 7 }

public sealed record VerificationCode(string Value, int? Provider)
{
    public bool RememberDevice { get; init; }
}

public sealed partial class BitwardenClient
{
    private static readonly HttpClient DefaultHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
    }) { Timeout = TimeSpan.FromSeconds(45), MaxResponseContentBufferSize = 64 * 1024 * 1024 };
    private readonly HttpClient _http;

    public BitwardenClient() : this(DefaultHttp) { }
    internal BitwardenClient(HttpClient http) => _http = http;

    public async Task<VaultSession> SignInAsync(AccountProfile account, string masterPassword, Guid device,
        VerificationCode? code, CancellationToken cancellation) =>
        (await SignInWithRememberedDeviceAsync(account, masterPassword, device, code, cancellation).ConfigureAwait(false)).Session;

    internal async Task<(VaultSession Session, RememberedTwoFactorToken? DeviceToken, bool RememberDeviceFailed)>
        SignInWithRememberedDeviceAsync(AccountProfile account, string masterPassword, Guid device,
            VerificationCode? code, CancellationToken cancellation, RememberedTwoFactorToken? rememberedToken = null)
    {
        if (!account.IsValid()) throw new ArgumentException(nameof(account));
        var email = account.Email.Trim().ToLowerInvariant();
        var kdf = await PreloginAsync(account, email, cancellation).ConfigureAwait(false);
        var password = Encoding.UTF8.GetBytes(masterPassword);
        byte[]? masterKey = null;
        byte[]? userKey = null;
        try
        {
            masterKey = await BitwardenCrypto.DeriveMasterKeyAsync(password, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["client_id"] = "desktop",
                ["scope"] = "api offline_access",
                ["username"] = email,
                ["deviceType"] = "6",
                ["deviceIdentifier"] = device.ToString(),
                ["deviceName"] = "Arcwarden for Windows",
            };
            form["password"] = PasswordAuthenticationHash(masterKey, password);
            var savedToken = code is null
                ? RememberedDevice.Open(rememberedToken, account, device, masterKey, DateTimeOffset.UtcNow)
                : null;
            var response = savedToken is null ? code : new VerificationCode(savedToken, RememberedDevice.Provider);
            var rememberDevice = response is { RememberDevice: true, Provider: { } mode }
                && SupportedTwoFactorMethods.Contains((TwoFactorMethod)mode);
            if (response?.Provider is { } provider)
            {
                form["twoFactorProvider"] = provider.ToString(CultureInfo.InvariantCulture);
                form["twoFactorToken"] = response.Value;
                form["twoFactorRemember"] = rememberDevice ? "1" : "0";
            }
            else if (response is not null) form["newDeviceOtp"] = response.Value;

            var tokens = await TokenAsync(account, form, email, cancellation).ConfigureAwait(false);
            var protectedToken = rememberDevice
                ? RememberedDevice.Protect(tokens.Text("twoFactorToken"), account, device, masterKey, DateTimeOffset.UtcNow)
                : savedToken is null ? null : rememberedToken;
            var unlock = tokens.Object("userDecryptionOptions").Object("masterPasswordUnlock");
            var wrapped = unlock.Text("masterKeyEncryptedUserKey") ?? tokens.Text("key");
            if (wrapped is null || tokens.Field("forcePasswordReset").ValueKind == JsonValueKind.True)
                throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
            var unlockKdf = ParseUnlockKdf(unlock, kdf);
            if (unlockKdf != kdf)
            {
                CryptographicOperations.ZeroMemory(masterKey);
                masterKey = await BitwardenCrypto.DeriveMasterKeyAsync(password, unlockKdf).ConfigureAwait(false);
            }
            userKey = BitwardenCrypto.UnwrapUserKey(wrapped, masterKey, allowV2: true);

            var accessToken = tokens.Text("access_token") ?? throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var requiresAccountKeys = userKey.Length > 64;
            if (requiresAccountKeys) VerifyV2KeyId(unlock, "containedKeyId", userKey);
            var (snapshot, v2Keys) = await FetchAuthenticatedVaultAsync(account, accessToken, requiresAccountKeys, cancellation).ConfigureAwait(false);
            var snapshotKey = SnapshotWrappedKey(snapshot);
            if (snapshotKey is not null && snapshotKey != wrapped)
                throw new BitwardenException(BitwardenProblem.SessionExpired);

            if (requiresAccountKeys)
                VerifyV2KeyId(snapshot.Body.Object("userDecryption"), "userKeyId", userKey);
            cancellation.ThrowIfCancellationRequested();
            var session = new VaultSession(this, account, accessToken, tokens.Text("refresh_token"), snapshot, userKey,
                wrapped, unlockKdf, v2Keys);
            userKey = null;
            return (session, protectedToken, rememberDevice && protectedToken is null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
        }
    }

    internal async Task RequestPasswordHintAsync(AccountProfile account, CancellationToken cancellation)
    {
        if (!account.IsValid()) throw new ArgumentException(nameof(account));
        var body = new JsonObject { ["email"] = account.Email.Trim().ToLowerInvariant() };
        using var request = new HttpRequestMessage(HttpMethod.Post, Api(account, "accounts/password-hint"))
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }

    internal async Task RequestVerificationEmailAsync(AccountProfile account, string masterPassword, Guid device,
        bool newDevice, CancellationToken cancellation)
    {
        if (!account.IsValid()) throw new ArgumentException(nameof(account));
        var email = account.Email.Trim().ToLowerInvariant();
        var kdf = await PreloginAsync(account, email, cancellation).ConfigureAwait(false);
        var password = Encoding.UTF8.GetBytes(masterPassword);
        byte[]? key = null;
        try
        {
            key = await BitwardenCrypto.DeriveMasterKeyAsync(password, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            var deviceIdentifier = device.ToString();
            var body = new JsonObject
            {
                ["email"] = email,
                ["masterPasswordHash"] = PasswordAuthenticationHash(key, password),
                ["deviceIdentifier"] = deviceIdentifier,
            };
            var route = newDevice ? "accounts/resend-new-device-otp" : "two-factor/send-email-login";
            using var request = new HttpRequestMessage(HttpMethod.Post, Api(account, route))
            {
                Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
            };
            request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
            request.Headers.TryAddWithoutValidation("Device-Type", "6");
            request.Headers.TryAddWithoutValidation("Bitwarden-Client-Version", ProtocolClientVersion);
            request.Headers.TryAddWithoutValidation("Device-Identifier", deviceIdentifier);
            using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    private static string PasswordAuthenticationHash(byte[] masterKey, byte[] password)
    {
        var hash = Rfc2898DeriveBytes.Pbkdf2(masterKey, password, 1, HashAlgorithmName.SHA256, 32);
        try { return Convert.ToBase64String(hash); }
        finally { CryptographicOperations.ZeroMemory(hash); }
    }

    private async Task<KdfParameters> PreloginAsync(AccountProfile account, string email, CancellationToken cancellation)
    {
        using var request = PreloginBody(email);
        using var response = await _http.PostAsync(Identity(account, "accounts/prelogin/password"), request, cancellation).ConfigureAwait(false);
        if (response.StatusCode is not (HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed))
            return ParseKdf(await ReadAsync(response, cancellation).ConfigureAwait(false), email);
        using var legacyRequest = PreloginBody(email);
        using var legacy = await _http.PostAsync(Identity(account, "accounts/prelogin"), legacyRequest, cancellation).ConfigureAwait(false);
        return ParseKdf(await ReadAsync(legacy, cancellation).ConfigureAwait(false), email);
    }

    private static StringContent PreloginBody(string email) =>
        new($"{{\"email\":\"{JsonEncodedText.Encode(email)}\"}}", Encoding.UTF8, "application/json");

    private static KdfParameters ParseKdf(JsonElement body, string email)
    {
        var settings = body.Object("kdfSettings");
        var salt = body.Text("salt") ?? body.Text("masterPasswordSalt");
        if (string.IsNullOrEmpty(salt)) salt = email;
        return settings.ValueKind == JsonValueKind.Object
            ? new(settings.Number("kdfType"), settings.Number("iterations"), settings.Number("memory"),
                settings.Number("parallelism"), salt)
            : new(body.Number("kdf"), body.Number("kdfIterations"), body.Number("kdfMemory"),
                body.Number("kdfParallelism"), salt);
    }

    private static KdfParameters ParseUnlockKdf(JsonElement unlock, KdfParameters authentication)
    {
        var salt = unlock.Text("salt") ?? authentication.Salt;
        if (salt.Length is 0 or > 4096) throw new BitwardenException(BitwardenProblem.UnsupportedKdf);
        var settings = unlock.Field("kdf");
        return settings.ValueKind switch
        {
            JsonValueKind.Null or JsonValueKind.Undefined => authentication with { Salt = salt },
            JsonValueKind.Object => new(settings.Number("kdfType"), settings.Number("iterations"),
                settings.Number("memory"), settings.Number("parallelism"), salt),
            _ => throw new BitwardenException(BitwardenProblem.InvalidServerResponse),
        };
    }

    internal static string? SnapshotWrappedKey(VaultSnapshot snapshot) =>
        snapshot.Body.Object("userDecryption").Object("masterPasswordUnlock").Text("masterKeyEncryptedUserKey")
        ?? snapshot.Body.Object("profile").Text("key");

    internal static void VerifyV2KeyId(JsonElement container, string property, ReadOnlySpan<byte> key)
    {
        var value = container.Field(property);
        if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return;
        if (value.ValueKind != JsonValueKind.String || !BitwardenCoseCrypto.MatchesKeyId(key, value.GetString()!))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
    }

    internal async Task<V2AccountKeys> FetchV2AccountKeysAsync(AccountProfile account, string token, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Api(account, "accounts/keys"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        return V2AccountKeys.Parse(await ReadAsync(response, cancellation).ConfigureAwait(false));
    }


    internal async Task<JsonElement> TokenAsync(AccountProfile account, Dictionary<string, string> form,
        string? email, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Identity(account, "connect/token"))
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        request.Headers.Pragma.ParseAdd("no-cache");
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.TryAddWithoutValidation("Device-Type", "6");
        request.Headers.TryAddWithoutValidation("Bitwarden-Client-Version", ProtocolClientVersion);
        if (email is not null)
            request.Headers.TryAddWithoutValidation("Auth-Email",
                Convert.ToBase64String(Encoding.UTF8.GetBytes(email)).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        var refresh = form.GetValueOrDefault("grant_type") == "refresh_token";
        if (refresh && response.StatusCode == HttpStatusCode.Unauthorized)
            throw new BitwardenException(BitwardenProblem.SessionExpired);
        var body = await ReadAsync(response, cancellation,
            allowTokenError: !refresh || response.StatusCode == HttpStatusCode.BadRequest).ConfigureAwait(false);
        if (response.IsSuccessStatusCode) return body;
        if (refresh && body.Text("error") != "invalid_grant")
            throw new HttpRequestException("Bitwarden refresh endpoint request failed.", null, response.StatusCode);
        if (refresh) throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (ReadTwoFactorChallenge(account, body) is { } challenge) throw challenge;
        if (body.Text("error_description") == "new_device_verification_required"
            || string.Equals(body.Object("errorModel").Text("message"), "new device verification required", StringComparison.OrdinalIgnoreCase))
            throw new BitwardenException(BitwardenProblem.NewDeviceRequired);
        throw new BitwardenException(BitwardenProblem.SignInRejected);
    }

    private static readonly TwoFactorMethod[] SupportedTwoFactorMethods =
        [TwoFactorMethod.WebAuthn, TwoFactorMethod.OrganizationDuo, TwoFactorMethod.Duo, TwoFactorMethod.YubiKeyOtp,
            TwoFactorMethod.Authenticator, TwoFactorMethod.Email];

    private static BitwardenException? ReadTwoFactorChallenge(AccountProfile account, JsonElement body)
    {
        var providerDetails = body.Object("twoFactorProviders2");
        var ids = new HashSet<int>();
        if (providerDetails.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in providerDetails.EnumerateObject())
                if (int.TryParse(property.Name, NumberStyles.None, CultureInfo.InvariantCulture, out var id)) ids.Add(id);
        }
        if (ids.Count == 0)
        {
            foreach (var entry in body.Array("twoFactorProviders"))
            {
                if (entry.ValueKind == JsonValueKind.Number && entry.TryGetInt32(out var id)) ids.Add(id);
                else if (entry.ValueKind == JsonValueKind.String
                    && int.TryParse(entry.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out id)) ids.Add(id);
            }
        }
        if (ids.Count == 0) return null;
        var webAuthn = ids.Contains((int)TwoFactorMethod.WebAuthn)
            ? WebAuthnRequest.Parse(account, providerDetails.Object("7")) : null;
        var duo = DuoTwoStep.Parse(account, providerDetails.Object("2").Text("AuthUrl"));
        var organizationDuo = DuoTwoStep.Parse(account, providerDetails.Object("6").Text("AuthUrl"));
        var methods = SupportedTwoFactorMethods.Where(method => ids.Contains((int)method) && (method switch
        {
            TwoFactorMethod.WebAuthn => webAuthn is not null,
            TwoFactorMethod.Duo => duo is not null,
            TwoFactorMethod.OrganizationDuo => organizationDuo is not null,
            _ => true,
        })).ToArray();
        if (methods.Length == 0) return new(BitwardenProblem.UnsupportedSignIn) { IsUnsupportedTwoFactorChallenge = true };
        var obscured = providerDetails.Object("1").Text("email");
        return new(BitwardenProblem.TwoFactorRequired, (int)methods[0])
        {
            TwoFactorMethods = Array.AsReadOnly(methods),
            WebAuthn = webAuthn,
            Duo = duo,
            OrganizationDuo = organizationDuo,
            SsoEmailSessionToken = body.Text("ssoEmail2FaSessionToken"),
            ObscuredEmail = obscured is { Length: > 0 and <= 254 } && !obscured.Any(char.IsControl) ? obscured : null,
        };
    }

    internal async Task<(VaultSnapshot Snapshot, V2AccountKeys? Keys)> FetchAuthenticatedVaultAsync(AccountProfile account,
        string token, bool requiresAccountKeys, CancellationToken cancellation,
        BitwardenProblem emailMismatch = BitwardenProblem.InvalidServerResponse)
    {
        var snapshot = FetchVaultAsync(account, token, cancellation, emailMismatch);
        if (!requiresAccountKeys) return (await snapshot.ConfigureAwait(false), null);

        var keys = FetchV2AccountKeysAsync(account, token, cancellation);
        await Task.WhenAll(snapshot, keys).ConfigureAwait(false);
        return (await snapshot.ConfigureAwait(false), await keys.ConfigureAwait(false));
    }

    internal async Task<VaultSnapshot> FetchVaultAsync(AccountProfile account, string token, CancellationToken cancellation,
        BitwardenProblem emailMismatch = BitwardenProblem.InvalidServerResponse)
    {
        var body = await ReadAuthorizedApiAsync(account, token, "sync?excludeDomains=true",
            _http.MaxResponseContentBufferSize, cancellation, compress: true,
            compatibilityVersion: ProtocolClientVersion).ConfigureAwait(false);
        var profile = body.Object("profile");
        if (!Guid.TryParse(profile.Text("id"), out var userId) || profile.Text("email") is not { } authenticatedEmail
            || body.Field("ciphers").ValueKind != JsonValueKind.Array)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        if (!StringComparer.OrdinalIgnoreCase.Equals(authenticatedEmail, account.Email))
            throw new BitwardenException(emailMismatch);
        return new VaultSnapshot(userId, body);
    }

    internal Task<JsonElement> FetchCipherDetailsAsync(AccountProfile account, string token, Guid id, CancellationToken cancellation) =>
        ReadAuthorizedApiAsync(account, token, $"ciphers/{id:D}/details",
            Math.Min(1024 * 1024, _http.MaxResponseContentBufferSize), cancellation);

    internal Task<JsonElement> FetchFolderDetailsAsync(AccountProfile account, string token, Guid id, CancellationToken cancellation) =>
        ReadAuthorizedApiAsync(account, token, $"folders/{id:D}",
            Math.Min(32 * 1024, _http.MaxResponseContentBufferSize), cancellation);

    private async Task<JsonElement> ReadAuthorizedApiAsync(AccountProfile account, string token, string path,
        long maximumBytes, CancellationToken cancellation, bool compress = false, string? compatibilityVersion = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Api(account, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (compress) request.Headers.AcceptEncoding.ParseAdd("br, gzip");
        // Vaultwarden uses this protocol level to decide whether sync includes SSH keys.
        if (compatibilityVersion is not null) request.Headers.Add("Bitwarden-Client-Version", compatibilityVersion);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(_http.Timeout);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        return await ReadAsync(response, deadline.Token, maximumBytes: maximumBytes, decompress: compress).ConfigureAwait(false);
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation,
        bool allowTokenError = false, long? maximumBytes = null, bool decompress = false)
    {
        if (!response.IsSuccessStatusCode && (!allowTokenError || (int)response.StatusCode >= 500))
            throw new HttpRequestException("Bitwarden endpoint request failed.", null, response.StatusCode);
        if (maximumBytes is { } limit && response.Content.Headers.ContentLength > limit)
            throw new HttpRequestException("Bitwarden response exceeds the size limit.");
        try
        {
            using var stream = await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false);
            using var decoder = decompress ? OpenCompressedResponse(response.Content.Headers, stream) : null;
            // Content-Length is the compressed size. Count the expanded bytes during parsing.
            if (decoder is null && maximumBytes is not null && response.Content.Headers.ContentLength is { } contentLength)
            {
                var json = GC.AllocateUninitializedArray<byte>(checked((int)contentLength));
                await stream.ReadExactlyAsync(json, cancellation).ConfigureAwait(false);
                if (await stream.ReadAsync(new byte[1], cancellation).ConfigureAwait(false) != 0)
                    throw new HttpRequestException("Bitwarden response exceeds its declared length.");

                // Parse the existing bytes directly and retain only the snapshot's DOM.
                var utf8 = json.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? json.AsMemory(Encoding.UTF8.Preamble.Length) : json.AsMemory();
                using var sizedDocument = JsonDocument.Parse(utf8);
                return sizedDocument.RootElement.Clone();
            }
            var body = decoder ?? stream;
            using var limited = maximumBytes is { } max ? new LimitedResponseStream(body, max) : null;
            using var document = await JsonDocument.ParseAsync(limited ?? body, cancellationToken: cancellation).ConfigureAwait(false);
            return document.RootElement.Clone();
        }
        catch (JsonException) { throw new BitwardenException(BitwardenProblem.InvalidServerResponse); }
        catch (Exception error) when (maximumBytes is not null &&
            (error is IOException or InvalidDataException || decompress && error is InvalidOperationException))
        {
            cancellation.ThrowIfCancellationRequested();
            throw new HttpRequestException("Bitwarden response could not be read.", error);
        }
    }

    private static Stream? OpenCompressedResponse(HttpContentHeaders headers, Stream stream)
    {
        if (headers.ContentEncoding.Count == 0) return null;
        if (headers.ContentEncoding.Count != 1)
            throw new HttpRequestException("Unsupported Bitwarden response encoding.");

        return headers.ContentEncoding.Single().ToLowerInvariant() switch
        {
            "identity" => null,
            "gzip" => new GZipStream(stream, CompressionMode.Decompress, leaveOpen: true),
            "br" => new BrotliStream(stream, CompressionMode.Decompress, leaveOpen: true),
            _ => throw new HttpRequestException("Unsupported Bitwarden response encoding."),
        };
    }

    // ResponseHeadersRead omits the HttpClient buffer limit. Count bytes
    // during parsing so the same limit also applies to chunked responses.
    private sealed class LimitedResponseStream(Stream source, long maximumBytes) : Stream
    {
        private long _remaining = maximumBytes;

        public override bool CanRead => source.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer) => Count(source.Read(buffer[..ReadLength(buffer.Length)]));

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation = default) =>
            Count(await source.ReadAsync(buffer[..ReadLength(buffer.Length)], cancellation).ConfigureAwait(false));

        private int ReadLength(int requested) => (int)Math.Min(requested, _remaining + 1);

        private int Count(int read)
        {
            _remaining -= read;
            if (_remaining < 0) throw new HttpRequestException("Bitwarden response exceeds the size limit.");
            return read;
        }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static string Identity(AccountProfile account, string path) => account.Server switch
    {
        AccountServer.UnitedStates => $"https://identity.bitwarden.com/{path}",
        AccountServer.Europe => $"https://identity.bitwarden.eu/{path}",
        _ => $"{account.Endpoints?.Identity ?? account.ServerUrl + "/identity"}/{path}",
    };

    private static string Api(AccountProfile account, string path) => account.Server switch
    {
        AccountServer.UnitedStates => $"https://api.bitwarden.com/{path}",
        AccountServer.Europe => $"https://api.bitwarden.eu/{path}",
        _ => $"{account.Endpoints?.Api ?? account.ServerUrl + "/api"}/{path}",
    };
}

internal static class BitwardenJson
{
    public static JsonElement Field(this JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object) return default;
        if (element.TryGetProperty(name, out var value)) return value;
        foreach (var property in element.EnumerateObject())
            if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) return property.Value;
        return default;
    }

    public static JsonElement Object(this JsonElement element, string name) => element.Field(name);
    public static string? Text(this JsonElement element, string name) =>
        element.Field(name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;
    public static int Number(this JsonElement element, string name) =>
        element.Field(name) is { ValueKind: JsonValueKind.Number } value && value.TryGetInt32(out var result) ? result : -1;
    public static IEnumerable<JsonElement> Array(this JsonElement element, string name) =>
        element.Field(name) is { ValueKind: JsonValueKind.Array } value ? value.EnumerateArray() : [];
}
