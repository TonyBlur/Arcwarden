using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Bytewarden.Core;

public enum BitwardenProblem
{
    SignInRejected, TwoFactorRequired, NewDeviceRequired, UnsupportedSignIn, UnsupportedKdf,
    UnsupportedEncryption, SessionExpired, InvalidServerResponse, Offline,
}

public sealed class BitwardenException(BitwardenProblem problem, int? provider = null) : Exception(problem.ToString())
{
    public BitwardenProblem Problem { get; } = problem;
    public int? Provider { get; } = provider;
}

public sealed record VerificationCode(string Value, int? Provider);

public sealed partial class BitwardenClient
{
    private static readonly HttpClient DefaultHttp = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
    }) { Timeout = TimeSpan.FromSeconds(45), MaxResponseContentBufferSize = 64 * 1024 * 1024 };
    private readonly HttpClient _http;

    public BitwardenClient() : this(DefaultHttp) { }
    internal BitwardenClient(HttpClient http) => _http = http;

    public async Task<VaultSession> SignInAsync(AccountProfile account, string masterPassword, Guid device,
        VerificationCode? code, CancellationToken cancellation)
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
                ["deviceName"] = "Bytewarden for Windows",
            };
            var hash = Rfc2898DeriveBytes.Pbkdf2(masterKey, password, 1, HashAlgorithmName.SHA256, 32);
            try { form["password"] = Convert.ToBase64String(hash); }
            finally { CryptographicOperations.ZeroMemory(hash); }
            if (code?.Provider is { } provider)
            {
                form["twoFactorProvider"] = provider.ToString(CultureInfo.InvariantCulture);
                form["twoFactorToken"] = code.Value;
                form["twoFactorRemember"] = "0";
            }
            else if (code is not null) form["newDeviceOtp"] = code.Value;

            var tokens = await TokenAsync(account, form, email, cancellation).ConfigureAwait(false);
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
            var snapshot = await FetchVaultAsync(account, accessToken, cancellation).ConfigureAwait(false);
            var snapshotKey = SnapshotWrappedKey(snapshot);
            if (snapshotKey is not null && snapshotKey != wrapped)
                throw new BitwardenException(BitwardenProblem.SessionExpired);

            V2AccountKeys? v2Keys = null;
            if (userKey.Length > 64)
            {
                VerifyV2KeyId(unlock, "containedKeyId", userKey);
                VerifyV2KeyId(snapshot.Body.Object("userDecryption"), "userKeyId", userKey);
                v2Keys = await FetchV2AccountKeysAsync(account, accessToken, cancellation).ConfigureAwait(false);
            }
            cancellation.ThrowIfCancellationRequested();
            var session = new VaultSession(this, account, accessToken, tokens.Text("refresh_token"), snapshot, userKey,
                wrapped, unlockKdf, v2Keys);
            userKey = null;
            return session;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
        }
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
        if (email is not null)
            request.Headers.TryAddWithoutValidation("Auth-Email",
                Convert.ToBase64String(Encoding.UTF8.GetBytes(email)).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        var body = await ReadAsync(response, cancellation, allowTokenError: true).ConfigureAwait(false);
        if (response.IsSuccessStatusCode) return body;
        if (email is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
        var providers = body.Field("twoFactorProviders2");
        if (providers.ValueKind == JsonValueKind.Object && providers.EnumerateObject().Any())
        {
            int? provider = providers.TryGetProperty("0", out _) ? 0 : providers.TryGetProperty("1", out _) ? 1 : null;
            throw new BitwardenException(provider is null ? BitwardenProblem.UnsupportedSignIn : BitwardenProblem.TwoFactorRequired, provider);
        }
        if (body.Text("error_description") == "new_device_verification_required"
            || string.Equals(body.Object("errorModel").Text("message"), "new device verification required", StringComparison.OrdinalIgnoreCase))
            throw new BitwardenException(BitwardenProblem.NewDeviceRequired);
        throw new BitwardenException(BitwardenProblem.SignInRejected);
    }

    internal async Task<VaultSnapshot> FetchVaultAsync(AccountProfile account, string token, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Api(account, "sync?excludeDomains=true"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        var body = await ReadAsync(response, cancellation).ConfigureAwait(false);
        var profile = body.Object("profile");
        if (!Guid.TryParse(profile.Text("id"), out var userId) ||
            !StringComparer.OrdinalIgnoreCase.Equals(profile.Text("email"), account.Email) ||
            body.Field("ciphers").ValueKind != JsonValueKind.Array)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return new VaultSnapshot(userId, body);
    }

    private static async Task<JsonElement> ReadAsync(HttpResponseMessage response, CancellationToken cancellation,
        bool allowTokenError = false)
    {
        if (!response.IsSuccessStatusCode && (!allowTokenError || (int)response.StatusCode >= 500))
            throw new HttpRequestException("Bitwarden endpoint request failed.", null, response.StatusCode);
        try
        {
            using var stream = await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellation).ConfigureAwait(false);
            return document.RootElement.Clone();
        }
        catch (JsonException) { throw new BitwardenException(BitwardenProblem.InvalidServerResponse); }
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
