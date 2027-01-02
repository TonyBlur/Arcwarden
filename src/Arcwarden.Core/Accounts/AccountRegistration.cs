using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal enum RegistrationStep { CheckEmail, SetPassword, WebVault }

internal sealed class AccountRegistration(AccountProfile account, RegistrationStep step, string? token = null, bool useV2 = false)
{
    internal AccountProfile Account { get; } = account;
    internal RegistrationStep Step { get; } = step;
    internal string? Token { get; } = token;
    internal bool UseV2 { get; } = useV2;
    internal Uri WebVault => new((Account.Endpoints?.WebVault ?? Account.ServerUrl) + "/");
    internal Uri WebRegistration => new(WebVault, "#/register");
}

public sealed partial class BitwardenClient
{
    internal const int RegistrationPasswordMinimum = 12;
    internal const int RegistrationPasswordMaximum = 1024;
    internal const int RegistrationNameMaximum = 50;
    internal const int RegistrationHintMaximum = 50;
    private const int RegistrationIterations = 600_000;
    private const int RegistrationResponseLimit = 16 * 1024;
    internal const string ProtocolClientVersion = "2026.11.2";
    private const string V2RegistrationFeature = "pm-27278-v2-password-registration";
    private const string SharedUnlockFeature = "innovation-sprint-shared-unlock-part-2";

    internal async Task<AccountRegistration> BeginRegistrationAsync(AccountProfile account, string? displayName,
        CancellationToken cancellation)
    {
        var email = account.Email.Trim().ToLowerInvariant();
        account = account with { Email = email };
        if (!account.IsValid() || email.Length > 254 || displayName?.Length > RegistrationNameMaximum)
            throw new ArgumentException("Invalid registration details.");
        var fields = new JsonObject
        {
            ["email"] = email,
            ["name"] = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim(),
            ["receiveMarketingEmails"] = false,
        };

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        using var request = RegistrationRequest(account, "send-verification-email", fields);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
            .ConfigureAwait(false);
        if (account.Server == AccountServer.SelfHosted &&
            response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented)
            return new(account, RegistrationStep.WebVault);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode == HttpStatusCode.NoContent) return new(account, RegistrationStep.CheckEmail);
        if (response.StatusCode != HttpStatusCode.OK) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);

        await response.Content.LoadIntoBufferAsync(RegistrationResponseLimit, deadline.Token).ConfigureAwait(false);
        var token = (await response.Content.ReadAsStringAsync(deadline.Token).ConfigureAwait(false)).Trim();
        // Several Vaultwarden versions return the token as text, while others return a JSON string.
        if (token.StartsWith('"'))
        {
            try
            {
                using var document = JsonDocument.Parse(token);
                token = document.RootElement.GetString() ?? "";
            }
            catch (JsonException) { throw new BitwardenException(BitwardenProblem.InvalidServerResponse); }
        }
        if (token.Length is < 1 or > RegistrationResponseLimit ||
            token.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not ('-' or '_' or '.' or '+' or '/' or '=')))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        var useV2 = account.Server != AccountServer.SelfHosted ||
            await ServerSupportsV2RegistrationAsync(account, deadline.Token).ConfigureAwait(false);
        return new(account, RegistrationStep.SetPassword, token, useV2);
    }

    public async Task<bool> ServerSupportsSharedUnlockAsync(AccountProfile account, CancellationToken cancellation)
    {
        if (!account.IsValid()) return false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(6));
        return await ServerSupportsFeatureAsync(account, SharedUnlockFeature, deadline.Token).ConfigureAwait(false);
    }

    private async Task<bool> ServerSupportsV2RegistrationAsync(AccountProfile account, CancellationToken cancellation)
    {
        var config = await FetchServerConfigAsync(account, cancellation).ConfigureAwait(false);
        if (config is null) return false;
        var enabled = config.Value.Object("featureStates").Field(V2RegistrationFeature);
        return enabled.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Undefined => IsVersionAtLeast(config.Value.Text("version"), 2026, 6),
            _ => throw new BitwardenException(BitwardenProblem.InvalidServerResponse),
        };
    }

    private async Task<bool> ServerSupportsFeatureAsync(AccountProfile account, string feature, CancellationToken cancellation)
    {
        var config = await FetchServerConfigAsync(account, cancellation).ConfigureAwait(false);
        if (config is null) return false;
        var enabled = config.Value.Object("featureStates").Field(feature);
        return enabled.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False or JsonValueKind.Undefined => false,
            _ => throw new BitwardenException(BitwardenProblem.InvalidServerResponse),
        };
    }

    private async Task<JsonElement?> FetchServerConfigAsync(AccountProfile account, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Api(account, "config"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true, NoCache = true };
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation)
            .ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented)
            return null;
        response.EnsureSuccessStatusCode();
        var config = await ReadAsync(response, cancellation, maximumBytes: 256 * 1024).ConfigureAwait(false);
        if (config.ValueKind != JsonValueKind.Object) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return config;
    }

    private static bool IsVersionAtLeast(string? version, int minMajor, int minMinor)
    {
        if (string.IsNullOrWhiteSpace(version)) return false;
        var clean = version.Trim().Split('-', '+')[0];
        var parts = clean.Split('.');
        if (parts.Length < 2 || !int.TryParse(parts[0], out var major) || !int.TryParse(parts[1], out var minor))
            return false;
        return major > minMajor || (major == minMajor && minor >= minMinor);
    }

    internal static bool IsRegistrationHintSafe(string? hint, string masterPassword) =>
        string.IsNullOrEmpty(masterPassword) || hint?.Contains(masterPassword, StringComparison.OrdinalIgnoreCase) != true;

    internal async Task FinishRegistrationAsync(AccountRegistration registration, string masterPassword,
        CancellationToken cancellation, string? hint = null)
    {
        var account = registration.Account;
        if (registration is not { Step: RegistrationStep.SetPassword, Token: { Length: > 0 } token } ||
            !account.IsValid() || masterPassword.Length is < RegistrationPasswordMinimum or > RegistrationPasswordMaximum ||
            hint?.Length > RegistrationHintMaximum || !IsRegistrationHintSafe(hint, masterPassword))
            throw new ArgumentException("Invalid registration or master password.");

        cancellation.ThrowIfCancellationRequested();
        var passwordBytes = Encoding.UTF8.GetBytes(masterPassword);
        byte[]? masterKey = null;
        byte[]? userKey = null;
        JsonObject fields;
        try
        {
            var kdf = registration.UseV2
                ? new KdfParameters(1, 6, 32, 4, account.Email)
                : new KdfParameters(0, RegistrationIterations, 0, 0, account.Email);
            masterKey = await BitwardenCrypto.DeriveMasterKeyAsync(passwordBytes, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            userKey = registration.UseV2 ? BitwardenCoseCrypto.CreateAccountKey() : RandomNumberGenerator.GetBytes(64);
            var hash = PasswordAuthenticationHash(masterKey, passwordBytes);
            var wrappedUserKey = BitwardenCrypto.WrapUserKey(userKey, masterKey);
            fields = new JsonObject { ["email"] = account.Email, ["emailVerificationToken"] = token };
            if (!string.IsNullOrWhiteSpace(hint)) fields["masterPasswordHint"] = hint.Trim();
            if (registration.UseV2)
            {
                var settings = new JsonObject
                {
                    ["kdfType"] = kdf.Type,
                    ["iterations"] = kdf.Iterations,
                    ["memory"] = kdf.Memory,
                    ["parallelism"] = kdf.Parallelism,
                };
                fields["masterPasswordAuthentication"] = new JsonObject
                {
                    ["masterPasswordAuthenticationHash"] = hash,
                    ["salt"] = kdf.Salt,
                    ["kdf"] = settings,
                };
                fields["masterPasswordUnlock"] = new JsonObject
                {
                    ["masterKeyWrappedUserKey"] = wrappedUserKey,
                    ["containedKeyId"] = BitwardenCoseCrypto.KeyId(userKey),
                    ["salt"] = kdf.Salt,
                    ["kdf"] = settings.DeepClone(),
                };
                fields["accountKeys"] = BitwardenV2AccountState.CreateRegistrationKeys(userKey);
            }
            else
            {
                fields["masterPasswordHash"] = hash;
                fields["kdf"] = kdf.Type;
                fields["kdfIterations"] = kdf.Iterations;
                fields["userSymmetricKey"] = wrappedUserKey;
                fields["userAsymmetricKeys"] = CreateLegacyRegistrationKeys(userKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (masterKey is not null) CryptographicOperations.ZeroMemory(masterKey);
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);

        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        using var request = RegistrationRequest(account, "finish", fields);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.NoContent &&
            (await ReadAsync(response, deadline.Token, maximumBytes: RegistrationResponseLimit).ConfigureAwait(false))
                .ValueKind != JsonValueKind.Object)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
    }

    private static JsonObject CreateLegacyRegistrationKeys(ReadOnlySpan<byte> userKey)
    {
        using var rsa = RSA.Create(2048);
        var privateKey = rsa.ExportPkcs8PrivateKey();
        try
        {
            return new JsonObject
            {
                ["publicKey"] = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()),
                ["encryptedPrivateKey"] = BitwardenCrypto.EncryptMessage(privateKey, userKey),
            };
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
    }

    private static HttpRequestMessage RegistrationRequest(AccountProfile account, string action, JsonObject fields)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, Identity(account, "accounts/register/" + action))
        {
            Content = new StringContent(fields.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        return request;
    }
}
