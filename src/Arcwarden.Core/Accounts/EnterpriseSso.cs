using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed class EnterpriseSsoRequest
{
    private const string IdentifierSuffix = "_identifier=";
    private readonly string _state = NewSecret();
    private readonly string _verifier = NewSecret();

    public EnterpriseSsoRequest(AccountProfile account, int port)
    {
        if (!account.IsValid() || port is < 8065 or > 8070) throw new ArgumentException("Invalid SSO environment.");
        Account = account;
        RedirectUri = $"http://localhost:{port}";
        var vault = (account.Endpoints?.WebVault ?? account.ServerUrl).TrimEnd('/');
        var challenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(_verifier)));
        BrowserUri = new Uri($"{vault}/#/sso?clientId=desktop&redirectUri={Uri.EscapeDataString(RedirectUri)}"
            + $"&state={_state}&codeChallenge={challenge}&email={Uri.EscapeDataString(account.Email)}");
    }

    public AccountProfile Account { get; }
    public string RedirectUri { get; }
    public Uri BrowserUri { get; }
    private static string NewSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    internal sealed record Callback(EnterpriseSsoCode? Code);

    internal Callback? ReadCallback(string target)
    {
        if (target.Length > 8192 || !target.StartsWith("/?", StringComparison.Ordinal)
            || target.Any(c => c is < '!' or > '~' or '#')) return null;
        var query = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var field in target[2..].Split('&'))
        {
            var equals = field.IndexOf('=');
            if (equals <= 0 || !query.TryAdd(Uri.UnescapeDataString(field[..equals]),
                Uri.UnescapeDataString(field[(equals + 1)..].Replace('+', ' ')))) return null;
        }

        if (!query.TryGetValue("state", out var state) || !ValidState(state)) return null;
        if (query.TryGetValue("code", out var code) && !query.ContainsKey("error") && ValidCredential(code))
            return new(new EnterpriseSsoCode(Account, RedirectUri, _verifier, code, DateTimeOffset.UtcNow.AddMinutes(5)));
        return !query.ContainsKey("code") && query.TryGetValue("error", out var error) && ValidCredential(error) ? new(null) : null;
    }

    private bool ValidState(string state)
    {
        if (state == _state) return true;
        var separator = state.IndexOf(IdentifierSuffix, StringComparison.Ordinal);
        return separator == _state.Length && state.AsSpan(0, separator).SequenceEqual(_state)
            && state.Length <= separator + IdentifierSuffix.Length + 256;
    }

    private static bool ValidCredential(string value) => value is { Length: > 0 and <= 4096 } && value.All(c => c is >= '!' and <= '~');
}

internal sealed class EnterpriseSsoCode(AccountProfile account, string redirectUri, string verifier, string code, DateTimeOffset expires)
{
    internal AccountProfile Account => account;

    internal Dictionary<string, string> TokenForm(Guid device, VerificationCode? verification)
    {
        if (device == Guid.Empty || DateTimeOffset.UtcNow >= expires) throw new BitwardenException(BitwardenProblem.SsoExpired);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = "desktop", ["scope"] = "api offline_access",
            ["redirect_uri"] = redirectUri, ["code_verifier"] = verifier, ["code"] = code,
            ["deviceType"] = "6", ["deviceIdentifier"] = device.ToString(), ["deviceName"] = "Arcwarden for Windows",
        };
        if (verification?.Provider is { } provider)
        {
            form["twoFactorProvider"] = provider.ToString(CultureInfo.InvariantCulture);
            form["twoFactorToken"] = verification.Value;
            form["twoFactorRemember"] = "0";
        }
        return form;
    }
}

internal sealed class AuthenticatedVaultUnlock(AccountProfile account, JsonElement tokens, DateTimeOffset expires,
    Guid? verifiedUserId = null, ProcessProtectedKey? passkeyKey = null) : IDisposable
{
    internal AccountProfile Account => account;
    internal bool IsPasskey => verifiedUserId is not null;
    internal Guid? VerifiedUserId => verifiedUserId;
    internal bool RequiresPassword => passkeyKey is null;
    internal BitwardenProblem Mismatch => IsPasskey ? BitwardenProblem.PasskeyAccountMismatch : BitwardenProblem.SsoAccountMismatch;
    internal byte[]? OpenPasskeyKey() => passkeyKey is null ? null : passkeyKey.Open() ?? throw new CryptographicException();
    public void Dispose() => passkeyKey?.Dispose();

    internal JsonElement ReadTokens(AccountProfile selected)
    {
        if (DateTimeOffset.UtcNow >= expires)
            throw new BitwardenException(IsPasskey ? BitwardenProblem.PasskeyExpired : BitwardenProblem.SsoExpired);
        if (!selected.Matches(account.Email, account.ServerUrl) || selected.Server != account.Server || selected.Endpoints != account.Endpoints)
            throw new BitwardenException(Mismatch);
        return tokens;
    }
}

public sealed partial class BitwardenClient
{
    internal async Task<AuthenticatedVaultUnlock> ExchangeEnterpriseSsoAsync(EnterpriseSsoCode authorization, Guid device,
        VerificationCode? verification, CancellationToken cancellation)
    {
        var account = authorization.Account;
        var tokens = await TokenAsync(account, authorization.TokenForm(device, verification),
            account.Email.ToLowerInvariant(), cancellation).ConfigureAwait(false);
        if (!HasMasterPasswordEnvelope(tokens) || tokens.Field("forcePasswordReset").ValueKind == JsonValueKind.True)
            throw new BitwardenException(BitwardenProblem.UnsupportedSsoUnlock);
        if (tokens.Text("access_token") is not { Length: > 0 })
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return new(account, tokens, DateTimeOffset.UtcNow.AddMinutes(10));
    }

    private static bool HasMasterPasswordEnvelope(JsonElement tokens) =>
        tokens.Object("userDecryptionOptions").Field("hasMasterPassword").ValueKind != JsonValueKind.False
        && MasterPasswordEnvelope(tokens) is { Length: > 0 };

    private static string? MasterPasswordEnvelope(JsonElement tokens) =>
        tokens.Object("userDecryptionOptions").Object("masterPasswordUnlock").Text("masterKeyEncryptedUserKey")
        ?? tokens.Text("key");

    internal async Task<VaultSession> UnlockAuthenticatedVaultAsync(AccountProfile account, AuthenticatedVaultUnlock pending,
        string? password, CancellationToken cancellation)
    {
        var tokens = pending.ReadTokens(account);
        var email = account.Email.Trim().ToLowerInvariant();
        var unlock = tokens.Object("userDecryptionOptions").Object("masterPasswordUnlock");
        var wrapped = MasterPasswordEnvelope(tokens);
        var access = tokens.Text("access_token")!;
        KdfParameters? kdf = null;
        var secret = password is null ? null : Encoding.UTF8.GetBytes(password);
        byte[]? master = null;
        byte[]? user = null;
        try
        {
            if (wrapped is not null)
            {
                var prelogin = unlock.Field("kdf").ValueKind == JsonValueKind.Object
                    || tokens.Field("kdfIterations").ValueKind == JsonValueKind.Number
                    ? ParseKdf(tokens, email)
                    : await PreloginAsync(account, email, cancellation).ConfigureAwait(false);
                kdf = ParseUnlockKdf(unlock, prelogin);
            }
            if (pending.RequiresPassword)
            {
                if (secret is null || wrapped is null || kdf is null) throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
                master = await BitwardenCrypto.DeriveMasterKeyAsync(secret, kdf).ConfigureAwait(false);
                cancellation.ThrowIfCancellationRequested();
                user = BitwardenCrypto.UnwrapUserKey(wrapped, master, allowV2: true);
            }
            else
            {
                user = pending.OpenPasskeyKey() ?? throw new CryptographicException();
            }
            var v2 = user.Length > 64;
            if (v2) VerifyV2KeyId(unlock, "containedKeyId", user);
            var (snapshot, keys) = await FetchAuthenticatedVaultAsync(account, access, v2, cancellation,
                pending.Mismatch).ConfigureAwait(false);
            if (pending.VerifiedUserId is { } uid && uid != snapshot.UserId)
                throw new BitwardenException(pending.Mismatch);
            var snapshotKey = SnapshotWrappedKey(snapshot);
            if (wrapped is not null && snapshotKey is not null && snapshotKey != wrapped)
                throw new BitwardenException(BitwardenProblem.SessionExpired);
            if (v2) VerifyV2KeyId(snapshot.Body.Object("userDecryption"), "userKeyId", user);
            cancellation.ThrowIfCancellationRequested();
            return new VaultSession(this, account, access, tokens.Text("refresh_token"), snapshot, user, wrapped ?? snapshotKey ?? "", kdf, keys);
        }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
            if (user is not null) CryptographicOperations.ZeroMemory(user);
        }
    }

    internal async Task RequestEnterpriseSsoEmailAsync(EnterpriseSsoCode authorization, Guid device, string? sessionToken,
        CancellationToken cancellation)
    {
        if (sessionToken is not { Length: > 0 and <= 8192 }) throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
        using var request = DeviceSignInRequest(authorization.Account, device, HttpMethod.Post, "two-factor/send-email-login",
            new JsonObject { ["email"] = authorization.Account.Email, ["deviceIdentifier"] = device, ["ssoEmail2FaSessionToken"] = sessionToken });
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
    }
}
