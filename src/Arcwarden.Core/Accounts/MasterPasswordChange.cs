using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal enum MasterPasswordChangeResult { Changed, Unconfirmed, IncorrectCurrentPassword, PolicyRejected, Rejected, Unsupported }

internal sealed record MasterPasswordPolicySummary(
    int MinLength,
    int MinComplexity,
    bool RequireUpper,
    bool RequireLower,
    bool RequireNumbers,
    bool RequireSpecial)
{
    internal int EffectiveMinLength => Math.Max(BitwardenClient.RegistrationPasswordMinimum, MinLength);

    internal bool HasRules => MinLength > BitwardenClient.RegistrationPasswordMinimum
        || MinComplexity > 0 || RequireUpper || RequireLower || RequireNumbers || RequireSpecial;

    internal bool IsSatisfiedBy(string password, string? email) =>
        password.Length >= EffectiveMinLength
        && password.Length <= BitwardenClient.RegistrationPasswordMaximum
        && (!RequireUpper || password.Any(char.IsAsciiLetterUpper))
        && (!RequireLower || password.Any(char.IsAsciiLetterLower))
        && (!RequireNumbers || password.Any(char.IsAsciiDigit))
        && (!RequireSpecial || password.Any(character => !char.IsLetterOrDigit(character) && !char.IsWhiteSpace(character)))
        && (MinComplexity <= 0 || VaultSession.EvaluateMasterPasswordStrength(password, email) >= MinComplexity);
}

public sealed partial class VaultSession
{
    internal bool CanChangeMasterPassword
    {
        get { lock (_state) return _key is not null && !_offline && _unlockKdf is not null; }
    }

    internal static int EvaluateMasterPasswordStrength(string password, string? email)
    {
        if (string.IsNullOrEmpty(password)) return 0;
        var input = password.Length <= 256 ? password : password[..256];
        string[]? context = string.IsNullOrWhiteSpace(email) ? null : [email];
        return Zxcvbn.Core.EvaluatePassword(input, context).Score;
    }

    internal static Task<bool> CheckMasterPasswordExposureAsync(string password, PasswordExposureClient client, CancellationToken cancellation)
    {
        if (string.IsNullOrEmpty(password)) return Task.FromResult(false);
        var range = PasswordExposureClient.GetRange(password);
        return client.IsExposedAsync(range, cancellation);
    }

    internal MasterPasswordPolicySummary ReadMasterPasswordPolicy()
    {
        lock (_state)
        {
            if (_key is null) return new(BitwardenClient.RegistrationPasswordMinimum, 0, false, false, false, false);
            return ReadMasterPasswordPolicyLocked();
        }
    }

    internal async Task<MasterPasswordChangeResult> ChangeMasterPasswordAsync(string current, string replacement,
        string? hint, CancellationToken cancellation)
    {
        if (string.IsNullOrEmpty(current) || replacement == current
            || replacement.Length is < BitwardenClient.RegistrationPasswordMinimum or > BitwardenClient.RegistrationPasswordMaximum
            || hint?.Length > BitwardenClient.RegistrationHintMaximum || !BitwardenClient.IsRegistrationHintSafe(hint, replacement))
            return MasterPasswordChangeResult.PolicyRejected;

        long epoch;
        bool modern;
        lock (_state)
        {
            if (!CanChangeMasterPassword) return MasterPasswordChangeResult.Unsupported;
            if (!MeetsMasterPasswordPolicies(replacement)) return MasterPasswordChangeResult.PolicyRejected;
            epoch = _itemAccessEpoch;
            modern = _v2Keys is not null;
        }
        if (!await VerifyMasterPasswordAsync(current, cancellation).ConfigureAwait(false))
            return MasterPasswordChangeResult.IncorrectCurrentPassword;
        cancellation.ThrowIfCancellationRequested();

        // No write is retried after a transport failure. A successful or uncertain commit
        // makes the old authentication material unusable in this process.
        return await WithAccessAsync(async token =>
        {
            byte[] userKey;
            lock (_state)
            {
                if (_key is null || epoch != _itemAccessEpoch) throw new VaultInputException();
                if (!MeetsMasterPasswordPolicies(replacement)) return MasterPasswordChangeResult.PolicyRejected;
                userKey = RequireVaultKey();
            }
            try
            {
                return await _client.ChangeMasterPasswordAsync(_account, token, current, replacement,
                    hint?.Trim() ?? "", userKey, modern, cancellation).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }, cancellation, apply: result =>
        {
            if (result is MasterPasswordChangeResult.Changed or MasterPasswordChangeResult.Unconfirmed) Dispose();
        }, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
    }

    private MasterPasswordPolicySummary ReadMasterPasswordPolicyLocked()
    {
        var minLength = BitwardenClient.RegistrationPasswordMinimum;
        var minComplexity = 0;
        var requireUpper = false;
        var requireLower = false;
        var requireNumbers = false;
        var requireSpecial = false;
        foreach (var policy in _snapshot.Body.Array("policies"))
        {
            if (policy.Number("type") != 1 || !PolicyApplies(policy, exemptOwners: false, exemptAdmins: false)) continue;
            var rules = policy.Object("data");
            minLength = Math.Max(minLength, rules.Number("minLength"));
            minComplexity = Math.Max(minComplexity, rules.Number("minComplexity"));
            requireUpper |= rules.Field("requireUpper").ValueKind == System.Text.Json.JsonValueKind.True;
            requireLower |= rules.Field("requireLower").ValueKind == System.Text.Json.JsonValueKind.True;
            requireNumbers |= rules.Field("requireNumbers").ValueKind == System.Text.Json.JsonValueKind.True;
            requireSpecial |= rules.Field("requireSpecial").ValueKind == System.Text.Json.JsonValueKind.True;
        }
        return new(minLength, minComplexity, requireUpper, requireLower, requireNumbers, requireSpecial);
    }

    private bool MeetsMasterPasswordPolicies(string password) =>
        ReadMasterPasswordPolicyLocked().IsSatisfiedBy(password, _account.Email);
}

public sealed partial class BitwardenClient
{
    internal async Task<MasterPasswordChangeResult> ChangeMasterPasswordAsync(AccountProfile account, string token,
        string current, string replacement, string hint, byte[] userKey, bool modern, CancellationToken cancellation)
    {
        var kdf = await PreloginAsync(account, account.Email.Trim().ToLowerInvariant(), cancellation).ConfigureAwait(false);
        cancellation.ThrowIfCancellationRequested();
        var oldBytes = Encoding.UTF8.GetBytes(current);
        var newBytes = Encoding.UTF8.GetBytes(replacement);
        byte[]? oldKey = null, newKey = null;
        JsonObject payload;
        try
        {
            oldKey = await BitwardenCrypto.DeriveMasterKeyAsync(oldBytes, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            newKey = await BitwardenCrypto.DeriveMasterKeyAsync(newBytes, kdf).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            var newHash = PasswordAuthenticationHash(newKey, newBytes);
            var wrapped = BitwardenCrypto.WrapUserKey(userKey, newKey);
            var parameters = new JsonObject { ["kdfType"] = kdf.Type, ["iterations"] = kdf.Iterations };
            if (kdf.Type == 1)
            {
                parameters["memory"] = kdf.Memory;
                parameters["parallelism"] = kdf.Parallelism;
            }
            var unlockData = new JsonObject
            {
                ["kdf"] = parameters.DeepClone(), ["salt"] = kdf.Salt, ["masterKeyWrappedUserKey"] = wrapped,
            };
            payload = new JsonObject
            {
                ["masterPasswordHash"] = PasswordAuthenticationHash(oldKey, oldBytes),
                ["masterPasswordHint"] = hint,
                ["authenticationData"] = new JsonObject
                {
                    ["kdf"] = parameters, ["salt"] = kdf.Salt, ["masterPasswordAuthenticationHash"] = newHash,
                },
                ["unlockData"] = unlockData,
            };
            if (modern) unlockData["containedKeyId"] = BitwardenCoseCrypto.KeyId(userKey);
            else
            {
                // Vaultwarden and older Bitwarden servers consume these two legacy fields.
                payload["newMasterPasswordHash"] = newHash;
                payload["key"] = wrapped;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldBytes);
            CryptographicOperations.ZeroMemory(newBytes);
            if (oldKey is not null) CryptographicOperations.ZeroMemory(oldKey);
            if (newKey is not null) CryptographicOperations.ZeroMemory(newKey);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, Api(account, "accounts/password"))
        {
            Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        cancellation.ThrowIfCancellationRequested();
        try
        {
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
            return response.StatusCode switch
            {
                HttpStatusCode.OK or HttpStatusCode.NoContent => MasterPasswordChangeResult.Changed,
                HttpStatusCode.BadRequest or HttpStatusCode.Forbidden or HttpStatusCode.UnprocessableEntity
                    or HttpStatusCode.Conflict => MasterPasswordChangeResult.Rejected,
                HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed => MasterPasswordChangeResult.Unsupported,
                HttpStatusCode.Unauthorized => throw new BitwardenException(BitwardenProblem.SessionExpired),
                _ => MasterPasswordChangeResult.Unconfirmed,
            };
        }
        catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException)
        {
            return MasterPasswordChangeResult.Unconfirmed;
        }
    }
}
