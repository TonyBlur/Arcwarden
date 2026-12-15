using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal enum MasterPasswordChangeResult { Changed, Unconfirmed, IncorrectCurrentPassword, PolicyRejected, Rejected, Unsupported }

public sealed partial class VaultSession
{
    internal bool CanChangeMasterPassword
    {
        get { lock (_state) return _key is not null && !_offline && _unlockKdf is not null; }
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

    private bool MeetsMasterPasswordPolicies(string password)
    {
        foreach (var policy in _snapshot.Body.Array("policies"))
        {
            if (policy.Number("type") != 1 || !PolicyApplies(policy, exemptOwners: false, exemptAdmins: false)) continue;
            var rules = policy.Object("data");
            if (password.Length < rules.Number("minLength")
                || rules.Field("requireUpper").ValueKind == System.Text.Json.JsonValueKind.True && !password.Any(char.IsAsciiLetterUpper)
                || rules.Field("requireLower").ValueKind == System.Text.Json.JsonValueKind.True && !password.Any(char.IsAsciiLetterLower)
                || rules.Field("requireNumbers").ValueKind == System.Text.Json.JsonValueKind.True && !password.Any(char.IsAsciiDigit)
                || rules.Field("requireSpecial").ValueKind == System.Text.Json.JsonValueKind.True && !password.Any(character => !char.IsLetterOrDigit(character) && !char.IsWhiteSpace(character)))
                return false;
            var minimum = rules.Number("minComplexity");
            if (minimum > 0 && Zxcvbn.Core.EvaluatePassword(password.Length <= 256 ? password : password[..256], [_account.Email]).Score < minimum)
                return false;
        }
        return true;
    }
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
