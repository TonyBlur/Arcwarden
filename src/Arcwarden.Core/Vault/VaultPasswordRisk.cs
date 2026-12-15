using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

[Flags]
internal enum LoginPasswordRisk
{
    None = 0,
    Weak = 1,
    Reused = 2,
}

public sealed partial class VaultSession
{
    private const int PasswordStrengthLimit = 256;
    private const int PasswordScanBatchSize = 16;
    private readonly SemaphoreSlim _passwordScanGate = new(1);
    private (int Revision, HashSet<Guid> Items)? _reusedPasswords;

    internal bool CanCheckLoginPassword(Guid id)
    {
        lock (_state)
            return _key is not null && HasPremiumVaultFeatures() && CanCheckLoginPassword(FindCipher(id));
    }

    internal async Task<LoginPasswordRisk?> CheckLoginPasswordAsync(Guid id, int expectedRevision, CancellationToken cancellation)
    {
        await _passwordScanGate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            return await Task.Run(() => CheckLoginPassword(id, expectedRevision, cancellation), cancellation).ConfigureAwait(false);
        }
        finally
        {
            _passwordScanGate.Release();
        }
    }

    private LoginPasswordRisk? CheckLoginPassword(Guid id, int expectedRevision, CancellationToken cancellation)
    {
        string? password, username;
        lock (_state)
        {
            var cipher = FindCipher(id);
            if (_key is null || _revision != expectedRevision || !HasPremiumVaultFeatures() || !CanCheckLoginPassword(cipher))
                return null;
            var key = RequireVaultKey();
            try
            {
                using var content = OpenCipherContent(cipher, key, 1);
                var login = content.TypeData(1);
                password = content.Read(login.Text("password"));
                username = content.Read(login.Text("username"));
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        if (string.IsNullOrEmpty(password)) return null;
        cancellation.ThrowIfCancellationRequested();
        var strengthInput = password.Length <= PasswordStrengthLimit ? password : password[..PasswordStrengthLimit];
        string[]? inputs = string.IsNullOrWhiteSpace(username) ? null : [username];
        var risk = Zxcvbn.Core.EvaluatePassword(strengthInput, inputs).Score < 3 ? LoginPasswordRisk.Weak : LoginPasswordRisk.None;
        var reused = FindReusedPasswords(expectedRevision, cancellation);
        cancellation.ThrowIfCancellationRequested();
        lock (_state)
        {
            if (reused is null || _key is null || _revision != expectedRevision) return null;
            return reused.Contains(id) ? risk | LoginPasswordRisk.Reused : risk;
        }
    }

    private HashSet<Guid>? FindReusedPasswords(int expectedRevision, CancellationToken cancellation)
    {
        Guid[] candidates;
        lock (_state)
        {
            if (_key is null || _revision != expectedRevision) return null;
            if (_reusedPasswords is { } cached && cached.Revision == expectedRevision) return cached.Items;
            candidates = _cipherIndex.Where(entry => CanCheckLoginPassword(entry.Value)).Select(entry => entry.Key).ToArray();
        }

        // Retain only keyed comparisons during the scan and item IDs afterwards.
        var firstUses = new Dictionary<Guid, Guid>(candidates.Length);
        var reused = new HashSet<Guid>();
        Span<byte> comparisonKey = stackalloc byte[32];
        Span<byte> digest = stackalloc byte[32];
        RandomNumberGenerator.Fill(comparisonKey);
        try
        {
            for (var start = 0; start < candidates.Length; start += PasswordScanBatchSize)
            {
                cancellation.ThrowIfCancellationRequested();
                lock (_state)
                {
                    if (_key is null || _revision != expectedRevision) return null;
                    var key = RequireVaultKey();
                    try
                    {
                        var end = Math.Min(candidates.Length, start + PasswordScanBatchSize);
                        for (var index = start; index < end; index++)
                        {
                            cancellation.ThrowIfCancellationRequested();
                            var id = candidates[index];
                            try
                            {
                                using var content = OpenCipherContent(FindCipher(id), key, 1);
                                if (content.Read(content.TypeData(1).Text("password")) is not { Length: > 0 } secret) continue;
                                HMACSHA256.HashData(comparisonKey, MemoryMarshal.AsBytes(secret.AsSpan()), digest);
                                var match = new Guid(digest[..16]);
                                if (firstUses.TryGetValue(match, out var first))
                                {
                                    reused.Add(first);
                                    reused.Add(id);
                                }
                                else
                                    firstUses.Add(match, id);
                            }
                            catch (Exception error) when (error is CryptographicException or BitwardenException or FormatException) { }
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(comparisonKey);
            CryptographicOperations.ZeroMemory(digest);
        }

        cancellation.ThrowIfCancellationRequested();
        lock (_state)
        {
            if (_key is null || _revision != expectedRevision) return null;
            _reusedPasswords = (expectedRevision, reused);
            return reused;
        }
    }

    private bool CanCheckLoginPassword(JsonElement cipher) => cipher.Number("type") == 1
        && cipher.Field("deletedDate").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined
        && ItemReprompt(cipher) == 0 && CanReadSecrets(cipher);
}
