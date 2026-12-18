using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed record VaultPasswordHealthItem(Guid Id, int StrengthScore, int ReuseCount, bool IsWeak, bool IsReused, bool IsUnsecured = false);

internal sealed record VaultPasswordHealthReport(
    int Revision,
    int CheckedCount,
    int ExcludedCount,
    IReadOnlyList<VaultPasswordHealthItem> WeakItems,
    IReadOnlyList<VaultPasswordHealthItem> ReusedItems,
    IReadOnlyList<VaultPasswordHealthItem> UnsecuredItems,
    IReadOnlyDictionary<Guid, VaultPasswordHealthItem> ItemsById);

internal sealed record VaultPasswordExposureScanProgress(int Checked, int Total, int ExposedCount, int FailedCount);

internal sealed record VaultPasswordExposureReport(
    int Revision,
    int CheckedCount,
    int FailedCount,
    IReadOnlySet<Guid> ExposedIds);

public sealed partial class VaultSession
{
    private VaultPasswordHealthReport? _passwordHealthReport;
    private VaultPasswordExposureReport? _passwordExposureReport;

    internal bool CanViewPasswordHealth
    {
        get { lock (_state) return _key is not null && HasPremiumVaultFeatures(); }
    }

    internal VaultPasswordExposureReport? CachedPasswordExposureReport(int expectedRevision)
    {
        lock (_state)
        {
            return _key is not null && _revision == expectedRevision && _passwordExposureReport?.Revision == expectedRevision
                ? _passwordExposureReport : null;
        }
    }

    internal async Task<VaultPasswordHealthReport?> ScanPasswordHealthAsync(int expectedRevision, CancellationToken cancellation)
    {
        await _passwordScanGate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            return await Task.Run(() => ScanPasswordHealth(expectedRevision, cancellation), cancellation).ConfigureAwait(false);
        }
        finally
        {
            _passwordScanGate.Release();
        }
    }

    private VaultPasswordHealthReport? ScanPasswordHealth(int expectedRevision, CancellationToken cancellation)
    {
        Guid[] candidates;
        int excludedCount;
        lock (_state)
        {
            if (_key is null || _revision != expectedRevision || !HasPremiumVaultFeatures()) return null;
            if (_passwordHealthReport is { } cached && cached.Revision == expectedRevision) return cached;

            var eligible = new List<Guid>();
            excludedCount = 0;
            foreach (var (id, cipher) in _cipherIndex)
            {
                if (cipher.Number("type") != 1
                    || cipher.Field("deletedDate").ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
                    continue;
                if (CanCheckLoginPassword(cipher)) eligible.Add(id);
                else excludedCount++;
            }
            candidates = eligible.ToArray();
        }

        // Retain only keyed comparison hashes and strength scores; never keep decrypted passwords.
        var scores = new List<(Guid Id, int Score, Guid MatchKey, bool IsUnsecured)>(candidates.Length);
        var passwordlessUnsecured = new List<Guid>();
        var groupCounts = new Dictionary<Guid, int>(candidates.Length);
        Span<byte> comparisonKey = stackalloc byte[32];
        Span<byte> digest = stackalloc byte[32];
        RandomNumberGenerator.Fill(comparisonKey);
        try
        {
            for (var start = 0; start < candidates.Length; start += PasswordScanBatchSize)
            {
                cancellation.ThrowIfCancellationRequested();
                var batch = new List<(Guid Id, string? Password, string? UserName, bool IsUnsecured)>(PasswordScanBatchSize);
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
                                var login = content.TypeData(1);
                                var unsecured = HasUnsecuredWebsite(content, login);
                                var secret = content.Read(login.Text("password"));
                                if (secret is not { Length: > 0 })
                                {
                                    if (unsecured) batch.Add((id, null, null, true));
                                    continue;
                                }
                                var username = content.Read(login.Text("username"));
                                batch.Add((id, secret, username, unsecured));
                            }
                            catch (Exception error) when (error is CryptographicException or BitwardenException or FormatException) { }
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }

                foreach (var (id, secret, username, unsecured) in batch)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (secret is null)
                    {
                        passwordlessUnsecured.Add(id);
                        continue;
                    }
                    var strengthInput = secret.Length <= PasswordStrengthLimit ? secret : secret[..PasswordStrengthLimit];
                    string[]? inputs = string.IsNullOrWhiteSpace(username) ? null : [username];
                    var score = Zxcvbn.Core.EvaluatePassword(strengthInput, inputs).Score;
                    HMACSHA256.HashData(comparisonKey, MemoryMarshal.AsBytes(secret.AsSpan()), digest);
                    var match = new Guid(digest[..16]);
                    scores.Add((id, score, match, unsecured));
                    groupCounts[match] = groupCounts.GetValueOrDefault(match) + 1;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(comparisonKey);
            CryptographicOperations.ZeroMemory(digest);
        }

        cancellation.ThrowIfCancellationRequested();
        var weak = new List<VaultPasswordHealthItem>();
        var reused = new List<VaultPasswordHealthItem>();
        var unsecuredItems = new List<VaultPasswordHealthItem>();
        var reusedIds = new HashSet<Guid>();
        var byId = new Dictionary<Guid, VaultPasswordHealthItem>(scores.Count + passwordlessUnsecured.Count);
        foreach (var (id, score, match, isUnsecured) in scores)
        {
            var count = groupCounts[match];
            var isWeak = score < 3;
            var isReused = count > 1;
            var entry = new VaultPasswordHealthItem(id, score, count, isWeak, isReused, isUnsecured);
            byId[id] = entry;
            if (isWeak) weak.Add(entry);
            if (isReused)
            {
                reused.Add(entry);
                reusedIds.Add(id);
            }
            if (isUnsecured) unsecuredItems.Add(entry);
        }
        foreach (var id in passwordlessUnsecured)
        {
            var entry = new VaultPasswordHealthItem(id, 4, 1, IsWeak: false, IsReused: false, IsUnsecured: true);
            byId[id] = entry;
            unsecuredItems.Add(entry);
        }

        var report = new VaultPasswordHealthReport(expectedRevision, scores.Count, excludedCount, weak, reused, unsecuredItems, byId);
        lock (_state)
        {
            if (_key is null || _revision != expectedRevision) return null;
            _passwordHealthReport = report;
            _reusedPasswords = (expectedRevision, reusedIds);
            return report;
        }
    }

    internal static bool IsUnsecuredWebsite(string? raw, int? match = null)
    {
        if (match is 4 or 5 || string.IsNullOrWhiteSpace(raw)) return false;
        return Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback && uri.Host.Length > 0;
    }

    private static bool HasUnsecuredWebsite(CipherContent content, JsonElement login)
    {
        foreach (var entry in login.Array("uris"))
        {
            var match = entry.Field("match");
            int? mode = match.ValueKind == JsonValueKind.Number && match.TryGetInt32(out var value) ? value : null;
            if (IsUnsecuredWebsite(content.Read(entry.Text("uri")), mode))
                return true;
        }
        return false;
    }

    internal async Task<VaultPasswordExposureReport?> ScanPasswordExposuresAsync(
        int expectedRevision,
        PasswordExposureClient client,
        IProgress<VaultPasswordExposureScanProgress>? progress,
        CancellationToken cancellation)
    {
        Guid[] candidates;
        CancellationTokenSource linked;
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (_key is null || _revision != expectedRevision || _offline || !HasPremiumVaultFeatures()) return null;
            if (_passwordExposureRevision != expectedRevision)
            {
                _passwordExposureResults.Clear();
                _passwordExposureRevision = expectedRevision;
            }
            candidates = _cipherIndex.Where(entry => CanCheckLoginPassword(entry.Value)).Select(entry => entry.Key).ToArray();
            _passwordExposureLifetime ??= new CancellationTokenSource();
            linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation, _passwordExposureLifetime.Token);
        }

        using (linked)
        {
            var token = linked.Token;
            var exposedIds = new HashSet<Guid>();
            var pendingByPrefix = new Dictionary<string, List<(Guid Id, string Suffix)>>(StringComparer.OrdinalIgnoreCase);
            var total = 0;
            var checkedCount = 0;

            for (var start = 0; start < candidates.Length; start += PasswordScanBatchSize)
            {
                token.ThrowIfCancellationRequested();
                lock (_state)
                {
                    if (_key is null || _revision != expectedRevision || _offline) return null;
                    var key = RequireVaultKey();
                    try
                    {
                        var end = Math.Min(candidates.Length, start + PasswordScanBatchSize);
                        for (var index = start; index < end; index++)
                        {
                            token.ThrowIfCancellationRequested();
                            var id = candidates[index];
                            try
                            {
                                using var content = OpenCipherContent(FindCipher(id), key, 1);
                                if (content.Read(content.TypeData(1).Text("password")) is not { Length: > 0 } secret) continue;
                                total++;
                                if (_passwordExposureRevision == expectedRevision && _passwordExposureResults.TryGetValue(id, out var cached))
                                {
                                    checkedCount++;
                                    if (cached) exposedIds.Add(id);
                                    continue;
                                }
                                var range = PasswordExposureClient.GetRange(secret);
                                if (!pendingByPrefix.TryGetValue(range.Prefix, out var list))
                                    pendingByPrefix[range.Prefix] = list = [];
                                list.Add((id, range.Suffix));
                            }
                            catch (Exception error) when (error is CryptographicException or BitwardenException or FormatException) { }
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }
            }

            var failedCount = 0;
            progress?.Report(new(checkedCount, total, exposedIds.Count, failedCount));

            foreach (var (prefix, entries) in pendingByPrefix)
            {
                token.ThrowIfCancellationRequested();
                var suffixes = new HashSet<string>(entries.Select(entry => entry.Suffix), StringComparer.OrdinalIgnoreCase);
                HashSet<string>? matched;
                try
                {
                    matched = await client.FindExposedSuffixesAsync(prefix, suffixes, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException or OperationCanceledException)
                {
                    failedCount += entries.Count;
                    checkedCount += entries.Count;
                    progress?.Report(new(checkedCount, total, exposedIds.Count, failedCount));
                    continue;
                }

                token.ThrowIfCancellationRequested();
                lock (_state)
                {
                    if (_key is null || _revision != expectedRevision || _offline) return null;
                    if (_passwordExposureRevision != expectedRevision)
                    {
                        _passwordExposureResults.Clear();
                        _passwordExposureRevision = expectedRevision;
                    }
                    foreach (var (id, suffix) in entries)
                    {
                        var isExposed = matched.Contains(suffix);
                        if (isExposed) exposedIds.Add(id);
                        if (_passwordExposureResults.Count < 4096) _passwordExposureResults[id] = isExposed;
                    }
                }

                checkedCount += entries.Count;
                progress?.Report(new(checkedCount, total, exposedIds.Count, failedCount));
            }

            var report = new VaultPasswordExposureReport(expectedRevision, total - failedCount, failedCount, exposedIds);
            lock (_state)
            {
                if (_key is null || _revision != expectedRevision || _offline) return null;
                _passwordExposureReport = report;
                return report;
            }
        }
    }
}
