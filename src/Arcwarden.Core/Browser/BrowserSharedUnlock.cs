using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal interface IBrowserSharedUnlockHost
{
    bool IsEnabled { get; }
    Task<IReadOnlyList<Guid>> ListUsersAsync(CancellationToken cancellation);
    Task<byte[]?> ExportUserKeyAsync(Guid userId, CancellationToken cancellation);
    Task<long?> GetLastActivityAsync(Guid userId, CancellationToken cancellation);
    Task MergeLastActivityAsync(Guid userId, long remoteUnixMs, CancellationToken cancellation);
    Task LockUserAsync(Guid userId, CancellationToken cancellation);
    Task<bool> UnlockUserAsync(Guid userId, byte[] userKey, CancellationToken cancellation);
}

internal sealed class BrowserSharedUnlockHub
{
    internal const string Topic = "password-manager.shared-unlock.sync";
    internal static readonly TimeSpan SyncInterval = TimeSpan.FromSeconds(5);
    internal static readonly TimeSpan PeerStaleAfter = TimeSpan.FromSeconds(30);

    private readonly record struct TimestampedLockState(bool Unlocked, long ChangedAt);

    private sealed class PeerEntry(Func<byte[], CancellationToken, Task> send)
    {
        public Func<byte[], CancellationToken, Task> Send { get; } = send;
        public long LastSeenTick;
        public bool Active;
    }

    private readonly IBrowserSharedUnlockHost _host;
    private readonly Func<long> _nowUnixMs;
    private readonly Lock _stateLock = new();
    private readonly Dictionary<Guid, TimestampedLockState> _states = [];
    private readonly ConcurrentDictionary<Guid, PeerEntry> _peers = new();

    public BrowserSharedUnlockHub(IBrowserSharedUnlockHost host, Func<long>? nowUnixMs = null)
    {
        _host = host;
        _nowUnixMs = nowUnixMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    public event Action? ActivePeersChanged;

    public void RegisterPeer(Guid peerId, Func<byte[], CancellationToken, Task> sendPayload) =>
        _peers[peerId] = new PeerEntry(sendPayload);

    public void UnregisterPeer(Guid peerId)
    {
        if (_peers.TryRemove(peerId, out var removed) && removed.Active)
            ActivePeersChanged?.Invoke();
    }

    public bool HasActivePeers => _peers.Values.Any(peer => peer.Active && Stopwatch.GetElapsedTime(peer.LastSeenTick) <= PeerStaleAfter);

    public static bool Supersedes(bool incomingUnlocked, long incomingChangedAt, bool? recordedUnlocked, long recordedChangedAt)
    {
        if (incomingChangedAt > recordedChangedAt) return true;
        if (incomingChangedAt < recordedChangedAt) return false;
        // Equal timestamps are ambiguous (concurrent transitions within the same ms): fail closed toward Locked.
        return !incomingUnlocked && recordedUnlocked == true;
    }

    public async Task HandleIncomingAsync(Guid peerId, ReadOnlyMemory<byte> clearJson, CancellationToken cancellation)
    {
        if (!_host.IsEnabled) return;
        if (!TryParseSync(clearJson.Span, out var userId, out var incomingUnlocked, out var changedAt, out var userKey, out var lastActivity))
            return;

        try
        {
            var users = await _host.ListUsersAsync(cancellation).ConfigureAwait(false);
            PruneUnknownUsers(users);
            if (!users.Contains(userId)) return;

            if (lastActivity is { } remoteActivity)
            {
                var capped = Math.Min(remoteActivity, _nowUnixMs());
                await _host.MergeLastActivityAsync(userId, capped, cancellation).ConfigureAwait(false);
            }

            var firstContact = MarkPeerActive(peerId);

            TimestampedLockState? recorded;
            lock (_stateLock)
                recorded = _states.TryGetValue(userId, out var existing) ? existing : null;

            if (Supersedes(incomingUnlocked, changedAt, recorded?.Unlocked, recorded?.ChangedAt ?? 0))
            {
                var wasUnlocked = recorded?.Unlocked ?? false;
                var liveKey = await _host.ExportUserKeyAsync(userId, cancellation).ConfigureAwait(false);
                var currentlyUnlocked = liveKey is not null;
                if (liveKey is not null) CryptographicOperations.ZeroMemory(liveKey);

                var differs = incomingUnlocked != (recorded is not null ? wasUnlocked : currentlyUnlocked);

                if (incomingUnlocked)
                {
                    if (userKey is null) return;
                    var applied = (!differs && currentlyUnlocked) || await _host.UnlockUserAsync(userId, userKey, cancellation).ConfigureAwait(false);
                    if (applied)
                    {
                        RecordRemoteState(userId, new TimestampedLockState(true, changedAt));
                        if (differs || !currentlyUnlocked)
                            await RelayUserAsync(userId, unlocked: true, changedAt, userKey, excludingPeer: peerId, cancellation).ConfigureAwait(false);
                    }
                }
                else
                {
                    RecordRemoteState(userId, new TimestampedLockState(false, changedAt));
                    if (differs || currentlyUnlocked)
                    {
                        await _host.LockUserAsync(userId, cancellation).ConfigureAwait(false);
                        await RelayUserAsync(userId, unlocked: false, changedAt, userKey: null, excludingPeer: peerId, cancellation).ConfigureAwait(false);
                    }
                }
            }

            if (firstContact)
                await SyncAllUsersToPeerAsync(peerId, users, cancellation).ConfigureAwait(false);
        }
        finally
        {
            if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
        }
    }

    public async Task NotifyLocalLockAsync(Guid userId, CancellationToken cancellation = default)
    {
        if (userId == Guid.Empty) return;
        var changedAt = RecordLocalState(userId, unlocked: false);
        if (!_host.IsEnabled) return;
        await BroadcastUserAsync(userId, unlocked: false, changedAt, userKey: null, excludingPeer: null, cancellation).ConfigureAwait(false);
    }

    public async Task NotifyLocalUnlockAsync(Guid userId, CancellationToken cancellation = default)
    {
        if (userId == Guid.Empty) return;
        var changedAt = RecordLocalState(userId, unlocked: true);
        if (!_host.IsEnabled) return;
        var key = await _host.ExportUserKeyAsync(userId, cancellation).ConfigureAwait(false);
        if (key is null) return;
        try
        {
            await BroadcastUserAsync(userId, unlocked: true, changedAt, key, excludingPeer: null, cancellation).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public void ForgetUser(Guid userId)
    {
        lock (_stateLock) _states.Remove(userId);
    }

    public async Task SyncActivePeersOnceAsync(CancellationToken cancellation)
    {
        if (!_host.IsEnabled) return;
        PruneStalePeers();
        if (!HasActivePeers) return;

        var users = await _host.ListUsersAsync(cancellation).ConfigureAwait(false);
        PruneUnknownUsers(users);
        foreach (var userId in users)
        {
            cancellation.ThrowIfCancellationRequested();
            await SyncUserToAllActivePeersAsync(userId, cancellation).ConfigureAwait(false);
        }
    }

    public async Task RunPeriodicSyncAsync(CancellationToken cancellation)
    {
        using var timer = new PeriodicTimer(SyncInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellation).ConfigureAwait(false))
            {
                try { await SyncActivePeersOnceAsync(cancellation).ConfigureAwait(false); }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { break; }
                catch (Exception error) when (error is IOException or CryptographicException or ObjectDisposedException
                    or InvalidOperationException or FormatException)
                {
                    // Transient browser disconnect or stale peer write during periodic sync; next tick retries.
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private bool MarkPeerActive(Guid peerId)
    {
        if (!_peers.TryGetValue(peerId, out var entry)) return false;
        entry.LastSeenTick = Stopwatch.GetTimestamp();
        if (entry.Active) return false;
        entry.Active = true;
        ActivePeersChanged?.Invoke();
        return true;
    }

    private void PruneStalePeers()
    {
        var pruned = false;
        foreach (var (id, entry) in _peers)
        {
            if (entry.Active && Stopwatch.GetElapsedTime(entry.LastSeenTick) > PeerStaleAfter)
            {
                entry.Active = false;
                pruned = true;
            }
        }
        if (pruned) ActivePeersChanged?.Invoke();
    }

    private void PruneUnknownUsers(IReadOnlyList<Guid> users)
    {
        lock (_stateLock)
        {
            if (_states.Count == 0) return;
            foreach (var key in _states.Keys.Where(id => !users.Contains(id)).ToArray())
                _states.Remove(key);
        }
    }

    private static long NextChangedAt(long previous, long nowMs) =>
        Math.Max(previous >= long.MaxValue - 1 ? long.MaxValue : previous + 1, nowMs);

    private long RecordLocalState(Guid userId, bool unlocked)
    {
        lock (_stateLock)
        {
            var previous = _states.TryGetValue(userId, out var existing) ? existing.ChangedAt : 0;
            var changedAt = NextChangedAt(previous, _nowUnixMs());
            _states[userId] = new TimestampedLockState(unlocked, changedAt);
            return changedAt;
        }
    }

    private void RecordRemoteState(Guid userId, TimestampedLockState state)
    {
        lock (_stateLock)
        {
            var existing = _states.TryGetValue(userId, out var current) ? current : (TimestampedLockState?)null;
            if (Supersedes(state.Unlocked, state.ChangedAt, existing?.Unlocked, existing?.ChangedAt ?? 0))
                _states[userId] = state;
        }
    }

    private async Task SyncAllUsersToPeerAsync(Guid peerId, IReadOnlyList<Guid> users, CancellationToken cancellation)
    {
        if (!_peers.TryGetValue(peerId, out var entry)) return;
        foreach (var userId in users)
        {
            cancellation.ThrowIfCancellationRequested();
            var (unlocked, changedAt, key, lastActivity) = await BuildAdvertisedSnapshotAsync(userId, cancellation).ConfigureAwait(false);
            try
            {
                var payload = SerializeSync(userId, unlocked, changedAt, key, lastActivity);
                try { await SendQuietlyAsync(entry, payload, cancellation).ConfigureAwait(false); }
                finally { CryptographicOperations.ZeroMemory(payload); }
            }
            finally
            {
                if (key is not null) CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    private async Task SyncUserToAllActivePeersAsync(Guid userId, CancellationToken cancellation)
    {
        var (unlocked, changedAt, key, lastActivity) = await BuildAdvertisedSnapshotAsync(userId, cancellation).ConfigureAwait(false);
        try
        {
            await BroadcastUserAsync(userId, unlocked, changedAt, key, excludingPeer: null, cancellation, lastActivity).ConfigureAwait(false);
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task<(bool Unlocked, long ChangedAt, byte[]? UserKey, long? LastActivity)> BuildAdvertisedSnapshotAsync(
        Guid userId, CancellationToken cancellation)
    {
        var liveKey = await _host.ExportUserKeyAsync(userId, cancellation).ConfigureAwait(false);
        var lastActivity = await _host.GetLastActivityAsync(userId, cancellation).ConfigureAwait(false);

        TimestampedLockState state;
        lock (_stateLock)
        {
            if (_states.TryGetValue(userId, out var recorded))
            {
                // Keep recorded state consistent with live session state.
                if (recorded.Unlocked && liveKey is null)
                {
                    state = new TimestampedLockState(false, NextChangedAt(recorded.ChangedAt, _nowUnixMs()));
                    _states[userId] = state;
                }
                else if (!recorded.Unlocked && liveKey is not null)
                {
                    state = new TimestampedLockState(true, NextChangedAt(recorded.ChangedAt, _nowUnixMs()));
                    _states[userId] = state;
                }
                else state = recorded;
            }
            else if (liveKey is not null)
            {
                state = new TimestampedLockState(true, _nowUnixMs());
                _states[userId] = state;
            }
            else
            {
                // Unobserved locked user advertises changed_at = 0 so it does not override an unlocked peer.
                state = new TimestampedLockState(false, 0);
            }
        }

        return (state.Unlocked && liveKey is not null, state.ChangedAt, state.Unlocked ? liveKey : null, lastActivity);
    }

    private Task RelayUserAsync(Guid userId, bool unlocked, long changedAt, byte[]? userKey, Guid excludingPeer,
        CancellationToken cancellation) =>
        BroadcastUserAsync(userId, unlocked, changedAt, userKey, excludingPeer, cancellation);

    private async Task BroadcastUserAsync(Guid userId, bool unlocked, long changedAt, byte[]? userKey, Guid? excludingPeer,
        CancellationToken cancellation, long? preloadedActivity = null)
    {
        var recipients = _peers.Where(pair => pair.Value.Active && pair.Key != excludingPeer)
            .Select(pair => pair.Value).ToArray();
        if (recipients.Length == 0) return;

        var lastActivity = preloadedActivity ?? await _host.GetLastActivityAsync(userId, cancellation).ConfigureAwait(false);
        var payload = SerializeSync(userId, unlocked, changedAt, userKey, lastActivity);
        try
        {
            foreach (var recipient in recipients)
                await SendQuietlyAsync(recipient, payload, cancellation).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    private static async Task SendQuietlyAsync(PeerEntry peer, byte[] payload, CancellationToken cancellation)
    {
        try { await peer.Send(payload, cancellation).ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or OperationCanceledException or ObjectDisposedException
            or InvalidOperationException or CryptographicException) { }
    }

    internal static byte[] SerializeSync(Guid userId, bool unlocked, long changedAt, byte[]? userKey, long? lastActivity) =>
        BrowserUnlockProtocol.Write(writer =>
        {
            writer.WriteString("user_id", userId.ToString("D"));
            writer.WriteStartObject("state");
            if (unlocked && userKey is not null && BrowserUnlockProtocol.IsSupportedUserKey(userKey))
            {
                writer.WriteStartObject("lock_state");
                writer.WriteStartObject("Unlocked");
                writer.WriteBase64String("user_key", userKey);
                writer.WriteEndObject();
                writer.WriteEndObject();
            }
            else
            {
                writer.WriteString("lock_state", "Locked");
            }
            writer.WriteNumber("changed_at", Math.Max(0, changedAt));
            writer.WriteEndObject();
            if (lastActivity is { } activity and >= 0)
                writer.WriteNumber("last_activity", activity);
        });

    internal static bool TryParseSync(ReadOnlySpan<byte> clearJson, out Guid userId, out bool unlocked,
        out long changedAt, out byte[]? userKey, out long? lastActivity)
    {
        userId = Guid.Empty;
        unlocked = false;
        changedAt = 0;
        userKey = null;
        lastActivity = null;

        JsonDocument document;
        try { document = JsonDocument.Parse(clearJson.ToArray()); }
        catch (JsonException) { return false; }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            if (!Guid.TryParseExact(root.Text("user_id"), "D", out userId) || userId == Guid.Empty)
                return false;

            var state = root.Field("state");
            if (state.ValueKind != JsonValueKind.Object) return false;
            var changedField = state.Field("changed_at");
            if (changedField.ValueKind != JsonValueKind.Number || !changedField.TryGetInt64(out changedAt)
                || changedAt < 0 || changedAt == long.MaxValue)
                return false;

            var lockState = state.Field("lock_state");
            if (lockState.ValueKind == JsonValueKind.String)
            {
                if (lockState.GetString() != "Locked") return false;
                unlocked = false;
            }
            else if (lockState.ValueKind == JsonValueKind.Object)
            {
                var unlockedObj = lockState.Field("Unlocked");
                if (unlockedObj.ValueKind != JsonValueKind.Object) return false;
                var encodedKey = unlockedObj.Text("user_key");
                if (string.IsNullOrWhiteSpace(encodedKey) || encodedKey.Length > 2048) return false;
                byte[] decoded;
                try { decoded = Convert.FromBase64String(encodedKey); }
                catch (FormatException) { return false; }
                if (!BrowserUnlockProtocol.IsSupportedUserKey(decoded))
                {
                    CryptographicOperations.ZeroMemory(decoded);
                    return false;
                }
                unlocked = true;
                userKey = decoded;
            }
            else return false;

            var activityField = root.Field("last_activity");
            if (activityField.ValueKind == JsonValueKind.Number)
            {
                if (!activityField.TryGetInt64(out var parsedActivity) || parsedActivity < 0)
                {
                    if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
                    userKey = null;
                    return false;
                }
                lastActivity = parsedActivity;
            }
            else if (activityField.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null))
            {
                if (userKey is not null) CryptographicOperations.ZeroMemory(userKey);
                userKey = null;
                return false;
            }

            return true;
        }
    }
}
