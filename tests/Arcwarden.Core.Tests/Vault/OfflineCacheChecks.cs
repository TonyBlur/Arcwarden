using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class OfflineCacheChecks
{
    private const string Password = "SyntheticOfflineMasterPassword!";

    public static async Task RunAsync()
    {
        var token = CancellationToken.None;
        var directory = Path.Combine(Path.GetTempPath(), "arcwarden-offline-check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            foreach (var mode in new[] { (Bytes: 32, Kdf: 0), (Bytes: 64, Kdf: 0), (Bytes: 64, Kdf: 1) })
            {
                using var server = new OrganizationChecks.OrganizationServer(mode.Bytes);
                using var connection = new Connection(server);
                using var http = new HttpClient(connection);
                var kdf = mode.Kdf == 0 ? new KdfParameters(0, 6000, 0, 0, "org@example.invalid")
                    : new KdfParameters(1, 2, 16, 1, "org@example.invalid");
                using var online = await server.OpenWithPasswordAsync(http, Password, kdf);
                var account = online.CacheAccount;
                var missingDirectory = Path.Combine(directory, "not-created");
                await new VaultCacheStore(missingDirectory).DeleteAsync(account, token);
                Check(!Directory.Exists(missingDirectory), "Signing out without a prior cache is successful and creates no directory.");
                var freeBytes = long.MaxValue;
                var store = new VaultCacheStore(directory, _ => freeBytes);
                var initial = online.ReadItems();
                await store.SaveAsync(online, token);
                Check(store.Exists(account), "Saving a synchronized vault must create its encrypted cache");
                var file = Path.Combine(directory, VaultCacheStore.Binding(account) + ".vault");
                var bytes = await File.ReadAllBytesAsync(file, token);
                var text = Encoding.UTF8.GetString(bytes);
                foreach (var sentinel in new[] { Password, "fixture-org-token", "fixture-refresh-token", "fixture org password",
                    "Fixture team", "org@example.invalid", Convert.ToBase64String(server.UserKey) })
                    Check(!text.Contains(sentinel, StringComparison.Ordinal), "The cache must not contain plaintext secrets, tokens or account metadata");

                connection.Offline = true;
                var requests = connection.Requests;
                Check(await store.UnlockAsync(new BitwardenClient(http), account with { RequireOnlineSignIn = true }, Password, token) is null
                    && store.Exists(account), "A signed-out profile cannot restore a remaining cache even with the correct password");
                Check(await store.UnlockAsync(new BitwardenClient(http), account, "Wrong synthetic password", token) is null,
                    "An incorrect password must not unlock even a legacy unauthenticated user-key envelope");
                using var offline = await store.UnlockAsync(new BitwardenClient(http), account, Password, token)
                    ?? throw new Exception("The correct password did not unlock its encrypted cache");
                Check(connection.Requests == requests && offline.IsOffline && offline.IsUnlocked && offline.HasMasterPassword,
                    "Offline unlock must derive and authenticate the cache locally without HTTP");
                Check(offline.UserId == online.UserId && offline.LastSynced == online.LastSynced
                    && offline.ReadPassword(server.Editable) == "fixture org password"
                    && offline.ReadPassword(server.Legacy) == "fixture legacy password"
                    && offline.ReadTotp(server.Editable, DateTimeOffset.UtcNow) is not null,
                    "Cached personal/org keys, last-sync time, passwords and TOTP must survive a process-style restore");
                var restored = offline.ReadItems();
                Check(restored.Items.Count == initial.Items.Count && restored.Organizations.Count == initial.Organizations.Count
                    && restored.Collections.Count == initial.Collections.Count
                    && restored.Items.Any(item => item.Editable && item.CanModify)
                    && restored.Items.All(item => !item.CanEditAttachments && !item.CanShare),
                    "Offline lists must retain content, organization metadata, and local editing while keeping online-only actions gated");
                Check(await offline.VerifyMasterPasswordAsync(Password, token)
                    && !await offline.VerifyMasterPasswordAsync("Wrong synthetic password", token), "Offline re-prompt must verify the same master password");
                var offlineDraft = offline.ReadEditDraft(server.Editable)!;
                var editedFields = new Dictionary<string, string>(offlineDraft.Fields, StringComparer.Ordinal)
                {
                    ["password"] = "offline-edited-secret-pass",
                };
                await offline.UpdateItemAsync(offlineDraft with { Fields = editedFields }, token);
                await offline.ModifyItemAsync(server.Legacy, VaultMutation.Favorite, token);
                var offlineNewDraft = VaultSession.NewDraft(1);
                var newFields = new Dictionary<string, string>(offlineNewDraft.Fields, StringComparer.Ordinal)
                {
                    ["name"] = "Offline Created Entry",
                    ["username"] = "offline-user",
                    ["password"] = "offline-created-secret-pass",
                };
                var offlineLocalId = await offline.CreateItemWithIdAsync(offlineNewDraft with { Fields = newFields }, token);
                Check(offlineLocalId != Guid.Empty && offline.PendingChangeCount == 3
                    && offline.ReadPassword(server.Editable) == "offline-edited-secret-pass"
                    && offline.ReadPassword(offlineLocalId) == "offline-created-secret-pass"
                    && offline.ReadItems().Items.Single(item => item.Id == server.Legacy).Favorite,
                    "Offline item updates, creations, and favorites must apply locally without HTTP");
                await Offline(() => offline.DeleteSendAsync(Guid.NewGuid(), token));
                Check(connection.Requests == requests, "Offline local edits and blocked online-only actions must not perform HTTP");
                await store.SaveAsync(offline, token);
                var offlineBytes = await File.ReadAllBytesAsync(file, token);
                var offlineText = Encoding.UTF8.GetString(offlineBytes);
                foreach (var sentinel in new[] { "offline-edited-secret-pass", "offline-created-secret-pass", "Offline Created Entry" })
                    Check(!offlineText.Contains(sentinel, StringComparison.Ordinal), "Pending offline edits in cache must remain encrypted");
                using (var exported = new MemoryStream())
                {
                    await offline.ExportVaultAsync(VaultExportFormat.PasswordProtectedJson, "SyntheticBackup!", exported, token);
                    Check(exported.Length > 0, "Encrypted local exports must remain available offline");
                }
                offline.Lock();
                Check(!offline.IsUnlocked && offline.ReadPassword(server.Editable) is null && offline.ReadItems().Items.Count == 0,
                    "Locking an offline session must revoke plaintext readers");
                Check(!offline.Unlock(new byte[mode.Bytes])
                    && !await offline.UnlockWithMasterPasswordAsync("Wrong synthetic password", token) && !offline.IsUnlocked,
                    "A valid-sized wrong key and the wrong password cannot reopen the in-process session");
                using (var cancelledUnlock = new CancellationTokenSource())
                {
                    cancelledUnlock.Cancel();
                    await Reject<OperationCanceledException>(() => offline.UnlockWithMasterPasswordAsync(Password, cancelledUnlock.Token));
                    Check(!offline.IsUnlocked, "A cancelled unlock must keep the session locked");
                }
                Check(await offline.UnlockWithMasterPasswordAsync(Password, token) && offline.IsOffline
                    && offline.ReadPassword(server.Editable) == "offline-edited-secret-pass" && connection.Requests == requests,
                    "An already logged-in vault unlocks in memory without a cache read or server request");
                using var reopened = await store.UnlockAsync(new BitwardenClient(http), account, Password, token)
                    ?? throw new Exception("Offline cache must survive locking");
                Check(reopened.PendingChangeCount == 3
                    && reopened.ReadPassword(server.Editable) == "offline-edited-secret-pass"
                    && reopened.ReadPassword(offlineLocalId) == "offline-created-secret-pass",
                    "Pending offline edits must survive reopening from the encrypted cache");
                connection.Offline = false;
                connection.RequireRefresh = true;
                connection.RefreshStatus = HttpStatusCode.TooManyRequests;
                await Reject<HttpRequestException>(() => reopened.SyncAsync(token));
                Check(reopened.IsUnlocked && reopened.IsOffline && reopened.PendingChangeCount == 3 && store.Exists(account),
                    "A temporarily throttled refresh must keep the local session, pending edits, and cache intact.");
                connection.RefreshStatus = HttpStatusCode.BadRequest;
                await Reject<BitwardenException>(() => reopened.SyncAsync(token), BitwardenProblem.SessionExpired);
                connection.RefreshStatus = HttpStatusCode.OK;
                connection.Refreshes = 0;
                await reopened.SyncAsync(token);
                Check(!reopened.IsOffline && reopened.PendingChangeCount == 0 && connection.Refreshes == 1
                    && reopened.ReadPassword(server.Editable) == "offline-edited-secret-pass"
                    && reopened.ReadItems().Items.Any(item => item.Name == "Offline Created Entry")
                    && reopened.ReadItems().Items.Single(item => item.Id == server.Legacy).Favorite
                    && reopened.ReadItems().Items.Any(item => item.Editable),
                    "Reconnection must refresh cached tokens, flush queued offline edits, synchronize, and preserve editing permissions");
                await store.SaveAsync(reopened, token);
                using (var refreshed = await store.UnlockAsync(new BitwardenClient(http), account, Password, token))
                {
                    Check(refreshed is not null, "A refreshed session must remain locally unlockable");
                    await refreshed!.SyncAsync(token);
                    Check(connection.Refreshes == 1, "A cache update must persist the rotated tokens rather than replay old refresh credentials");
                }
                bytes = await File.ReadAllBytesAsync(file, token);
                freeBytes = 0;
                await Reject<IOException>(() => store.SaveAsync(reopened, token));
                Check((await File.ReadAllBytesAsync(file, token)).AsSpan().SequenceEqual(bytes),
                    "Insufficient space must leave the last usable cache untouched");
                freeBytes = long.MaxValue;
                var lockingStore = new VaultCacheStore(directory, _ =>
                {
                    reopened.Lock(); reopened.Unlock(server.UserKey);
                    return long.MaxValue;
                });
                await Reject<OperationCanceledException>(() => lockingStore.SaveAsync(reopened, token));
                Check((await File.ReadAllBytesAsync(file, token)).AsSpan().SequenceEqual(bytes)
                    && Directory.GetFiles(directory, "*.tmp").Length == 0,
                    "Lock/reunlock during a cache write must retain the prior cache and remove temporary output");
                using (var cancelled = new CancellationTokenSource())
                {
                    cancelled.Cancel();
                    await Reject<OperationCanceledException>(() => store.SaveAsync(reopened, cancelled.Token));
                }
                var header = JsonNode.Parse(bytes)!.AsObject();
                var entropy = Convert.FromHexString(VaultCacheStore.Binding(account));
                var clearHeader = WindowsCacheProtection.Unprotect(Convert.FromBase64String(header["protectedHeader"]!.GetValue<string>()), entropy);
                var metadata = JsonNode.Parse(clearHeader)!;
                CryptographicOperations.ZeroMemory(clearHeader);
                metadata["kdf"]!["iterations"] = mode.Kdf == 0 ? 6001 : 3;
                header["protectedHeader"] = Convert.ToBase64String(WindowsCacheProtection.Protect(Encoding.UTF8.GetBytes(metadata.ToJsonString()), entropy));
                await File.WriteAllTextAsync(file, header.ToJsonString(), token);
                Check(await store.UnlockAsync(new BitwardenClient(http), account, Password, token) is null,
                    "Password-unlock metadata must be authenticated, preventing KDF-header tampering");
                metadata["kdf"]!["iterations"] = mode.Kdf == 0 ? 6000 : 2;
                metadata["wrappedKey"] = "99.unsupported";
                header["protectedHeader"] = Convert.ToBase64String(WindowsCacheProtection.Protect(Encoding.UTF8.GetBytes(metadata.ToJsonString()), entropy));
                await File.WriteAllTextAsync(file, header.ToJsonString(), token);
                Check(await store.UnlockAsync(new BitwardenClient(http), account, Password, token) is null,
                    "Unsupported cache key envelopes fail closed without returning a session");
                header = JsonNode.Parse(bytes)!.AsObject();
                var cipher = header["data"]!.GetValue<string>();
                var parts = cipher[2..].Split('|');
                var damaged = Convert.FromBase64String(parts[1]); damaged[0] ^= 1;
                header["data"] = "2." + parts[0] + "|" + Convert.ToBase64String(damaged) + "|" + parts[2];
                await File.WriteAllTextAsync(file, header.ToJsonString(), token);
                Check(await store.UnlockAsync(new BitwardenClient(http), account, Password, token) is null,
                    "Corrupted ciphertext must fail authentication before a session is restored");
                await File.WriteAllBytesAsync(file, bytes, token);
                var other = account with { Id = Guid.NewGuid(), Endpoints = new ServerOverrides(Api: "https://other.invalid/api") };
                var otherFile = Path.Combine(directory, VaultCacheStore.Binding(other) + ".vault");
                File.Copy(file, otherFile);
                Check(await store.UnlockAsync(new BitwardenClient(http), other, Password, token) is null,
                    "Copies must remain bound to the original profile and service endpoints");
                await store.DeleteAsync(other, token);
                Check(store.Exists(account), "Deleting another profile must retain this account's cache");
                if (OperatingSystem.IsWindows())
                {
                    using var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                    await Reject<IOException>(() => store.RevokeAsync(account, token));
                    var afterRestart = new VaultCacheStore(directory);
                    Check(File.Exists(file) && !afterRestart.Exists(account)
                        && await afterRestart.UnlockAsync(new BitwardenClient(http), account, Password, token) is null,
                        "The on-disk revocation marker must block offline restore after a held cache could not be removed.");
                    await Reject<VaultInputException>(() => afterRestart.SaveAsync(offline, token));
                }
                await store.RevokeAsync(account, token);
                Check(!File.Exists(file) && File.Exists(file + ".revoked"), "Successful revoked-cache deletion keeps its marker until sign-in.");
                connection.RequireRefresh = false;
                using (var fresh = await server.OpenWithPasswordAsync(http, Password, kdf))
                {
                    await store.SaveAsync(fresh, token);
                    using var current = await new VaultCacheStore(directory).UnlockAsync(new BitwardenClient(http), account, Password, token);
                    Check(current?.IsUnlocked == true && !File.Exists(file + ".revoked"),
                        "A fresh authenticated snapshot replaces the blocked cache and re-enables local unlock.");
                }
                reopened.Dispose();
                var rejectedSave = Reject<BitwardenException>(() => store.SaveAsync(reopened, token));
                await store.DeleteAsync(account, token);
                await rejectedSave;
                Check(!store.Exists(account) && Directory.GetFiles(directory, "*.tmp").Length == 0,
                    "Signing out must remove its cache and completed writes must leave no temporary files");
            }
        }
        finally
        {
            foreach (var file in Directory.GetFiles(directory)) File.Delete(file);
            Directory.Delete(directory);
        }
        Console.WriteLine("PASS: authenticated offline vault cache; 32/64-byte user keys, PBKDF2/Argon2id, local password/re-prompt, organizations/TOTP, offline encrypted edits/creates/favorites, pending-queue persistence and reconnect flush, online-only Send/attachment guards, token refresh/reconnection, rotated-token persistence, tamper/profile binding, cancellation, low-space preservation, throttled refresh, durable revocation, and fresh sign-in recovery.");
    }

    private sealed class Connection(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal bool Offline, RequireRefresh;
        internal HttpStatusCode RefreshStatus = HttpStatusCode.OK;
        internal int Requests, Refreshes;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Requests++;
            if (Offline) throw new HttpRequestException("Synthetic offline connection");
            if (request.RequestUri!.AbsolutePath.EndsWith("/connect/token", StringComparison.Ordinal))
            {
                Refreshes++;
                return Task.FromResult(new HttpResponseMessage(RefreshStatus)
                {
                    Content = new StringContent(RefreshStatus switch
                    {
                        HttpStatusCode.OK => """{"access_token":"fresh-cache-token","refresh_token":"rotated-cache-refresh"}""",
                        HttpStatusCode.BadRequest => """{"error":"invalid_grant"}""",
                        _ => """{"error":"temporarily_unavailable"}""",
                    }, Encoding.UTF8, "application/json"),
                });
            }
            if (RequireRefresh && request.Headers.Authorization?.Parameter != "fresh-cache-token")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
            return base.SendAsync(request, cancellation);
        }
    }
    private static async Task Offline(Func<Task> action)
    {
        try { await action(); }
        catch (BitwardenException error) when (error.Problem == BitwardenProblem.Offline) { return; }
        throw new Exception("An offline mutation was not blocked");
    }
    private static async Task Reject<T>(Func<Task> action, BitwardenProblem? problem = null) where T : Exception
    {
        try { await action(); }
        catch (T error) when (problem is null || error is BitwardenException bitwarden && bitwarden.Problem == problem) { return; }
        throw new Exception("Expected cache operation to be rejected: " + typeof(T).Name);
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
}
