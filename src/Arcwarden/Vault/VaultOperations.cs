using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Xaml.Controls;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private enum SyncTrigger { Manual, Periodic, Unlock, Reconnect, ServerNotification }
    private enum VaultOperationStatus { Idle, Writing, Syncing }

    // Each invocation keeps its account and security epoch. UI callbacks run on the window's dispatcher.
    private sealed record VaultOperationScope(VaultSession? Session, UiText Text,
        Func<bool> IsCurrent, Func<VaultSession, bool> IsActiveSession,
        Action<VaultOperationStatus> RenderStatus, Action Refresh,
        Func<VaultSession, bool> PersistSecurityVersion, Func<VaultSession, Task> ExpireSession,
        Action<string, InfoBarSeverity> Notify);

    private sealed class VaultOperations
    {
        private (VaultSession? Session, DateTimeOffset Time) _lastAttempt;
        public VaultOperationStatus Status { get; private set; }
        public bool IsPending => Status != VaultOperationStatus.Idle;

        public DateTimeOffset LastAttemptFor(VaultSession session) =>
            ReferenceEquals(_lastAttempt.Session, session) ? _lastAttempt.Time : default;

        private bool CanStart(VaultOperationScope scope) =>
            !IsPending && scope.Session is { IsUnlocked: true } session
            && scope.IsCurrent() && scope.IsActiveSession(session);

        private void SetStatus(VaultOperationScope scope, VaultOperationStatus status)
        {
            Status = status;
            scope.RenderStatus(status);
        }

        private void Finish(VaultOperationScope scope, Action? settled = null)
        {
            SetStatus(scope, VaultOperationStatus.Idle);
            try { settled?.Invoke(); }
            finally { scope.Refresh(); }
        }

        public async void Sync(VaultOperationScope scope, SyncTrigger trigger, CancellationToken cancellation,
            VaultIncrementalChanges? changes)
        {
            if (!CanStart(scope) || cancellation.IsCancellationRequested) return;
            var session = scope.Session!;
            var t = scope.Text;
            SetStatus(scope, VaultOperationStatus.Syncing);
            try
            {
                if (changes is not null && await session.TrySyncIncrementalChangesAsync(changes, cancellation))
                    return;
                if (!scope.IsCurrent() || cancellation.IsCancellationRequested) return;
                _lastAttempt = (session, DateTimeOffset.UtcNow);
                await session.SyncAsync(cancellation);
                if (!scope.IsCurrent() || cancellation.IsCancellationRequested) return;
                if (scope.PersistSecurityVersion(session) && trigger is not (SyncTrigger.Periodic or SyncTrigger.ServerNotification))
                    scope.Notify(trigger switch
                    {
                        SyncTrigger.Unlock => t.Get("Vault.VaultUnlocked"),
                        SyncTrigger.Reconnect => t.Get("Vault.ConnectionRestoredVaultSynced"),
                        _ => t.Get("Vault.VaultSynced"),
                    }, InfoBarSeverity.Success);
            }
            catch (Exception error) when (error is BitwardenException or HttpRequestException or OperationCanceledException)
            {
                if (!scope.IsCurrent() || cancellation.IsCancellationRequested) return;
                if (error is BitwardenException { Problem: BitwardenProblem.SessionExpired })
                    await scope.ExpireSession(session);
                if (!scope.IsCurrent()) return;

                if (trigger == SyncTrigger.Unlock && session.IsOffline && error is HttpRequestException { StatusCode: null } or OperationCanceledException)
                    scope.Notify(t.Get("Vault.OfflineUnlockNotice"), InfoBarSeverity.Informational);
                else if (trigger is SyncTrigger.Unlock or SyncTrigger.Manual || error is BitwardenException { Problem: BitwardenProblem.SessionExpired })
                    scope.Notify(error is HttpRequestException { StatusCode: not null }
                        ? t.Get("Vault.VaultSyncFailed") : SignInError(t, error), InfoBarSeverity.Error);
            }
            catch (Exception error)
            {
                CrashGuard.Record(error, "VaultOperations.Sync");
                if (scope.IsCurrent() && !cancellation.IsCancellationRequested && trigger is SyncTrigger.Unlock or SyncTrigger.Manual)
                    scope.Notify(t.Get("Vault.VaultSyncFailed"), InfoBarSeverity.Error);
            }
            finally { Finish(scope); }
        }

        public async Task SaveEditorAsync(VaultOperationScope scope, Func<Task> save, CancellationToken cancellation)
        {
            if (!CanStart(scope)) throw new VaultInputException();
            SetStatus(scope, VaultOperationStatus.Writing);
            try
            {
                cancellation.ThrowIfCancellationRequested();
                await save();
            }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired)
            {
                if (scope.IsCurrent()) await scope.ExpireSession(scope.Session!);
                throw;
            }
            finally { Finish(scope); }
        }

        public async void Write(VaultOperationScope scope, Func<VaultSession, Task> write, string success, Action? completed,
            Action? settled, bool synchronize, Func<VaultSession, string?>? unconfirmed)
        {
            if (!CanStart(scope)) { settled?.Invoke(); return; }
            var session = scope.Session!;
            var t = scope.Text;
            var saved = false;
            SetStatus(scope, VaultOperationStatus.Writing);
            try
            {
                await write(session);
                saved = true;
                if (!scope.IsCurrent()) return;
                completed?.Invoke();
                if (synchronize) await session.SyncAsync(CancellationToken.None);
                if (!scope.IsCurrent()) return;
                var warning = unconfirmed?.Invoke(session);
                scope.Notify(warning ?? success, warning is null ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
            }
            catch (Exception error) when (error is VaultInputException or BitwardenException or HttpRequestException
                or CryptographicException or FormatException or InvalidOperationException or OperationCanceledException
                or IOException or UnauthorizedAccessException or VaultOperationCommittedException
                or VaultCreationUnconfirmedException or VaultFolderMoveIncompleteException or VaultOwnershipMoveIncompleteException
                or VaultCollectionAssignmentIncompleteException or VaultCollectionDeletionUnconfirmedException or VaultCollectionEditUnconfirmedException
                or CollectionAccessChangedException or CollectionAccessUnconfirmedException or CollectionAccessBatchIncompleteException)
            {
                if (!scope.IsCurrent()) return;
                if (error is BitwardenException { Problem: BitwardenProblem.SessionExpired }
                    or VaultFolderMoveIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } }
                    or VaultOwnershipMoveIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } }
                    or VaultCollectionAssignmentIncompleteException { InnerException: BitwardenException { Problem: BitwardenProblem.SessionExpired } })
                    await scope.ExpireSession(session);
                if (!scope.IsCurrent()) return;
                if (error is VaultCollectionDeletionUnconfirmedException { IsBatch: true })
                {
                    var refreshed = await TryRefreshAfterWriteAsync(scope, session);
                    if (scope.IsCurrent())
                        scope.Notify(t.Get(refreshed ? "Vault.BulkDeleteSharedFoldersRefreshed" : "Vault.BulkDeleteSharedFoldersUnconfirmed"),
                            InfoBarSeverity.Warning);
                    return;
                }
                if (error is CollectionAccessBatchIncompleteException batch)
                {
                    await TryRefreshAfterWriteAsync(scope, session);
                    if (scope.IsCurrent())
                    {
                        completed?.Invoke();
                        scope.Notify(t.Format("CollectionAccess.BulkIncomplete", batch.Confirmed, batch.Total), InfoBarSeverity.Warning);
                    }
                    return;
                }
                if (error is CollectionAccessUnconfirmedException)
                {
                    await TryRefreshAfterWriteAsync(scope, session);
                    if (!scope.IsCurrent()) return;
                }
                if (error is VaultOperationCommittedException or VaultOwnershipMoveIncompleteException or VaultCollectionAssignmentIncompleteException)
                    completed?.Invoke();
                scope.Notify(error is VaultOwnershipMoveIncompleteException transfer
                    ? t.Format(transfer.Unconfirmed ? "Ownership.BatchUnconfirmed" : "Ownership.BatchIncomplete", transfer.Moved, transfer.Total)
                    : error is VaultCollectionAssignmentIncompleteException ? t.Get("Ownership.BatchCollectionUpdateUnconfirmed")
                    : error is VaultFolderMoveIncompleteException ? t.Get("Vault.FolderMoveIncomplete")
                    : error is VaultCreationUnconfirmedException ? t.Get("Vault.FolderCreationUnconfirmed")
                    : error is VaultCollectionDeletionUnconfirmedException ? t.Get("Vault.DeleteSharedFolderUnconfirmed")
                    : error is VaultCollectionEditUnconfirmedException ? t.Get("Vault.EditSharedFolderUnconfirmed")
                    : error is CollectionAccessChangedException ? t.Get("CollectionAccess.Changed")
                    : error is CollectionAccessUnconfirmedException ? t.Get("CollectionAccess.Unconfirmed")
                    : saved || error is VaultOperationCommittedException ? t.Get("Vault.TheServerSavedTheChangeSyncAgain")
                    : error is VaultInputException ? t.Get("Vault.CheckTheInputOrSyncAndTryAgain")
                    : t.Get("Vault.VaultOperationFailed"),
                    error is VaultCollectionDeletionUnconfirmedException or VaultCollectionEditUnconfirmedException
                        or CollectionAccessChangedException or CollectionAccessUnconfirmedException
                        ? InfoBarSeverity.Warning : InfoBarSeverity.Error);
            }
            catch (Exception error)
            {
                CrashGuard.Record(error, "VaultOperations.Write");
                if (scope.IsCurrent())
                    scope.Notify(t.Get("Vault.VaultOperationFailed"), InfoBarSeverity.Error);
            }
            finally { Finish(scope, settled); }
        }

        private static async Task<bool> TryRefreshAfterWriteAsync(VaultOperationScope scope, VaultSession session)
        {
            try
            {
                await session.SyncAsync(CancellationToken.None);
                return true;
            }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired)
            {
                if (scope.IsCurrent()) await scope.ExpireSession(session);
            }
            catch (Exception error) when (error is BitwardenException or HttpRequestException or OperationCanceledException
                or IOException or CryptographicException or FormatException) { }
            return false;
        }
    }
}
