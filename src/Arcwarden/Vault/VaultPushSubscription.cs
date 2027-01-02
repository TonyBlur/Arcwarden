using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Windows.Networking.Connectivity;

namespace Arcwarden;

internal sealed record VaultPushHandlers(Action RevokeSession, Action RefreshSends,
    Action<Func<bool>, CancellationToken, CancellationToken> ReviewDeviceLogins,
    Action<CancellationToken, VaultIncrementalChanges?> Synchronize);

internal static class VaultPushSubscription
{
    // Transport, batching, and subscriptions belong to the lifetime of one session view.
    public static Action Start(DispatcherQueue dispatcher, WindowSignals signals, VaultNotificationClient client,
        AccountProfile account, VaultSession session, Guid device, Func<bool> isSessionCurrent,
        Func<bool> automaticSync, Func<bool> isBusy, VaultPushHandlers handlers)
    {
        var timer = dispatcher.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(600);
        timer.IsRepeating = false;
        var active = true;
        var catchUp = false;
        var lifetime = new CancellationTokenSource();
        var sessionCancellation = lifetime.Token;
        CancellationTokenSource? listener = null;
        Task? listening = null;
        VaultNotificationBatch? pending = null;

        bool IsCurrent() => active && isSessionCurrent();
        bool CanListen() => IsCurrent() && !signals.IsSuspended && VaultSyncScheduler.HasUsableNetwork(account.Server);

        void StopListening()
        {
            if (listener is not { } source || listening is not { } task) return;
            listener = null;
            listening = null;
            timer.Stop();
            pending = null;
            source.Cancel();
            _ = task.ContinueWith(completed =>
            {
                _ = completed.Exception;
                source.Dispose();
            }, TaskScheduler.Default);
        }

        void Reconcile()
        {
            if (!CanListen())
            {
                StopListening();
                return;
            }
            if (listener is not null) return;
            var source = listener = new CancellationTokenSource();
            var cancellation = source.Token;
            var refreshOnConnect = catchUp;
            var batch = pending = new VaultNotificationBatch();

            void SafeEnqueue(DispatcherQueueHandler action)
            {
                try { dispatcher.TryEnqueue(action); }
                catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                    or System.Runtime.InteropServices.COMException) { }
            }

            void OnUpdate(VaultNotification notification)
            {
                if (notification.Update == VaultServerUpdate.SignOut)
                {
                    SafeEnqueue(() =>
                    {
                        if (!IsCurrent() || cancellation.IsCancellationRequested) return;
                        StopListening();
                        handlers.RevokeSession();
                    });
                    return;
                }
                if (!batch.Add(notification)) return;
                SafeEnqueue(() =>
                {
                    if (IsCurrent() && !cancellation.IsCancellationRequested && !timer.IsRunning) timer.Start();
                });
            }

            listening = Task.Run(async () =>
            {
                try
                {
                    await client.ListenAsync(account, session.UserId, device,
                        session.NotificationAccessToken, OnUpdate, refreshOnConnect, cancellation).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "VaultPushSubscription.Listen");
                }
                finally
                {
                    SafeEnqueue(() =>
                    {
                        if (!ReferenceEquals(listener, source)) return;
                        listener = null;
                        listening = null;
                        pending = null;
                        timer.Stop();
                        source.Dispose();
                    });
                }
            }, cancellation);
            catchUp = true;
        }

        void Tick(DispatcherQueueTimer sender, object args)
        {
            if (!IsCurrent() || listener is not { } source || pending is not { } batch || signals.IsSuspended) return;
            var auto = automaticSync();
            var (updates, changes, syncDeferred) = batch.Take(auto && isBusy());
            if ((updates & VaultServerUpdate.DeviceLogin) != 0)
                handlers.ReviewDeviceLogins(IsCurrent, source.Token, sessionCancellation);
            if (!auto) return;

            if (syncDeferred) timer.Start();
            if ((updates & VaultServerUpdate.Sends) != 0) handlers.RefreshSends();
            if ((updates & VaultServerUpdate.Vault) != 0) handlers.Synchronize(source.Token, changes);
        }

        void NetworkChanged(object sender)
        {
            try { dispatcher.TryEnqueue(Reconcile); }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                or System.Runtime.InteropServices.COMException) { }
        }

        timer.Tick += Tick;
        NetworkInformation.NetworkStatusChanged += NetworkChanged;
        signals.PowerStateChanged += Reconcile;
        Reconcile();
        return () =>
        {
            active = false;
            timer.Tick -= Tick;
            NetworkInformation.NetworkStatusChanged -= NetworkChanged;
            signals.PowerStateChanged -= Reconcile;
            StopListening();
            lifetime.Cancel();
            lifetime.Dispose();
        };
    }
}
