using Arcwarden;
using Arcwarden.Core;

internal static class WindowsPasskeyDiscoveryChecks
{
    internal static async Task RunAsync(VaultSession session, SitePasskeyRegistrationResult credential,
        string relyingParty, string userName, byte[] userHandle)
    {
        var version = session.SitePasskeyVersion ?? throw new InvalidOperationException("Fixture vault must be unlocked.");
        var metadata = session.ReadSitePasskeyMetadata(version, default).Single();
        Check(metadata.RelyingPartyId == relyingParty && metadata.UserName == userName
            && metadata.CredentialId.AsSpan().SequenceEqual(credential.CredentialId)
            && metadata.UserHandle.AsSpan().SequenceEqual(userHandle), "Discovery should return the stored website identity and public identifiers.");

        var cache = new TestCache();
        var service = new WindowsPasskeyDiscovery(cache);
        try
        {
            service.Update(session);
            await WaitForAsync(() => cache.Cleared > 0 && cache.Subscribed, "A previous process's cache must clear on startup.");
            Check(cache.Writes == 0, "A disabled Windows provider must not receive website data.");

            cache.SetState(WindowsPasskeyProviderState.Enabled);
            await WaitForAsync(() => cache.Visible.Length == 1, "Enabling the provider should refresh the unlocked vault.");
            Check(cache.Visible.Single().CredentialId.AsSpan().SequenceEqual(credential.CredentialId),
                "The discovered credential must match the active record.");

            session.DeactivateView();
            service.Update(null);
            await WaitForAsync(() => cache.Visible.Length == 0, "Leaving the active account must remove its suggestions.");
            Check(session.ReadSitePasskeyMetadata(version, default).Count == 0, "The old view must not disclose metadata.");
            session.ActivateView();
            service.Update(session);
            await WaitForAsync(() => cache.Visible.Length == 1, "Returning to an unlocked account should repopulate its suggestions.");
            Check(session.ReadSitePasskeyMetadata(version, default).Count == 0, "Reopening a vault must not reuse an earlier discovery snapshot.");

            cache.SetState(WindowsPasskeyProviderState.Disabled);
            await WaitForAsync(() => cache.Visible.Length == 0, "Disabling in Windows must erase the discovery cache.");

            var pause = cache.PauseNextWrite();
            cache.SetState(WindowsPasskeyProviderState.Enabled);
            try
            {
                await pause.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
                session.DeactivateView();
                service.Update(null);
            }
            finally { pause.Release.TrySetResult(); }
            await WaitForAsync(() => cache.Visible.Length == 0 && cache.Cleared >= 4, "An in-flight write must be cleared after switching accounts.");

            session.ActivateView();
            service.Update(session);
            await WaitForAsync(() => cache.Visible.Length == 1, "A new active view must publish fresh metadata.");
            cache.SetState(WindowsPasskeyProviderState.Disabled);
            await WaitForAsync(() => cache.Visible.Length == 0, "Disabling in Windows must erase the discovery cache.");
            cache.SetState(WindowsPasskeyProviderState.Enabled);
            await WaitForAsync(() => cache.Visible.Length == 1, "Re-enabling in Windows must restore authorized discovery.");
        }
        finally { await service.StopAsync().WaitAsync(TimeSpan.FromSeconds(5)); }
        Check(cache.Visible.Length == 0 && !cache.Subscribed, "Normal shutdown should remove suggestions and unsubscribe.");

        var draft = session.ReadEditDraft(credential.ItemId) ?? throw new InvalidOperationException("Fixture login must be editable.");
        await session.UpdateItemAsync(draft with { RequireMasterPassword = true }, default);
        await session.SyncAsync(default);
        Check(session.SitePasskeyVersion is { } protectedVersion && session.ReadSitePasskeyMetadata(protectedVersion, default).Count == 0,
            "A login requiring re-prompt must not disclose metadata to Windows.");
    }

    private static async Task WaitForAsync(Func<bool> condition, string message)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            while (!condition()) await Task.Delay(10, timeout.Token);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        { throw new InvalidOperationException(message); }
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    private sealed class TestCache : IWindowsPasskeyCredentialCache
    {
        private int _state = (int)WindowsPasskeyProviderState.Disabled;
        private Action? _callback;
        private VaultSitePasskeyMetadata[] _visible = [];
        private PendingWrite? _pendingWrite;
        internal int Writes, Cleared;
        internal VaultSitePasskeyMetadata[] Visible => Volatile.Read(ref _visible);
        internal bool Subscribed => Volatile.Read(ref _callback) is not null;

        public WindowsPasskeyProviderState ReadState() => (WindowsPasskeyProviderState)Volatile.Read(ref _state);

        internal void SetState(WindowsPasskeyProviderState next)
        {
            Volatile.Write(ref _state, (int)next);
            Volatile.Read(ref _callback)?.Invoke();
        }

        public IDisposable Subscribe(Action changed)
        {
            Volatile.Write(ref _callback, changed);
            return new Unsubscribe(this);
        }

        public bool Clear()
        {
            Volatile.Write(ref _visible, []);
            Interlocked.Increment(ref Cleared);
            return true;
        }

        public bool Add(IReadOnlyList<VaultSitePasskeyMetadata> credentials)
        {
            if (Interlocked.Exchange(ref _pendingWrite, null) is { } pending)
            {
                pending.Entered.TrySetResult();
                pending.Release.Task.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            }
            Volatile.Write(ref _visible, credentials.ToArray());
            Interlocked.Increment(ref Writes);
            return true;
        }

        internal PendingWrite PauseNextWrite()
        {
            var write = new PendingWrite();
            Volatile.Write(ref _pendingWrite, write);
            return write;
        }

        private sealed class Unsubscribe(TestCache cache) : IDisposable
        {
            public void Dispose() => Volatile.Write(ref cache._callback, null);
        }
    }

    internal sealed record PendingWrite
    {
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
