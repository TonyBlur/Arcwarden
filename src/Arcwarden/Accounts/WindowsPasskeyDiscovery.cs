using System.Threading.Channels;
using Arcwarden.Core;

namespace Arcwarden;

internal enum WindowsPasskeyProviderState { Unavailable, Disabled, Enabled }

internal interface IWindowsPasskeyCredentialCache
{
    WindowsPasskeyProviderState ReadState();
    bool Clear();
    bool Add(IReadOnlyList<VaultSitePasskeyMetadata> credentials);
    IDisposable? Subscribe(Action changed);
}

internal sealed class WindowsPasskeyDiscovery
{
    private readonly IWindowsPasskeyCredentialCache _cache;
    private readonly CancellationTokenSource _stop = new();
    private readonly Channel<bool> _changes = Channel.CreateBounded<bool>(new BoundedChannelOptions(1)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.DropWrite,
    });
    private readonly Task _worker;
    private VaultSession? _active;

    internal WindowsPasskeyDiscovery(IWindowsPasskeyCredentialCache cache)
    {
        _cache = cache;
        _worker = Task.Run(ReconcileAsync);
        Signal();
    }

    internal void Update(VaultSession? session)
    {
        Volatile.Write(ref _active, session);
        Signal();
    }

    internal void Signal() => _changes.Writer.TryWrite(true);

    internal Task StopAsync()
    {
        _stop.Cancel();
        _changes.Writer.TryComplete();
        Volatile.Write(ref _active, null);
        return _worker;
    }

    private async Task ReconcileAsync()
    {
        var token = _stop.Token;
        IDisposable? subscription = null;
        VaultSession? publishedSession = null;
        VaultSitePasskeyVersion? publishedVersion = null;
        var mayContainCredentials = true;

        bool Clear()
        {
            publishedSession = null;
            publishedVersion = null;
            if (mayContainCredentials && !_cache.Clear()) return false;
            mayContainCredentials = false;
            return true;
        }

        try
        {
            while (await _changes.Reader.WaitToReadAsync(token).ConfigureAwait(false))
            {
                _changes.Reader.TryRead(out _);
                var state = _cache.ReadState();
                if (state == WindowsPasskeyProviderState.Unavailable)
                {
                    _ = Clear();
                    subscription?.Dispose();
                    subscription = null;
                    continue;
                }

                subscription ??= _cache.Subscribe(Signal);
                var session = Volatile.Read(ref _active);
                if (state != WindowsPasskeyProviderState.Enabled || session?.SitePasskeyVersion is not { } version)
                {
                    _ = Clear();
                    continue;
                }

                if (ReferenceEquals(session, publishedSession) && publishedVersion == version) continue;
                if (!Clear()) continue;
                var metadata = session.ReadSitePasskeyMetadata(version, token);
                if (!IsCurrent(session, version)) continue;
                if (metadata.Count > 0)
                {
                    // An interrupted native write may have inserted part of a batch.
                    mayContainCredentials = true;
                    if (!_cache.Add(metadata) || !IsCurrent(session, version))
                    {
                        _ = Clear();
                        continue;
                    }
                }
                publishedSession = session;
                publishedVersion = version;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception) { }
        finally
        {
            try { subscription?.Dispose(); }
            catch (Exception) { }
            try { _ = Clear(); }
            catch (Exception) { }
        }
    }

    private bool IsCurrent(VaultSession session, VaultSitePasskeyVersion version) =>
        !_stop.IsCancellationRequested && ReferenceEquals(session, Volatile.Read(ref _active))
        && session.SitePasskeyVersion == version && _cache.ReadState() == WindowsPasskeyProviderState.Enabled;
}
