namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private CancellationTokenSource? _passwordExposureLifetime;
    private readonly Dictionary<Guid, bool> _passwordExposureResults = [];
    private int _passwordExposureRevision = -1;

    internal async Task<bool?> CheckLoginPasswordExposureAsync(Guid id, int revision, PasswordExposureClient client,
        CancellationToken cancellation)
    {
        (string Prefix, string Suffix) range;
        CancellationTokenSource linked;
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!CanCheckExposure(id, revision)) return null;
            if (_passwordExposureRevision != revision)
            {
                _passwordExposureResults.Clear();
                _passwordExposureRevision = revision;
            }
            if (_passwordExposureResults.TryGetValue(id, out var cached)) return cached;
            if (ReadPassword(id) is not { Length: > 0 } password) return null;
            range = PasswordExposureClient.GetRange(password);
            _passwordExposureLifetime ??= new CancellationTokenSource();
            linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation, _passwordExposureLifetime.Token);
        }
        using (linked)
        {
            var exposed = await client.IsExposedAsync(range, linked.Token).ConfigureAwait(false);
            linked.Token.ThrowIfCancellationRequested();
            lock (_state)
            {
                if (!CanCheckExposure(id, revision)) return null;
                if (_passwordExposureResults.Count >= 64) _passwordExposureResults.Clear();
                _passwordExposureResults[id] = exposed;
            }
            return exposed;
        }
    }

    private bool CanCheckExposure(Guid id, int revision) => _key is not null && _revision == revision
        && !_offline && HasPremiumVaultFeatures() && CanCheckLoginPassword(FindCipher(id));

    private void ClearPasswordExposureLocked()
    {
        _passwordExposureResults.Clear();
        _passwordExposureReport = null;
        if (_passwordExposureLifetime is not { } source) return;
        _passwordExposureLifetime = null;
        _ = source.CancelAsync().ContinueWith(completed =>
        {
            _ = completed.Exception;
            source.Dispose();
        }, TaskScheduler.Default);
    }
}
