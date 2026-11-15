using System.Text.Json;

namespace Bytewarden.Core;

internal sealed class GeneratorOptionsStore(string directory)
{
    private const string Slot = "generator";
    private static readonly byte[] Purpose = "Bytewarden generator options v1"u8.ToArray();
    private readonly string _directory = Path.GetFullPath(directory);
    private readonly object _gate = new();
    private readonly Dictionary<string, PendingSave> _pending = new(StringComparer.Ordinal);
    private Task _writes = Task.CompletedTask;

    internal Task<GeneratorOptions?> LoadAsync(VaultSession session, CancellationToken cancellation)
    {
        var path = SettingsPath(session.CacheAccount);
        string? latest;
        lock (_gate) latest = _pending.GetValueOrDefault(path)?.Ciphertext;
        return EncryptedSettingsFile.ReadAsync(session, path, Purpose, Slot, ReadSettings, cancellation, latest);
    }

    private static GeneratorOptions ReadSettings(JsonElement json) =>
        json.Deserialize(GeneratorOptionsJsonContext.Default.GeneratorOptions)?.Normalize()
        ?? throw new JsonException("Invalid generator settings.");

    internal Task SaveAsync(VaultSession session, GeneratorOptions options)
    {
        var normalized = options.Normalize();
        lock (_gate)
        {
            var path = SettingsPath(session.CacheAccount);
            // Capture an encrypted snapshot while unlocked. Closing or locking
            // can then let the queued file write finish without retaining a key.
            var (ciphertext, _) = EncryptedSettingsFile.Encode(session, Purpose, Slot, writer =>
                JsonSerializer.Serialize(writer, normalized, GeneratorOptionsJsonContext.Default.GeneratorOptions));
            if (_pending.TryGetValue(path, out var pending))
            {
                pending.Ciphertext = ciphertext;
                return pending.Completion;
            }

            pending = new PendingSave(ciphertext);
            _pending.Add(path, pending);
            pending.Completion = _writes = WriteAfterAsync(_writes, path, pending);
            return pending.Completion;
        }
    }

    internal Task DeleteAsync(AccountProfile account)
    {
        var path = SettingsPath(account);
        lock (_gate)
        {
            _pending.Remove(path);
            return _writes = DeleteAfterAsync(_writes, path);
        }
    }

    internal Task FlushAsync() { lock (_gate) return _writes; }

    private async Task WriteAfterAsync(Task previous, string path, PendingSave pending)
    {
        await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        try
        {
            while (true)
            {
                await Task.Delay(120).ConfigureAwait(false);
                string ciphertext;
                lock (_gate)
                {
                    if (_pending.GetValueOrDefault(path) != pending) return;
                    ciphertext = pending.Ciphertext;
                }

                await EncryptedSettingsFile.WriteAsync(path, ciphertext, CancellationToken.None).ConfigureAwait(false);
                lock (_gate)
                {
                    if (_pending.GetValueOrDefault(path) != pending) return;
                    if (pending.Ciphertext != ciphertext) continue;
                    _pending.Remove(path);
                    return;
                }
            }
        }
        catch
        {
            lock (_gate)
            {
                if (_pending.GetValueOrDefault(path) == pending) _pending.Remove(path);
            }
            throw;
        }
    }

    private static async Task DeleteAfterAsync(Task previous, string path)
    {
        await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        try { File.Delete(path); }
        catch (DirectoryNotFoundException) { }
    }

    private string SettingsPath(AccountProfile account) =>
        Path.Combine(_directory, VaultCacheStore.Binding(account) + ".generator");

    private sealed class PendingSave(string ciphertext)
    {
        public string Ciphertext { get; set; } = ciphertext;
        public Task Completion { get; set; } = Task.CompletedTask;
    }
}
