using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;


namespace Bytewarden.Core;

public sealed class SavedAliasSettings(string server, string domain, string apiKey, bool trusted)
{
    public string Server { get; } = server;
    public string Domain { get; } = domain;
    public string ApiKey { get; } = apiKey;
    public bool Trusted { get; } = trusted;
}

public sealed class AliasSettingsStore(string directory)
{
    private const int MaximumBytes = 32 * 1024;
    private readonly string _directory = Path.GetFullPath(directory);
    private readonly SemaphoreSlim _gate = new(1);

    public async Task<SavedAliasSettings?> LoadAsync(VaultSession session, AliasProvider provider, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        byte[]? key = null, clear = null;
        try
        {
            (key, var epoch) = session.OpenAliasSettingsKey(provider);
            string encrypted;
            try
            {
                await using var input = new FileStream(SettingsPath(session.CacheAccount, provider), FileMode.Open, FileAccess.Read,
                    FileShare.Read, 4096, FileOptions.Asynchronous);
                if (input.Length is <= 0 or > MaximumBytes) throw new IOException("Invalid encrypted alias settings size.");
                using var reader = new StreamReader(input);
                encrypted = await reader.ReadToEndAsync(cancellation).ConfigureAwait(false);
            }
            catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return null; }

            clear = BitwardenCrypto.Decrypt(encrypted, key);
            using var document = JsonDocument.Parse(clear);
            var values = document.RootElement;
            if (values.Number("version") != 1 || values.Text("server") is not { } server || values.Text("domain") is not { } domain
                || values.Text("key") is not { } apiKey || !EmailAliasClient.IsKeyValid(apiKey))
                throw new CryptographicException("Invalid encrypted alias settings.");
            var trusted = values.Field("trusted").ValueKind == JsonValueKind.True;
            cancellation.ThrowIfCancellationRequested();
            if (!session.MatchesCacheEpoch(epoch)) throw new OperationCanceledException("The vault locked.");
            return new(server, domain, apiKey, trusted);
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
            _gate.Release();
        }
    }

    public async Task SaveAsync(VaultSession session, AliasProvider provider, SavedAliasSettings settings, CancellationToken cancellation)
    {
        var server = EmailAliasClient.NormalizeServer(provider,
            settings.Server == EmailAliasClient.NormalizeServer(provider, null) ? null : settings.Server);
        var domain = EmailAliasClient.RequiresDomain(provider) ? EmailAliasClient.NormalizeDomain(settings.Domain) : "";
        if (!EmailAliasClient.IsKeyValid(settings.ApiKey)) throw new EmailAliasException(AliasProblem.InvalidKey);

        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        byte[]? key = null;
        var clear = new ArrayBufferWriter<byte>();
        string? temporary = null;
        try
        {
            (key, var epoch) = session.OpenAliasSettingsKey(provider);
            using (var writer = new Utf8JsonWriter(clear))
            {
                writer.WriteStartObject();
                writer.WriteNumber("version", 1);
                writer.WriteString("server", server);
                writer.WriteString("domain", domain);
                writer.WriteString("key", settings.ApiKey);
                writer.WriteBoolean("trusted", settings.Trusted && EmailAliasClient.RequiresTrust(server));
                writer.WriteEndObject();
            }
            var encrypted = BitwardenCrypto.EncryptMessage(clear.WrittenSpan, key);
            if (encrypted.Length > MaximumBytes) throw new IOException("Alias settings exceed the size limit.");
            var destination = SettingsPath(session.CacheAccount, provider);
            temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
            Directory.CreateDirectory(_directory);
            await File.WriteAllTextAsync(temporary, encrypted, cancellation).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            session.CommitAliasSettings(epoch, temporary, destination);
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            clear.Clear();
            if (temporary is not null)
            {
                try { File.Delete(temporary); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
            _gate.Release();
        }
    }

    public async Task DeleteAsync(AccountProfile account, AliasProvider? provider, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            foreach (var target in provider is { } specific ? [specific] : Enum.GetValues<AliasProvider>())
                File.Delete(SettingsPath(account, target));
        }
        catch (DirectoryNotFoundException) { }
        finally { _gate.Release(); }
    }

    public Task DeleteAsync(VaultSession session, AliasProvider provider, CancellationToken cancellation) =>
        DeleteAsync(session.CacheAccount, provider, cancellation);

    private string SettingsPath(AccountProfile account, AliasProvider provider)
    {
        if (!Enum.IsDefined(provider)) throw new ArgumentOutOfRangeException(nameof(provider));
        return Path.Combine(_directory, $"{VaultCacheStore.Binding(account)}-{(int)provider}.alias");
    }
}

public sealed partial class VaultSession
{
    internal (byte[] Key, long Epoch) OpenAliasSettingsKey(AliasProvider provider)
    {
        lock (_state)
        {
            var userKey = RequireVaultKey();
            try
            {
                var context = Encoding.UTF8.GetBytes($"{VaultCacheStore.Binding(_account)}:{_snapshot.UserId:D}:{(int)provider}");
                var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, userKey, 64, "Bytewarden alias settings v1"u8.ToArray(), context);
                return (key, _itemAccessEpoch);
            }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }
    }

    internal void CommitAliasSettings(long epoch, string temporary, string destination)
    {
        lock (_state)
        {
            if (!MatchesCacheEpoch(epoch)) throw new OperationCanceledException("The vault locked.");
            File.Move(temporary, destination, overwrite: true);
        }
    }
}
