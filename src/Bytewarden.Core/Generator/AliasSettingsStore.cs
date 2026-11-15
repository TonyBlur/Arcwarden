using System.Globalization;
using System.Security.Cryptography;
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
    private static readonly byte[] Purpose = "Bytewarden alias settings v1"u8.ToArray();
    private readonly string _directory = Path.GetFullPath(directory);
    private readonly SemaphoreSlim _gate = new(1);

    public async Task<SavedAliasSettings?> LoadAsync(VaultSession session, AliasProvider provider, CancellationToken cancellation)
    {
        var slot = Slot(provider);
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            return await EncryptedSettingsFile.ReadAsync(session, SettingsPath(session.CacheAccount, slot), Purpose, slot,
                ReadSettings, cancellation).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    private static SavedAliasSettings ReadSettings(JsonElement values)
    {
        if (values.Number("version") != 1 || values.Text("server") is not { } server || values.Text("domain") is not { } domain
            || values.Text("key") is not { } apiKey || !EmailAliasClient.IsKeyValid(apiKey))
            throw new CryptographicException("Invalid encrypted alias settings.");
        return new(server, domain, apiKey, values.Field("trusted").ValueKind == JsonValueKind.True);
    }

    public async Task SaveAsync(VaultSession session, AliasProvider provider, SavedAliasSettings settings, CancellationToken cancellation)
    {
        var slot = Slot(provider);
        var server = EmailAliasClient.NormalizeServer(provider,
            settings.Server == EmailAliasClient.NormalizeServer(provider, null) ? null : settings.Server);
        var domain = EmailAliasClient.RequiresDomain(provider) ? EmailAliasClient.NormalizeDomain(settings.Domain) : "";
        if (!EmailAliasClient.IsKeyValid(settings.ApiKey)) throw new EmailAliasException(AliasProblem.InvalidKey);

        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            var (ciphertext, epoch) = EncryptedSettingsFile.Encode(session, Purpose, slot, writer =>
            {
                writer.WriteStartObject();
                writer.WriteNumber("version", 1);
                writer.WriteString("server", server);
                writer.WriteString("domain", domain);
                writer.WriteString("key", settings.ApiKey);
                writer.WriteBoolean("trusted", settings.Trusted && EmailAliasClient.RequiresTrust(server));
                writer.WriteEndObject();
            });
            var path = SettingsPath(session.CacheAccount, slot);
            await EncryptedSettingsFile.WriteAsync(path, ciphertext, cancellation,
                temporary => session.CommitSettings(epoch, temporary, path)).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    public async Task DeleteAsync(AccountProfile account, AliasProvider? provider, CancellationToken cancellation)
    {
        await _gate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            foreach (var target in provider is { } specific ? [specific] : Enum.GetValues<AliasProvider>())
                File.Delete(SettingsPath(account, Slot(target)));
        }
        catch (DirectoryNotFoundException) { }
        finally { _gate.Release(); }
    }

    public Task DeleteAsync(VaultSession session, AliasProvider provider, CancellationToken cancellation) =>
        DeleteAsync(session.CacheAccount, provider, cancellation);

    private static string Slot(AliasProvider provider) => Enum.IsDefined(provider)
        ? ((int)provider).ToString(CultureInfo.InvariantCulture) : throw new ArgumentOutOfRangeException(nameof(provider));

    private string SettingsPath(AccountProfile account, string slot) =>
        Path.Combine(_directory, $"{VaultCacheStore.Binding(account)}-{slot}.alias");
}
