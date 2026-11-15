using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Bytewarden.Core;

internal static class EncryptedSettingsFile
{
    private const int MaximumBytes = 32 * 1024;

    internal static async Task<T?> ReadAsync<T>(VaultSession session, string path, byte[] purpose, string slot,
        Func<JsonElement, T> read, CancellationToken cancellation, string? pendingCiphertext = null) where T : class
    {
        var (key, epoch) = session.OpenSettingsKey(purpose, slot);
        byte[]? clear = null;
        try
        {
            string ciphertext;
            if (pendingCiphertext is not null) ciphertext = pendingCiphertext;
            else
            {
                try
                {
                    await using var input = new FileStream(path, FileMode.Open, FileAccess.Read,
                        FileShare.Read | FileShare.Delete, 4096, FileOptions.Asynchronous);
                    if (input.Length is <= 0 or > MaximumBytes) throw new IOException("Invalid encrypted settings size.");
                    using var reader = new StreamReader(input);
                    ciphertext = await reader.ReadToEndAsync(cancellation).ConfigureAwait(false);
                }
                catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return null; }
            }

            clear = BitwardenCrypto.Decrypt(ciphertext, key);
            using var document = JsonDocument.Parse(clear);
            var settings = read(document.RootElement);
            cancellation.ThrowIfCancellationRequested();
            if (!session.MatchesCacheEpoch(epoch)) throw new OperationCanceledException("The vault locked.");
            return settings;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
    }

    internal static (string Ciphertext, long Epoch) Encode(VaultSession session, byte[] purpose, string slot,
        Action<Utf8JsonWriter> write)
    {
        var (key, epoch) = session.OpenSettingsKey(purpose, slot);
        var clear = new ArrayBufferWriter<byte>();
        try
        {
            using (var writer = new Utf8JsonWriter(clear)) write(writer);
            var ciphertext = BitwardenCrypto.EncryptMessage(clear.WrittenSpan, key);
            if (ciphertext.Length > MaximumBytes) throw new IOException("Encrypted settings exceed the size limit.");
            return (ciphertext, epoch);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            clear.Clear();
        }
    }

    internal static async Task WriteAsync(string path, string ciphertext, CancellationToken cancellation,
        Action<string>? commit = null)
    {
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await File.WriteAllTextAsync(temporary, ciphertext, cancellation).ConfigureAwait(false);
            cancellation.ThrowIfCancellationRequested();
            if (commit is null) File.Move(temporary, path, overwrite: true);
            else commit(temporary);
        }
        finally
        {
            try { File.Delete(temporary); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
    }
}

public sealed partial class VaultSession
{
    internal (byte[] Key, long Epoch) OpenSettingsKey(byte[] purpose, string slot)
    {
        lock (_state)
        {
            var userKey = RequireVaultKey();
            try
            {
                var context = Encoding.UTF8.GetBytes($"{VaultCacheStore.Binding(_account)}:{_snapshot.UserId:D}:{slot}");
                var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, userKey, 64, purpose, context);
                return (key, _itemAccessEpoch);
            }
            finally { CryptographicOperations.ZeroMemory(userKey); }
        }
    }

    internal void CommitSettings(long epoch, string temporary, string destination)
    {
        lock (_state)
        {
            if (!MatchesCacheEpoch(epoch)) throw new OperationCanceledException("The vault locked.");
            File.Move(temporary, destination, overwrite: true);
        }
    }
}
