using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    public const int MaxTransferBytes = 64 * 1024 * 1024;
    internal const int MinimumBackupPasswordLength = 12;
    private const int BackupIterations = 600_000;

    private static JsonObject ParseJson(byte[] bytes)
    {
        var data = bytes.AsSpan();
        if (data.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) data = data[3..];
        return JsonNode.Parse(data) as JsonObject ?? throw new VaultInputException();
    }

    private static void CheckBackupKey(JsonObject envelope, byte[] key)
    {
        if (envelope["encKeyValidation_DO_NOT_EDIT"]?.GetValue<string>() is not { Length: > 0 } validation ||
            string.IsNullOrEmpty(BitwardenCrypto.DecryptText(validation, key)))
            throw new VaultInputException();
    }

    private static async Task<byte[]> BackupKeyAsync(string password, KdfParameters kdf)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        byte[]? master = null;
        try
        {
            master = await BitwardenCrypto.DeriveMasterKeyAsync(bytes, kdf).ConfigureAwait(false);
            var result = new byte[64];
            HKDF.Expand(HashAlgorithmName.SHA256, master, result.AsSpan(0, 32), "enc"u8);
            HKDF.Expand(HashAlgorithmName.SHA256, master, result.AsSpan(32, 32), "mac"u8);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            if (master is not null) CryptographicOperations.ZeroMemory(master);
        }
    }
}
