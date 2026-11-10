using System.Security.Cryptography;
using System.Text.Json;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private CipherContent OpenCipherContent(JsonElement cipher, byte[] vaultKey, int type)
    {
        var itemKey = ItemKey(cipher, vaultKey);
        try
        {
            var hasBlob = BitwardenCipherBlob.IsPresent(cipher);
            if (hasBlob && !IsSupportedItemType(type)) throw new VaultInputException();
            var blob = hasBlob ? BitwardenCipherBlob.Open(cipher.Text("data")!, itemKey ?? vaultKey, TypeNames[type - 1]) : null;
            return new CipherContent(cipher, vaultKey, itemKey, blob);
        }
        catch
        {
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
            throw;
        }
    }

    private readonly struct CipherContent(JsonElement cipher, byte[] vaultKey, byte[]? itemKey, BitwardenCipherBlob? blob) : IDisposable
    {
        public bool IsBlob => blob is not null;
        public JsonElement Properties => blob?.Content ?? cipher;
        public JsonElement TypeData(int type) => blob?.TypeData ?? cipher.Object(TypeNames[type - 1]);

        public string? Text(JsonElement node, string property) =>
            node.Text(IsBlob && property == "keyFingerprint" ? "fingerprint" : property);

        public string? Read(string? value) => IsBlob ? value : BitwardenCrypto.DecryptText(value, itemKey ?? vaultKey);

        public void Dispose()
        {
            blob?.Dispose();
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
        }
    }
}
