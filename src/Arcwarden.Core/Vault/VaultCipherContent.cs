using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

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

    private static bool HasAuthenticatedUriChecksum(CipherContent content, string? uri, string? wrappedChecksum)
    {
        if (uri is null || wrappedChecksum is not { Length: > 2 }
            || !(wrappedChecksum.StartsWith("2.", StringComparison.Ordinal) || wrappedChecksum.StartsWith("7.", StringComparison.Ordinal)))
            return false;
        try
        {
            var checksum = content.Read(wrappedChecksum);
            Span<byte> expected = stackalloc byte[32];
            if (checksum is null || !Convert.TryFromBase64String(checksum, expected, out var length) || length != expected.Length)
                return false;
            return CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(Encoding.UTF8.GetBytes(uri)));
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException)
        { return false; }
    }

    private readonly struct CipherContent(JsonElement cipher, byte[] vaultKey, byte[]? itemKey, BitwardenCipherBlob? blob) : IDisposable
    {
        public bool IsBlob => blob is not null;
        public bool HasAuthenticatedFieldKey => (itemKey ?? vaultKey).Length != 32;
        public JsonElement Properties => blob?.Content ?? cipher;
        public JsonObject CloneBlobContent() => blob!.CloneContent();
        public JsonElement TypeData(int type) => blob?.TypeData ?? cipher.Object(TypeNames[type - 1]);

        public string? Text(JsonElement node, string property) =>
            property == "keyFingerprint" ? node.Text("fingerprint") ?? node.Text("keyFingerprint") : node.Text(property);

        public string? ReadUri(JsonElement entry, bool requireChecksum)
        {
            var uri = Read(entry.Text("uri"));
            return !requireChecksum || IsBlob || HasAuthenticatedUriChecksum(this, uri, entry.Text("uriChecksum")) ? uri : null;
        }

        public string? Read(string? value) => IsBlob ? value : ReadEncrypted(value);
        public string? ReadEncrypted(string? value) => BitwardenCrypto.DecryptText(value, itemKey ?? vaultKey);

        public void Dispose()
        {
            blob?.Dispose();
            if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
        }
    }
}
