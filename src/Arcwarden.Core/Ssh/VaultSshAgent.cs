using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private const int SshItemType = 5;

    internal IReadOnlyList<SshAgentIdentity> ReadSshAgentIdentities()
    {
        lock (_state)
        {
            if (_key?.Open() is not { } vaultKey) return [];
            try
            {
                EnsureOrganizationKeys(vaultKey);
                var identities = new List<SshAgentIdentity>();
                foreach (var (id, cipher) in _cipherIndex)
                {
                    if (!AllowsSshAgentUse(cipher)) continue;
                    try
                    {
                        using var content = OpenCipherContent(cipher, vaultKey, SshItemType);
                        if (content.HasAuthenticatedFieldKey &&
                            VaultSshKey.PublicKeyBlob(content.Read(content.TypeData(SshItemType).Text("publicKey"))) is { } key)
                        {
                            var name = content.Read(content.Properties.Text("name")) ?? "";
                            identities.Add(new(id, SshAgentIdentity.DisplayName(name, 256), key, ItemReprompt(cipher) == 1));
                        }
                    }
                    catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException
                        or VaultInputException or JsonException) { }
                }
                return identities;
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    internal async Task<byte[]?> SignWithSshKeyAsync(SshAgentIdentity identity, int revision, SshAgentSignRequest request,
        string? password, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!request.PublicKey.AsSpan().SequenceEqual(identity.PublicKey)) return null;
        lock (_state)
        {
            var cipher = FindCipher(identity.Id);
            if (_key is null || revision != _revision || !AllowsSshAgentUse(cipher)
                || identity.RequiresMasterPassword != (ItemReprompt(cipher) == 1)) return null;
        }
        if (identity.RequiresMasterPassword &&
            (string.IsNullOrEmpty(password) || !await VerifyMasterPasswordAsync(password, cancellation).ConfigureAwait(false)))
            return null;

        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            var cipher = FindCipher(identity.Id);
            if (revision != _revision || !AllowsSshAgentUse(cipher) || _key?.Open() is not { } vaultKey) return null;
            try
            {
                EnsureOrganizationKeys(vaultKey);
                using var content = OpenCipherContent(cipher, vaultKey, SshItemType);
                var data = content.TypeData(SshItemType);
                if (!content.HasAuthenticatedFieldKey ||
                    VaultSshKey.PublicKeyBlob(content.Read(data.Text("publicKey"))) is not { } publicKey
                    || !publicKey.AsSpan().SequenceEqual(request.PublicKey)
                    || content.Read(data.Text("privateKey")) is not { } privateKey)
                    return null;
                var signature = VaultSshKey.Sign(privateKey, request);
                cancellation.ThrowIfCancellationRequested();
                return signature;
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException
                or VaultInputException or JsonException) { return null; }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private bool AllowsSshAgentUse(JsonElement cipher) => cipher.Number("type") == SshItemType && HasReadPermission(cipher)
        && CanViewPasswords(cipher)
        && cipher.Field("deletedDate").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined
        && cipher.Field("archivedDate").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;
}
