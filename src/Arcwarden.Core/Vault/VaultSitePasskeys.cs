using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed record VaultSitePasskey(Guid ItemId, string ItemName, string UserName, string RelyingPartyId,
    byte[] CredentialId, byte[] UserHandle);

internal sealed record VaultSitePasskeyMetadata(string RelyingPartyId, string RelyingPartyName, string UserName,
    string UserDisplayName, byte[] CredentialId, byte[] UserHandle);

internal readonly record struct VaultSitePasskeyVersion(int Revision, long AccessEpoch);

internal sealed record VaultSitePasskeyTarget(Guid ItemId, string ItemName, bool HasPasskey);

public sealed partial class VaultSession
{
    private abstract record SitePasskeyWrite(long Epoch);

    private sealed record SitePasskeyEnrollment(JsonObject Credential, bool ReplaceExisting, long Epoch) : SitePasskeyWrite(Epoch);

    private sealed record SitePasskeyCounterWrite(int Index, uint Value, string Revision, string Fingerprint, long Epoch)
        : SitePasskeyWrite(Epoch)
    {
        internal string? EncryptedReceipt { get; set; }
        internal (string Key, string Handle)? LegacyCredential { get; set; }

        internal bool Confirmed(JsonElement cipher, CipherContent content, JsonElement entry) =>
            EncryptedReceipt is { } receipt && (content.IsBlob ? cipher.Text("data") == receipt
                : entry.Text("counter") == receipt && LegacyCredential is { } original
                    && entry.Text("keyValue") == original.Key && entry.Text("userHandle") == original.Handle);

        internal bool Matches(JsonElement cipher) => cipher.Text("revisionDate") == Revision && EditFingerprint(cipher) == Fingerprint;
    }

    private sealed record SitePasskeyMatch(VaultSitePasskey Info, JsonElement Entry, int Index, uint Counter);
    private readonly SemaphoreSlim _sitePasskeyCounterGate = new(1);

    internal bool HasActiveSitePasskeySession
    {
        get { lock (_state) return !_disposed && _viewActive && _key is not null; }
    }

    internal VaultSitePasskeyVersion? SitePasskeyVersion
    {
        get
        {
            lock (_state) return !_disposed && _viewActive && _key is not null
                ? new(_revision, _itemAccessEpoch) : null;
        }
    }

    internal IReadOnlyList<VaultSitePasskeyMetadata> ReadSitePasskeyMetadata(
        VaultSitePasskeyVersion version, CancellationToken cancellation)
    {
        lock (_state)
        {
            if (SitePasskeyVersion != version || _key?.Open() is not { } vaultKey) return [];
            try
            {
                var entries = new List<VaultSitePasskeyMetadata>();
                foreach (var cipher in _cipherIndex.Values)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (!CanUseSitePasskey(cipher) || ItemReprompt(cipher) != 0
                        || (!BitwardenCipherBlob.IsPresent(cipher) && !cipher.Field("login").Array("fido2Credentials").Any()))
                        continue;

                    try
                    {
                        using var content = OpenCipherContent(cipher, vaultKey, 1);
                        if (!content.IsBlob && !content.HasAuthenticatedFieldKey) continue;
                        var passkeys = content.TypeData(1).Array("fido2Credentials");
                        if (!passkeys.Any()) continue;
                        var choices = new List<(VaultSitePasskeyMetadata Metadata, bool Supported)>();
                        foreach (var entry in passkeys)
                        {
                            if (SitePasskey.NormalizeRelyingPartyId(ReadSitePasskeyField(content, entry, "rpId")) is not { } rpId
                                || ReadSitePasskeyEntry(content, entry, [], null) is not { } credential)
                                continue;

                            var userName = SafeSitePasskeyLabel(ReadSitePasskeyField(content, entry, "userName")) ?? "";
                            choices.Add((new(rpId, SafeSitePasskeyLabel(ReadSitePasskeyField(content, entry, "rpName")) ?? rpId,
                                userName, SafeSitePasskeyLabel(ReadSitePasskeyField(content, entry, "userDisplayName")) ?? userName,
                                credential.Id, credential.UserHandle), credential.Supported && CanUseSitePasskeyCounter(cipher, credential.Counter)));
                        }
                        entries.AddRange(choices.GroupBy(entry => entry.Metadata.RelyingPartyId, StringComparer.Ordinal)
                            .Where(group => group.Count() == 1).Select(group => group.Single())
                            .Where(entry => entry.Supported).Select(entry => entry.Metadata));
                    }
                    catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException) { }
                }
                return entries.GroupBy(entry => Base64Url.EncodeToString(entry.CredentialId), StringComparer.Ordinal)
                    .Where(group => group.Count() == 1).OrderBy(group => group.Key, StringComparer.Ordinal)
                    .Select(group => group.Single()).ToArray();
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private static string? SafeSitePasskeyLabel(string? value) =>
        value is { Length: > 0 and <= 200 } && !value.Any(char.IsControl) && !string.IsNullOrWhiteSpace(value) ? value : null;

    internal bool CanCreateSitePasskey
    {
        get { lock (_state) return HasActiveSitePasskeySession && !_offline && AllowsPersonalOwnership; }
    }

    internal IReadOnlyList<VaultSitePasskeyTarget> ReadSitePasskeyTargets(string relyingParty, string userName)
    {
        if (SitePasskey.NormalizeRelyingPartyId(relyingParty) is not { } rpId) return [];
        lock (_state)
        {
            if (_disposed || !_viewActive || _offline || _key?.Open() is not { } vaultKey) return [];
            try
            {
                var targets = new List<VaultSitePasskeyTarget>();
                foreach (var cipher in _cipherIndex.Values)
                {
                    if (!CanUseSitePasskey(cipher) || !CanEditDraft(cipher, 1) || !Guid.TryParse(cipher.Text("id"), out var id)) continue;
                    try
                    {
                        using var content = OpenCipherContent(cipher, vaultKey, 1);
                        if (!content.IsBlob && !content.HasAuthenticatedFieldKey) continue;
                        var login = content.TypeData(1);
                        if (content.Read(content.Text(login, "username")) != userName
                            || content.Read(content.Text(content.Properties, "name")) is not { } name
                            || !login.Array("uris").Any(uri => MatchesSitePasskeyHost(content.ReadUri(uri,
                                requireChecksum: _accountSecurityVersion >= 2 && !content.IsBlob), rpId))) continue;
                        var passkeys = login.Array("fido2Credentials").Take(2).Count();
                        if (passkeys <= 1) targets.Add(new(id, name, passkeys == 1));
                        if (targets.Count > 500) return [];
                    }
                    catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException) { }
                }
                return targets.OrderBy(target => target.ItemName, StringComparer.CurrentCultureIgnoreCase).ToArray();
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    private static bool MatchesSitePasskeyHost(string? address, string rpId) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0
            && SitePasskey.NormalizeRelyingPartyId(uri.IdnHost) is { } host
            && (host == rpId || host.EndsWith("." + rpId, StringComparison.Ordinal));

    internal IReadOnlyList<VaultSitePasskey> ReadSitePasskeys(string relyingPartyId, IReadOnlyList<byte[]> allowedCredentials)
    {
        if (SitePasskey.NormalizeRelyingPartyId(relyingPartyId) is not { } rpId || !ValidSitePasskeyList(allowedCredentials)) return [];
        lock (_state)
        {
            if (_disposed || !_viewActive || _key?.Open() is not { } vaultKey) return [];
            try
            {
                var result = new List<VaultSitePasskey>();
                foreach (var cipher in _cipherIndex.Values)
                {
                    if (!Guid.TryParse(cipher.Text("id"), out var id) || !CanUseSitePasskey(cipher)) continue;
                    try
                    {
                        using var content = OpenCipherContent(cipher, vaultKey, 1);
                        var credential = FindSitePasskey(id, content, rpId, allowedCredentials, expectedId: null);
                        if (credential is { } match && CanUseSitePasskeyCounter(cipher, match.Counter))
                        {
                            result.Add(match.Info);
                            if (result.Count > 500) return [];
                        }
                    }
                    catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException) { }
                }
                return result.GroupBy(item => Base64Url.EncodeToString(item.CredentialId), StringComparer.Ordinal)
                    .Where(group => group.Count() == 1).Select(group => group.Single()).ToArray();
            }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }
    }

    internal async Task<SitePasskeyAssertionResult?> AssertSitePasskeyAsync(Guid itemId, string relyingPartyId,
        byte[] credentialId, IReadOnlyList<byte[]> allowedCredentials, byte[] clientDataHash,
        Func<CancellationToken, Task<bool>> verifyUser, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (SitePasskey.NormalizeRelyingPartyId(relyingPartyId) is not { } rpId
            || !ValidSitePasskeyList(allowedCredentials) || credentialId.Length is < 1 or > 1023 || clientDataHash.Length != 32)
            return null;
        var id = credentialId.ToArray();
        var hash = clientDataHash.ToArray();
        var allowed = allowedCredentials.Select(value => value.ToArray()).ToArray();
        long epoch;
        string fingerprint;
        uint counter;
        lock (_state)
        {
            var cipher = FindCipher(itemId);
            if (_disposed || !_viewActive || !CanUseSitePasskey(cipher) || _key?.Open() is not { } vaultKey)
                return null;
            try
            {
                using var content = OpenCipherContent(cipher, vaultKey, 1);
                if (FindSitePasskey(itemId, content, rpId, allowed, id) is not { } match
                    || !CanUseSitePasskeyCounter(cipher, match.Counter)) return null;
                counter = match.Counter;
                epoch = _itemAccessEpoch;
                fingerprint = EditFingerprint(cipher);
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
            { return null; }
            finally { CryptographicOperations.ZeroMemory(vaultKey); }
        }

        if (!await verifyUser(cancellation).ConfigureAwait(false)) return null;
        if (counter == 0) return SignCurrent(null);

        await _sitePasskeyCounterGate.WaitAsync(cancellation).ConfigureAwait(false);
        try
        {
            // Re-read the item after consent. Another client may have already used or replaced this credential.
            await RefreshCountedItemAsync().ConfigureAwait(false);
            SitePasskeyCounterWrite write;
            VaultEditDraft draft;
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                var cipher = FindCipher(itemId);
                if (!Assertable(cipher) || !CanUseSitePasskeyCounter(cipher, counter)
                    || cipher.Text("revisionDate") is not { } revision || EditFingerprint(cipher) != fingerprint
                    || _key?.Open() is not { } key) return null;
                try
                {
                    using var content = OpenCipherContent(cipher, key, 1);
                    if (FindSitePasskey(itemId, content, rpId, allowed, id) is not { } match
                        || match.Counter != counter || ReadEditDraft(itemId) is not { SecretsHidden: false } existing) return null;
                    draft = existing;
                    write = new(match.Index, counter + 1, revision, fingerprint, epoch);
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }

            await UpdateItemCoreAsync(draft, cancellation, write).ConfigureAwait(false);
            await RefreshCountedItemAsync().ConfigureAwait(false);
            return SignCurrent(write);
        }
        catch (Exception error) when (error is HttpRequestException or BitwardenException or VaultInputException
            or CryptographicException or FormatException)
        { return null; }
        finally { _sitePasskeyCounterGate.Release(); }

        bool Assertable(JsonElement cipher) =>
            !_disposed && _viewActive && _itemAccessEpoch == epoch && CanUseSitePasskey(cipher);

        async Task RefreshCountedItemAsync()
        {
            bool personal;
            lock (_state)
            {
                var cipher = FindCipher(itemId);
                if (_key is null || !Assertable(cipher)) throw new VaultInputException();
                personal = cipher.Text("organizationId") is null;
            }

            if (!personal || !await TrySyncPersonalCiphersAsync([itemId], cancellation).ConfigureAwait(false))
                await SyncAsync(cancellation).ConfigureAwait(false);
        }

        SitePasskeyAssertionResult? SignCurrent(SitePasskeyCounterWrite? write)
        {
            var expected = write?.Value ?? 0;
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                var cipher = FindCipher(itemId);
                if (!Assertable(cipher) || (write is null ? EditFingerprint(cipher) != fingerprint : _offline)
                    || _key?.Open() is not { } vaultKey) return null;
                try
                {
                    using var content = OpenCipherContent(cipher, vaultKey, 1);
                    if (FindSitePasskey(itemId, content, rpId, allowed, id) is not { } match || match.Counter != expected
                        || write is not null && !write.Confirmed(cipher, content, match.Entry)
                        || ReadSitePasskeyField(content, match.Entry, "keyValue") is not { } privateKey) return null;
                    return SitePasskey.Sign(rpId, match.Info.CredentialId, match.Info.UserHandle, privateKey, hash, expected);
                }
                catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException)
                { return null; }
                finally { CryptographicOperations.ZeroMemory(vaultKey); }
            }
        }
    }

    internal async Task<SitePasskeyRegistrationResult?> RegisterSitePasskeyAsync(string relyingPartyId, string relyingPartyName,
        byte[] userHandle, string userName, string displayName, IReadOnlyList<byte[]> excludedCredentials,
        Guid? existingLogin, bool replaceExisting, Func<CancellationToken, Task<bool>> verifyUser, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (SitePasskey.NormalizeRelyingPartyId(relyingPartyId) is not { } rpId || !ValidSitePasskeyList(excludedCredentials)
            || userHandle.Length is < 1 or > 64 || string.IsNullOrWhiteSpace(userName) || userName.Length > 200
            || relyingPartyName.Length > 200 || displayName.Length > 200 || existingLogin is null && replaceExisting) throw new VaultInputException();
        var handle = userHandle.ToArray();
        VaultEditDraft draft;
        long epoch;
        int revision;
        lock (_state)
        {
            if (_disposed || !_viewActive || _key is null || _offline
                || HasExcludedSitePasskey(rpId, excludedCredentials)) throw new VaultInputException();
            epoch = _itemAccessEpoch;
            revision = _revision;
            if (existingLogin is { } itemId)
            {
                draft = ReadEditDraft(itemId) ?? throw new VaultInputException();
                if (draft.Type != 1 || draft.SecretsHidden || draft.Fields.GetValueOrDefault("username") != userName
                    || draft.Websites?.Any(website => MatchesSitePasskeyHost(website.Address, rpId)) != true) throw new VaultInputException();
                if ((draft.Passkeys?.Count ?? 0) != (replaceExisting ? 1 : 0)) throw new VaultInputException();
            }
            else
            {
                if (!AllowsPersonalOwnership) throw new VaultInputException();
                draft = NewDraft(1) with
                {
                    Fields = new Dictionary<string, string>
                    {
                        ["name"] = string.IsNullOrWhiteSpace(relyingPartyName) ? rpId[..Math.Min(rpId.Length, 200)] : relyingPartyName,
                        ["username"] = userName,
                    },
                    Websites = [new($"https://{rpId}/")],
                };
            }
        }

        if (!await verifyUser(cancellation).ConfigureAwait(false)) return null;
        cancellation.ThrowIfCancellationRequested();
        using var passkey = new SitePasskey();
        var content = passkey.ToVaultCredential(rpId, relyingPartyName, handle, userName, displayName);
        try
        {
            lock (_state)
                if (_key is null || !_viewActive || _offline || _itemAccessEpoch != epoch || _revision != revision)
                    throw new VaultInputException();
            var write = new SitePasskeyEnrollment(content, replaceExisting, epoch);
            Guid savedId;
            if (existingLogin is { } saved)
            {
                await UpdateItemCoreAsync(draft, cancellation, write).ConfigureAwait(false);
                savedId = saved;
            }
            else
            {
                savedId = await CreateItemCoreAsync(draft, cancellation, requireId: true, write).ConfigureAwait(false);
            }
            await SyncAsync(cancellation).ConfigureAwait(false);

            var credentialId = passkey.CredentialId;
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                if (_itemAccessEpoch != epoch || !ReadSitePasskeys(rpId, new[] { credentialId }).Any(match => match.ItemId == savedId))
                    throw new VaultInputException();
                return new(savedId, credentialId, passkey.CreateAttestation(rpId));
            }
        }
        finally { content.Clear(); }
    }

    private bool HasExcludedSitePasskey(string rpId, IReadOnlyList<byte[]> excluded)
    {
        if (excluded.Count == 0) return false;
        var vaultKey = RequireVaultKey();
        try
        {
            foreach (var cipher in _cipherIndex.Values)
            {
                if (!CanUseSitePasskey(cipher)) continue;
                try
                {
                    using var content = OpenCipherContent(cipher, vaultKey, 1);
                    foreach (var entry in content.TypeData(1).Array("fido2Credentials"))
                        if (SitePasskey.NormalizeRelyingPartyId(ReadSitePasskeyField(content, entry, "rpId")) == rpId
                            && SitePasskey.DecodeCredentialId(ReadSitePasskeyField(content, entry, "credentialId")) is { } id
                            && excluded.Any(candidate => id.AsSpan().SequenceEqual(candidate))) return true;
                }
                catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException or VaultInputException) { }
            }
            return false;
        }
        finally { CryptographicOperations.ZeroMemory(vaultKey); }
    }

    private bool CanUseSitePasskey(JsonElement cipher) =>
        cipher.Number("type") == 1 && cipher.Text("archivedDate") is null && cipher.Text("deletedDate") is null && CanReadSecrets(cipher);

    private bool CanUseSitePasskeyCounter(JsonElement cipher, uint value) => value == 0
        || (value < uint.MaxValue && !_offline && cipher.Text("revisionDate") is not null && CanEditVaultItem(cipher, 1));

    private static bool ValidSitePasskeyList(IReadOnlyList<byte[]> ids) =>
        ids.Count <= 128 && ids.All(id => id is { Length: > 0 and <= 1023 });

    private static SitePasskeyMatch? FindSitePasskey(Guid itemId, CipherContent content, string rpId,
        IReadOnlyList<byte[]> allowed, byte[]? expectedId)
    {
        if (!content.IsBlob && !content.HasAuthenticatedFieldKey) return null;
        var itemName = content.Text(content.Properties, "name");
        if (content.Read(itemName) is not { } name) return null;
        SitePasskeyMatch? result = null;
        var index = -1;
        foreach (var entry in content.TypeData(1).Array("fido2Credentials"))
        {
            index++;
            if (SitePasskey.NormalizeRelyingPartyId(ReadSitePasskeyField(content, entry, "rpId")) != rpId) continue;
            if (ReadSitePasskeyEntry(content, entry, allowed, expectedId) is not { } credential) continue;
            if (!credential.Supported || result is not null) return null;
            result = new(new(itemId, name, ReadSitePasskeyField(content, entry, "userName") ?? "", rpId,
                credential.Id, credential.UserHandle), entry, index, credential.Counter);
        }
        return result;
    }

    private static (byte[] Id, byte[] UserHandle, bool Supported, uint Counter)? ReadSitePasskeyEntry(CipherContent content, JsonElement entry,
        IReadOnlyList<byte[]> allowed, byte[]? expectedId)
    {
        if (ReadSitePasskeyField(content, entry, "keyType") != "public-key"
            || ReadSitePasskeyField(content, entry, "keyAlgorithm") != "ECDSA"
            || ReadSitePasskeyField(content, entry, "keyCurve") != "P-256"
            || SitePasskey.DecodeCredentialId(ReadSitePasskeyField(content, entry, "credentialId")) is not { } id
            || expectedId is not null && !id.AsSpan().SequenceEqual(expectedId)
            || allowed.Count > 0 && !allowed.Any(candidate => id.AsSpan().SequenceEqual(candidate))
            || SitePasskey.DecodeUserHandle(ReadSitePasskeyField(content, entry, "userHandle")) is not { } handle) return null;

        var discoverable = content.IsBlob ? entry.Field("discoverable").ValueKind == JsonValueKind.True
            : ReadSitePasskeyField(content, entry, "discoverable") == "true";
        uint value = 0;
        var validCounter = content.IsBlob ? entry.Field("counter") is { ValueKind: JsonValueKind.Number } counter
            && counter.TryGetUInt32(out value)
            : uint.TryParse(ReadSitePasskeyField(content, entry, "counter"), NumberStyles.None, CultureInfo.InvariantCulture, out value);
        return (id, handle, discoverable && validCounter, validCounter ? value : 0);
    }

    private static string? ReadSitePasskeyField(CipherContent content, JsonElement entry, string field)
    {
        var value = entry.Text(field);
        return content.IsBlob || value?.StartsWith("2.", StringComparison.Ordinal) == true
            || value?.StartsWith("7.", StringComparison.Ordinal) == true ? content.Read(value) : null;
    }

    private static void ApplySitePasskey(JsonObject login, SitePasskeyWrite write, byte[]? encryptionKey)
    {
        var existing = Property(login, "fido2Credentials");
        if (write is SitePasskeyCounterWrite counter)
        {
            if (existing is not JsonArray credentials || (uint)counter.Index >= (uint)credentials.Count
                || credentials[counter.Index] is not JsonObject selected) throw new VaultInputException();
            if (encryptionKey is null) SetProperty(selected, "counter", JsonValue.Create((long)counter.Value));
            else
            {
                if (Property(selected, "keyValue") is not JsonValue key || !key.TryGetValue<string>(out var encryptedKey)
                    || Property(selected, "userHandle") is not JsonValue handle || !handle.TryGetValue<string>(out var encryptedHandle))
                    throw new VaultInputException();
                counter.LegacyCredential = (encryptedKey, encryptedHandle);
                counter.EncryptedReceipt = EncryptVaultText(counter.Value.ToString(CultureInfo.InvariantCulture), encryptionKey);
                SetProperty(selected, "counter", JsonValue.Create(counter.EncryptedReceipt));
            }
            return;
        }

        var enrollment = (SitePasskeyEnrollment)write;
        if (existing is not null and not JsonArray || ((existing as JsonArray)?.Count ?? 0) != (enrollment.ReplaceExisting ? 1 : 0))
            throw new VaultInputException();
        var credential = enrollment.Credential.DeepClone().AsObject();
        if (encryptionKey is not null)
        {
            credential["counter"] = "0";
            credential["discoverable"] = "true";
            TransformFields(credential, encryptionKey, encrypt: true, plainTimestamp: "creationDate");
        }
        SetProperty(login, "fido2Credentials", new JsonArray((JsonNode)credential));
    }
}
