using System.Buffers.Text;
using System.Security.Cryptography;

namespace Arcwarden.Core;

internal sealed class PasskeyUnlockAttempt(VaultSession session, long epoch, WebAuthnRequest request)
{
    private int _used;
    internal VaultSession Session => session;
    internal long Epoch => epoch;
    internal WebAuthnRequest Request => request;
    internal bool Consume() => Interlocked.Exchange(ref _used, 1) == 0;
}

public sealed partial class VaultSession
{
    private sealed record PasskeyEnvelope(byte[] CredentialId, string EncryptedPrivateKey, string EncryptedUserKey);

    internal bool HasPasskeyUnlock
    {
        get { lock (_state) return !_disposed && _viewActive && _key is null && ReadPasskeyEnvelopes().Length != 0; }
    }

    internal PasskeyUnlockAttempt? BeginPasskeyUnlock()
    {
        lock (_state)
        {
            if (_disposed || !_viewActive || _key is not null) return null;
            var credentials = ReadPasskeyEnvelopes().Select(option => option.CredentialId).ToArray();
            return WebAuthnRequest.CreatePasskeyUnlock(_account, credentials) is { } request
                ? new(this, _itemAccessEpoch, request) : null;
        }
    }

    internal bool UnlockWithPasskey(PasskeyUnlockAttempt attempt, WebAuthnAssertion assertion, CancellationToken cancellation)
    {
        if (!ReferenceEquals(attempt.Session, this) || !ReferenceEquals(assertion.Request, attempt.Request)
            || !attempt.Request.LocalUnlock || !attempt.Consume()
            || assertion.PrfOutput is not { Length: 32 } output || assertion.CredentialId is not { } credential)
            return false;

        PasskeyEnvelope? envelope;
        lock (_state)
        {
            cancellation.ThrowIfCancellationRequested();
            if (_disposed || !_viewActive || _key is not null || _itemAccessEpoch != attempt.Epoch) return false;
            envelope = ReadPasskeyEnvelopes().FirstOrDefault(option => option.CredentialId.AsSpan().SequenceEqual(credential));
        }
        if (envelope is null) return false;

        byte[]? key = null;
        try
        {
            key = BitwardenClient.OpenPasskeyUserKey(envelope.EncryptedPrivateKey, envelope.EncryptedUserKey, output);
            lock (_state)
            {
                cancellation.ThrowIfCancellationRequested();
                return _key is null && _itemAccessEpoch == attempt.Epoch && Unlock(key);
            }
        }
        catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException)
        { return false; }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    // The authenticated sync response contains the encrypted envelopes only.
    // In-memory unlock never needs to send the assertion or its PRF result to the server.
    private PasskeyEnvelope[] ReadPasskeyEnvelopes()
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var envelopes = new List<PasskeyEnvelope>();
        foreach (var option in _snapshot.Body.Object("userDecryption").Array("webAuthnPrfOptions"))
        {
            if (option.Text("encryptedPrivateKey") is not { } privateKey || option.Text("encryptedUserKey") is not { } userKey
                || !BitwardenClient.SupportsPasskeyEnvelope(privateKey, userKey)
                || WebAuthnRequest.DecodeCredentialId(option.Text("credentialId")) is not { } id)
                continue;
            if (envelopes.Count == WebAuthnRequest.MaximumCredentials || !ids.Add(Base64Url.EncodeToString(id))) return [];
            envelopes.Add(new(id, privateKey, userKey));
        }
        return envelopes.ToArray();
    }
}
