using System.Text;
using static Arcwarden.Core.VaultSshKey;

namespace Arcwarden.Core;

internal sealed record SshAgentIdentity(Guid Id, string Name, byte[] PublicKey, bool RequiresMasterPassword)
{
    internal static string DisplayName(string name, int limit) =>
        new(name.Take(limit).Select(character => char.IsControl(character) ? ' ' : character).ToArray());

    internal string Fingerprint => PublicKeyFingerprint(PublicKey);

    internal static string PublicKeyFingerprint(ReadOnlySpan<byte> key) => "SHA256:" + Convert.ToBase64String(
        System.Security.Cryptography.SHA256.HashData(key)).TrimEnd('=');
}

internal sealed record SshAgentSignRequest(byte[] PublicKey, byte[] Data, string Algorithm, SshAgentContext Context = default);

internal sealed class SshAgentProtocol(
    Func<CancellationToken, Task<IReadOnlyList<SshAgentIdentity>>> list,
    Func<SshAgentSignRequest, CancellationToken, Task<byte[]?>> sign)
{
    internal const int MaxMessageSize = 256 * 1024;

    private const byte Failure = 5;
    private const byte ListRequest = 11;
    private const byte ListResponse = 12;
    private const byte SignRequest = 13;
    private const byte SignResponse = 14;
    private const byte ExtensionRequest = 27;
    private readonly SshAgentBindings _bindings = new();

    internal async Task<byte[]> ReplyAsync(ReadOnlyMemory<byte> message, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (message.Length is 0 or > MaxMessageSize) return [Failure];
        switch (message.Span[0])
        {
            case ListRequest when message.Length == 1:
                var identities = await list(cancellation).ConfigureAwait(false);
                cancellation.ThrowIfCancellationRequested();
                return ListIdentities(identities);
            case SignRequest when ParseSignRequest(message.Span[1..]) is { } request:
                var signature = await sign(request with { Context = _bindings.Describe(request) }, cancellation).ConfigureAwait(false);
                cancellation.ThrowIfCancellationRequested();
                if (signature is not { Length: > 0 and < 2048 }) return [Failure];
                using (var reply = new MemoryStream())
                {
                    reply.WriteByte(SignResponse);
                    WriteString(reply, signature);
                    return reply.ToArray();
                }
            case ExtensionRequest:
                return _bindings.ReplyToExtension(message.Span[1..]);
            default:
                // The vault owns key management. Unrecognized extensions and
                // attempts to add, remove, or change keys are rejected.
                return [Failure];
        }
    }

    private static byte[] ListIdentities(IReadOnlyList<SshAgentIdentity> identities)
    {
        using var reply = new MemoryStream();
        reply.WriteByte(ListResponse);
        WriteUInt32(reply, 0);
        uint count = 0;
        foreach (var identity in identities)
        {
            var comment = Encoding.UTF8.GetBytes(identity.Name);
            if (reply.Length + identity.PublicKey.Length + comment.Length + 8 > MaxMessageSize) break;
            WriteString(reply, identity.PublicKey);
            WriteString(reply, comment);
            count++;
        }
        reply.Position = 1;
        WriteUInt32(reply, count);
        return reply.ToArray();
    }

    private static SshAgentSignRequest? ParseSignRequest(ReadOnlySpan<byte> message)
    {
        try
        {
            var publicKey = ReadString(ref message);
            if (publicKey.Length is 0 or > 1100) return null;
            var data = ReadString(ref message);
            var flags = ReadUInt32(ref message);
            if (!message.IsEmpty) return null;

            var algorithm = ParsePublicKey(publicKey) switch
            {
                "ssh-ed25519" when flags == 0 => "ssh-ed25519",
                "ssh-rsa" when flags == 2 => "rsa-sha2-256",
                "ssh-rsa" when flags == 4 => "rsa-sha2-512",
                _ => null,
            };
            return algorithm is null ? null : new(publicKey.ToArray(), data.ToArray(), algorithm);
        }
        catch (SshKeyImportException) { return null; }
    }
}
