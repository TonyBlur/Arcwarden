using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;
using Org.BouncyCastle.Math.EC.Rfc8032;

internal static class SshAgentChecks
{
    internal static async Task RunAsync()
    {
        var ed = VaultSshKey.Generate();
        using var rsa = RSA.Create(2048);
        var rsaKey = VaultSshKey.Import(rsa.ExportPkcs8PrivateKeyPem());
        var edPublic = VaultSshKey.PublicKeyBlob(ed.PublicKey + " test comment")!;
        var rsaPublic = VaultSshKey.PublicKeyBlob(rsaKey.PublicKey)!;
        var edId = Guid.NewGuid();
        var rsaId = Guid.NewGuid();
        var protectedKey = VaultSshKey.Generate();
        var fixtureKey = RandomNumberGenerator.GetBytes(64);
        string Encrypt(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), fixtureKey);
        object Cipher(Guid id, VaultSshKey key, string name, int reprompt = 0, string? deleted = null, string? archived = null,
            bool viewPassword = true) => new
        {
            id, name = Encrypt(name), type = 5, reprompt, viewPassword, deletedDate = deleted, archivedDate = archived,
            sshKey = new { privateKey = Encrypt(key.PrivateKey), publicKey = Encrypt(key.PublicKey) },
        };

        using var document = JsonDocument.Parse(JsonSerializer.Serialize(new
        {
            ciphers = new[]
            {
                Cipher(edId, ed, "Ed\u001B fixture"),
                Cipher(rsaId, rsaKey, "RSA fixture"),
                Cipher(Guid.NewGuid(), VaultSshKey.Generate(), "Deleted", deleted: "2026-11-23T00:00:00Z"),
                Cipher(Guid.NewGuid(), VaultSshKey.Generate(), "Archived", archived: "2026-11-23T00:00:00Z"),
                Cipher(Guid.NewGuid(), VaultSshKey.Generate(), "Hidden", viewPassword: false),
                Cipher(Guid.NewGuid(), protectedKey, "Re-prompt", reprompt: 1),
            },
        }));
        var account = new AccountProfile(Guid.NewGuid(), "ssh@example.invalid", AccountServer.SelfHosted, "https://fixture.invalid");
        const string masterPassword = "synthetic approval master password";
        var kdf = new KdfParameters(0, 6000, 0, 0, account.Email);
        var master = await BitwardenCrypto.DeriveMasterKeyAsync(Encoding.UTF8.GetBytes(masterPassword), kdf);
        string wrappedKey;
        try { wrappedKey = BitwardenCrypto.WrapUserKey(fixtureKey, master); }
        finally { CryptographicOperations.ZeroMemory(master); }
        using var session = new VaultSession(new BitwardenClient(), account, "synthetic-token", null,
            new VaultSnapshot(Guid.NewGuid(), document.RootElement), fixtureKey, wrappedKey, kdf);
        var identities = session.ReadSshAgentIdentities();
        Require(identities.Count == 3 && identities.Any(entry => entry.Name == "Ed  fixture" && entry.PublicKey.AsSpan().SequenceEqual(edPublic)),
            "Only eligible SSH identities should be listed, with safe comments.");
        var revision = session.Revision;
        var approved = false;
        var signCalls = 0;
        var protocol = new SshAgentProtocol(_ => Task.FromResult(session.ReadSshAgentIdentities()), async (request, cancellation) =>
        {
            signCalls++;
            var identity = identities.FirstOrDefault(entry => entry.PublicKey.AsSpan().SequenceEqual(request.PublicKey));
            return approved && identity is not null
                ? await session.SignWithSshKeyAsync(identity, revision, request, null, cancellation) : null;
        });

        var data = "Arcwarden synthetic signature"u8.ToArray();
        var list = await protocol.ReplyAsync(new byte[] { 11 }, default);
        Require(list[0] == 12 && BinaryPrimitives.ReadUInt32BigEndian(list.AsSpan(1)) == 3, "Incorrect SSH agent identity reply.");
        Require(await Fails(protocol, Frame(edPublic, data, 0)), "A declined signature must fail.");
        approved = true;

        var signature = Signature(await protocol.ReplyAsync(Frame(edPublic, data, 0), default), "ssh-ed25519"u8);
        Require(Ed25519.Verify(signature, 0, edPublic[^32..], 0, data, 0, data.Length), "Ed25519 signature does not verify.");
        foreach (var (flags, hash, algorithm) in new[]
        {
            (2u, HashAlgorithmName.SHA256, "rsa-sha2-256"),
            (4u, HashAlgorithmName.SHA512, "rsa-sha2-512"),
        })
        {
            var rsaReply = await protocol.ReplyAsync(Frame(rsaPublic, data, flags), default);
            var rsaSignature = Signature(rsaReply, Encoding.ASCII.GetBytes(algorithm));
            Require(rsa.VerifyData(data, rsaSignature, hash, RSASignaturePadding.Pkcs1), "RSA SHA-2 signature does not verify.");
        }

        var reprompt = identities.Single(entry => entry.RequiresMasterPassword);
        Require(await Fails(protocol, Frame(reprompt.PublicKey, data, 0)), "A protected item needs independent master password verification.");
        var protectedRequest = new SshAgentSignRequest(reprompt.PublicKey, data, "ssh-ed25519");
        Require(await session.SignWithSshKeyAsync(reprompt, revision, protectedRequest, "incorrect", default) is null,
            "An incorrect master password must not authorize signing.");
        var protectedReply = await session.SignWithSshKeyAsync(reprompt, revision, protectedRequest, masterPassword, default);
        Require(protectedReply is not null && VaultSshKey.Sign(protectedKey.PrivateKey, protectedRequest) is { } independent
            && protectedReply.AsSpan().SequenceEqual(independent), "A correct password must authorize the matching signature.");
        Require(VaultSshKey.Sign(rsaKey.PrivateKey, new(edPublic, data, "ssh-ed25519")) is null,
            "An unrelated private key must not sign for the requested public key.");
        var validCalls = signCalls;
        foreach (var malformed in new[] { Frame(edPublic, data, 2), Frame(rsaPublic, data, 0), Frame(rsaPublic, data, 6),
            Frame(edPublic, data, 0)[..^1], [.. Frame(edPublic, data, 0), (byte)0], new byte[] { 11, 0 },
            new byte[] { 17 }, new byte[] { 18 }, new byte[] { 27 }, new byte[SshAgentProtocol.MaxMessageSize + 1] })
        {
            Require(await Fails(protocol, malformed), "Unsupported SSH agent input must fail.");
        }
        Require(signCalls == validCalls, "Malformed or unsupported input must not trigger an approval.");

        using var cancellation = new CancellationTokenSource();
        var delayed = new SshAgentProtocol(_ => Task.FromResult(identities), (_, _) =>
        {
            cancellation.Cancel();
            return Task.FromResult<byte[]?>(signature);
        });
        var canceled = false;
        try { _ = await delayed.ReplyAsync(Frame(edPublic, data, 0), cancellation.Token); }
        catch (OperationCanceledException) { canceled = true; }
        Require(canceled, "A cancelled request must discard its reply.");
        session.Lock();
        Require(await Fails(protocol, Frame(edPublic, data, 0)) && session.ReadSshAgentIdentities().Count == 0,
            "Locking the vault must invalidate existing approvals and hide its keys.");
        Console.WriteLine("PASS: SSH agent framing, Ed25519 and RSA SHA-2 signatures, scope, cancellation, lock and ineligible keys.");
    }

    private static async Task<bool> Fails(SshAgentProtocol protocol, byte[] request) =>
        await protocol.ReplyAsync(request, default) is [5];

    private static byte[] Frame(byte[] key, byte[] data, uint flags)
    {
        using var stream = new MemoryStream();
        stream.WriteByte(13);
        VaultSshKey.WriteString(stream, key);
        VaultSshKey.WriteString(stream, data);
        VaultSshKey.WriteUInt32(stream, flags);
        return stream.ToArray();
    }

    private static byte[] Signature(byte[] reply, ReadOnlySpan<byte> algorithm)
    {
        Require(reply[0] == 14, "Expected a signed reply.");
        ReadOnlySpan<byte> data = reply.AsSpan(1);
        var encoded = VaultSshKey.ReadString(ref data);
        Require(data.IsEmpty && VaultSshKey.ReadString(ref encoded).SequenceEqual(algorithm), "Incorrect signature format.");
        var signature = VaultSshKey.ReadString(ref encoded).ToArray();
        Require(encoded.IsEmpty, "Unexpected data after the signature.");
        return signature;
    }

    private static void Require(bool actual, string explanation)
    {
        if (!actual) throw new InvalidOperationException(explanation);
    }
}
