using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Arcwarden.Core;
using Renci.SshNet;
using static Arcwarden.Core.VaultSshKey;

internal static class SshAgentBindingChecks
{
    internal static async Task RunAsync()
    {
        var identity = new SshAgentIdentity(Guid.NewGuid(), "fixture", PublicKeyBlob(Generate().PublicKey)!, false);
        var firstHost = Generate();
        var nextHost = Generate();
        var firstPublic = PublicKeyBlob(firstHost.PublicKey)!;
        var nextPublic = PublicKeyBlob(nextHost.PublicKey)!;
        var firstId = SHA256.HashData("first key exchange"u8);
        var nextId = SHA256.HashData("next key exchange"u8);
        var firstProof = Sign(firstHost.PrivateKey, new(firstPublic, firstId, "ssh-ed25519"))!;
        var nextProof = Sign(nextHost.PrivateKey, new(nextPublic, nextId, "ssh-ed25519"))!;
        var direct = new SshAgentBindings();
        Require(direct.ReplyToExtension(Bind(firstPublic, firstId, firstProof)) is [6], "The first host proof verifies.");
        var directRequest = new SshAgentSignRequest(identity.PublicKey, Authentication(identity.PublicKey, firstPublic, firstId), "ssh-ed25519");
        var directContext = direct.Describe(directRequest);
        Require(directContext is { Scope: not null, Forwarded: false }
            && directContext.HostFingerprint == SshAgentIdentity.PublicKeyFingerprint(firstPublic),
            "Direct-connection authorization uses the verified host fingerprint.");
        Require(direct.Describe(directRequest with { Data = Authentication(identity.PublicKey, nextPublic, firstId) }).Scope is null
            && direct.Describe(directRequest with { Data = Authentication(identity.PublicKey, firstPublic, nextId) }).Scope is null
            && direct.Describe(directRequest with { Data = Authentication(firstPublic, firstPublic, firstId) }).Scope is null,
            "The signed data must match the session ID, host key and requested vault key.");
        Require(direct.ReplyToExtension(Bind(nextPublic, nextId, nextProof)) is [28]
            && direct.Describe(directRequest).Scope is null, "An invalid rebind prevents reuse.");

        var forwarded = new SshAgentBindings();
        Require(forwarded.ReplyToExtension(Bind(firstPublic, firstId, firstProof, forwarding: true)) is [6]
            && forwarded.ReplyToExtension(Bind(nextPublic, nextId, nextProof)) is [6], "The forwarding chain verifies.");
        var forwardedRequest = new SshAgentSignRequest(identity.PublicKey, Authentication(identity.PublicKey, nextPublic, nextId), "ssh-ed25519");
        var forwardedContext = forwarded.Describe(forwardedRequest);
        Require(forwardedContext is { Forwarded: true, Scope: not null } &&
            forwardedContext.HostFingerprint == SshAgentIdentity.PublicKeyFingerprint(nextPublic) &&
            forwardedContext.Scope != directContext.Scope, "The forwarding route has its own authorization scope.");
        var directToNext = new SshAgentBindings();
        Require(directToNext.ReplyToExtension(Bind(nextPublic, nextId, nextProof)) is [6]
            && directToNext.Describe(forwardedRequest).Scope != forwardedContext.Scope,
            "A remembered direct destination must never authorize the same destination via forwarding.");
        Require(forwarded.ReplyToExtension(Bind(firstPublic, firstId, firstProof[..^1], forwarding: true)) is [28]
            && forwarded.Describe(forwardedRequest).Scope is null, "A replay with malformed proof cannot leave the route trusted.");

        var fileRequest = new SshAgentSignRequest(identity.PublicKey, FileSignature("git"u8), "ssh-ed25519");
        var unbound = new SshAgentBindings();
        var fileContext = unbound.Describe(fileRequest);
        Require(fileContext is { Scope: "file:git", SignatureNamespace: "git", Forwarded: false },
            "A well-formed SSHSIG payload is scoped to its signing namespace.");
        Require(unbound.Describe(fileRequest with { Data = FileSignature("file"u8) }).Scope != fileContext.Scope
            && unbound.Describe(fileRequest with { Data = fileRequest.Data[..^1] }).Scope is null
            && unbound.Describe(directRequest).Scope is null, "Generic, truncated and unbound remote requests stay unverified.");
        Require(unbound.ReplyToExtension(Bind(firstPublic, firstId, nextProof)) is [28]
            && unbound.Describe(fileRequest).Scope is null, "A bad host proof cannot fall back to automatic local signing.");

        VerifyOtherHostAlgorithms(firstId);
        VerifyHostCertificates(identity, firstPublic, firstId, firstProof, directContext);
        var approvals = new SshAgentAuthorizations();
        Require(approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity, fileContext), "First use asks.");
        approvals.Remember(SshAgentPrompt.UntilLocked, identity, fileContext);
        Require(!approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity, fileContext)
            && approvals.NeedsApproval(SshAgentPrompt.Always, identity, fileContext)
            && approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity, directContext)
            && approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity with { Id = Guid.NewGuid() }, fileContext)
            && approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity with { PublicKey = firstPublic }, fileContext),
            "Remembered approvals apply only to their key, project and scope.");
        Require(!approvals.NeedsApproval(SshAgentPrompt.Never, identity, directContext)
            && approvals.NeedsApproval(SshAgentPrompt.Never, identity, default)
            && approvals.NeedsApproval(SshAgentPrompt.Never, identity with { RequiresMasterPassword = true }, fileContext),
            "Never suppresses only verified requests and cannot bypass item re-prompt.");
        approvals.Clear();
        Require(approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity, fileContext), "Clearing restores the first-use prompt.");

        SshAgentContext seen = default;
        var protocol = new SshAgentProtocol(_ => Task.FromResult<IReadOnlyList<SshAgentIdentity>>([identity]),
            (request, _) => { seen = request.Context; return Task.FromResult<byte[]?>([1]); });
        Require(await protocol.ReplyAsync((byte[])[27, .. Bind(firstPublic, firstId, firstProof)], default) is [6],
            "The protocol accepts session binding.");
        using var message = new MemoryStream();
        message.WriteByte(13);
        WriteString(message, identity.PublicKey);
        WriteString(message, directRequest.Data);
        WriteUInt32(message, 0);
        Require((await protocol.ReplyAsync(message.ToArray(), default))[0] == 14 && seen == directContext,
            "The protocol delivers verified per-connection metadata to authorization.");
        Console.WriteLine("PASS: OpenSSH session bindings, RSA and ECDSA host proofs, host certificates, forwarding scopes, SSHSIG namespaces and approval policies.");
    }

    private static void VerifyHostCertificates(SshAgentIdentity identity, byte[] hostPublic,
        byte[] session, byte[] proof, SshAgentContext rawContext)
    {
        var ca = Generate();
        var now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var certified = IssueFixtureCertificate(hostPublic, ca, 1, 2, now - 3600, now + 3600);
        var renewed = IssueFixtureCertificate(hostPublic, ca, 2, 2, now - 3600, now + 3600);
        var context = DescribeCertificate(certified, proof);
        var next = DescribeCertificate(renewed, proof);
        Require(context.HostFingerprint == rawContext.HostFingerprint && next.HostFingerprint == rawContext.HostFingerprint,
            "The user sees the underlying host key fingerprint, which OpenSSH also displays.");
        Require(context.Scope is not null && next.Scope is not null && context.Scope != next.Scope && context.Scope != rawContext.Scope,
            "Renewal or changing from a raw key to a certificate requires a new approval.");

        var approvals = new SshAgentAuthorizations();
        approvals.Remember(SshAgentPrompt.UntilLocked, identity, context);
        Require(approvals.NeedsApproval(SshAgentPrompt.UntilLocked, identity, next),
            "A replacement certificate cannot inherit a remembered approval.");
        var impostor = Generate();
        var impostorProof = Sign(impostor.PrivateKey, new(PublicKeyBlob(impostor.PublicKey)!, session, "ssh-ed25519"))!;
        Require(new SshAgentBindings().ReplyToExtension(Bind(certified, session, impostorProof)) is [28],
            "An unrelated key cannot prove ownership of the host certificate.");

        var altered = certified.ToArray();
        altered[^1] ^= 1;
        foreach (var rejected in new[] { altered, certified[..^16], (byte[])[.. certified, 0],
            IssueFixtureCertificate(hostPublic, ca, 3, 1, now - 3600, now + 3600),
            IssueFixtureCertificate(hostPublic, ca, 4, 2, now - 3600, now - 1),
            IssueFixtureCertificate(hostPublic, ca, 5, 2, now + 120, now + 3600),
            IssueFixtureCertificate(hostPublic, ca, 6, 2, now - 60, now + 3600, critical: true) })
        {
            Require(new SshAgentBindings().ReplyToExtension(Bind(rejected, session, proof)) is [28],
                "Malformed, tampered, user, expired, premature and unsupported critical host certificates fail closed.");
        }

        SshAgentContext DescribeCertificate(byte[] certificate, byte[] signature)
        {
            var bindings = new SshAgentBindings();
            Require(bindings.ReplyToExtension(Bind(certificate, session, signature)) is [6], "Valid synthetic host certificate");
            var request = new SshAgentSignRequest(identity.PublicKey, Authentication(identity.PublicKey, certificate, session), "ssh-ed25519");
            Require(bindings.Describe(request with { Data = Authentication(identity.PublicKey, hostPublic, session) }).Scope is null,
                "The host-bound request must contain the same certificate.");
            return bindings.Describe(request);
        }

        if (Environment.GetEnvironmentVariable("ARCWARDEN_TEST_SSH_CERT_DIR") is { Length: > 0 } directory)
            VerifySystemHostCertificates(directory, session);
    }

    private static byte[] IssueFixtureCertificate(byte[] hostKey, VaultSshKey issuer, ulong serial,
        uint type, ulong validAfter, ulong validBefore, bool critical = false)
    {
        using var wire = new MemoryStream();
        WriteString(wire, "ssh-ed25519-cert-v01@openssh.com"u8);
        WriteString(wire, "synthetic nonce"u8);
        WriteString(wire, hostKey.AsSpan(hostKey.Length - 32));
        WriteUInt64(wire, serial);
        WriteUInt32(wire, type);
        WriteString(wire, "Arcwarden certificate fixture"u8);
        using var principals = new MemoryStream();
        WriteString(principals, "fixture.invalid"u8);
        WriteString(wire, principals.ToArray());
        WriteUInt64(wire, validAfter);
        WriteUInt64(wire, validBefore);
        using var criticalOptions = new MemoryStream();
        if (critical)
        {
            WriteString(criticalOptions, "unknown@fixture.invalid"u8);
            WriteString(criticalOptions, []);
        }
        WriteString(wire, criticalOptions.ToArray());
        WriteString(wire, []);
        WriteString(wire, []);
        var ca = PublicKeyBlob(issuer.PublicKey)!;
        WriteString(wire, ca);
        WriteString(wire, Sign(issuer.PrivateKey, new(ca, wire.ToArray(), "ssh-ed25519"))!);
        return wire.ToArray();
    }

    private static void VerifySystemHostCertificates(string directory, byte[] session)
    {
        var temporary = Path.Combine(Path.GetFullPath(directory), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temporary);
        try
        {
            var ca = Path.Combine(temporary, "fixture-ca");
            RunOpenSsh("-q", "-t", "ed25519", "-N", "", "-f", ca);
            var count = 0;
            foreach (var (type, bits, algorithm) in new[]
            {
                ("ed25519", "256", "ssh-ed25519"),
                ("rsa", "2048", "rsa-sha2-512"),
                ("ecdsa", "256", "ecdsa-sha2-nistp256"),
            })
            {
                var host = Path.Combine(temporary, "fixture-host-" + type);
                RunOpenSsh("-q", "-t", type, "-b", bits, "-N", "", "-f", host);
                RunOpenSsh("-q", "-s", ca, "-I", "arcwarden-local-fixture", "-h", "-n", "fixture.invalid",
                    "-V", "-1h:+1h", "-z", (++count).ToString(System.Globalization.CultureInfo.InvariantCulture), host + ".pub");
                var path = host + "-cert.pub";
                var certificate = Convert.FromBase64String(File.ReadAllText(path).Split(' ')[1]);
                using var privateKey = new PrivateKeyFile(host);
                var signer = privateKey.HostKeyAlgorithms.Single(candidate => candidate.Name == algorithm);
                var bindings = new SshAgentBindings();
                Require(bindings.ReplyToExtension(Bind(certificate, session, signer.Sign(session))) is [6],
                    "An independent OpenSSH host certificate must be compatible for " + type + ".");
                var identity = PublicKeyBlob(Generate().PublicKey)!;
                var context = bindings.Describe(new(identity, Authentication(identity, certificate, session), "ssh-ed25519"));
                var fingerprint = RunOpenSsh("-lf", path);
                Require(context.HostFingerprint is { } sha256 && fingerprint.Contains(sha256, StringComparison.Ordinal),
                    "The displayed host fingerprint must agree with Windows OpenSSH.");
            }
            Console.WriteLine("PASS: Windows OpenSSH issued Ed25519, RSA and ECDSA host certificates and confirmed their fingerprints.");
        }
        finally
        {
            foreach (var item in Directory.EnumerateFiles(temporary)) File.Delete(item);
            Directory.Delete(temporary);
        }
    }

    private static string RunOpenSsh(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh-keygen.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start ssh-keygen.");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Require(process.ExitCode == 0, "ssh-keygen fixture failed: " + stderr);
        return stdout;
    }

    private static void WriteUInt64(Stream stream, ulong value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void VerifyOtherHostAlgorithms(byte[] session)
    {
        using var rsa = RSA.Create(2048);
        var rsaKey = PublicKeyBlob(Import(rsa.ExportPkcs8PrivateKeyPem()).PublicKey)!;
        foreach (var (name, hash) in new[] { ("rsa-sha2-256", HashAlgorithmName.SHA256), ("rsa-sha2-512", HashAlgorithmName.SHA512) })
        {
            var proof = EncodeSignature(name, rsa.SignData(session, hash, RSASignaturePadding.Pkcs1));
            Require(new SshAgentBindings().ReplyToExtension(Bind(rsaKey, session, proof)) is [6], "RSA host signature");
        }

        foreach (var (name, curve, hash) in new[]
        {
            ("nistp256", ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256),
            ("nistp384", ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
            ("nistp521", ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512),
        })
        {
            using var key = ECDsa.Create(curve);
            var point = key.ExportParameters(false).Q;
            var algorithm = "ecdsa-sha2-" + name;
            using var blob = new MemoryStream();
            WriteString(blob, Encoding.ASCII.GetBytes(algorithm));
            WriteString(blob, Encoding.ASCII.GetBytes(name));
            WriteString(blob, [4, .. point.X!, .. point.Y!]);
            var sign = key.SignData(session, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var width = sign.Length / 2;
            using var encoded = new MemoryStream();
            WriteMpint(encoded, sign.AsSpan(0, width));
            WriteMpint(encoded, sign.AsSpan(width));
            var proof = EncodeSignature(algorithm, encoded.ToArray());
            Require(new SshAgentBindings().ReplyToExtension(Bind(blob.ToArray(), session, proof)) is [6], "ECDSA host signature");
        }
    }

    private static void WriteMpint(Stream stream, ReadOnlySpan<byte> value)
    {
        while (value.Length > 1 && value[0] == 0) value = value[1..];
        WriteString(stream, (value[0] & 0x80) == 0 ? value : [0, .. value]);
    }

    private static byte[] EncodeSignature(string algorithm, byte[] signature)
    {
        using var wire = new MemoryStream();
        WriteString(wire, Encoding.ASCII.GetBytes(algorithm));
        WriteString(wire, signature);
        return wire.ToArray();
    }

    private static byte[] Bind(byte[] host, byte[] session, byte[] proof, bool forwarding = false)
    {
        using var message = new MemoryStream();
        WriteString(message, "session-bind@openssh.com"u8);
        WriteString(message, host);
        WriteString(message, session);
        WriteString(message, proof);
        message.WriteByte(forwarding ? (byte)1 : (byte)0);
        return message.ToArray();
    }

    private static byte[] Authentication(byte[] key, byte[] host, byte[] session)
    {
        using var message = new MemoryStream();
        WriteString(message, session);
        message.WriteByte(50);
        WriteString(message, "demo"u8);
        WriteString(message, "ssh-connection"u8);
        WriteString(message, "publickey-hostbound-v00@openssh.com"u8);
        message.WriteByte(1);
        WriteString(message, "ssh-ed25519"u8);
        WriteString(message, key);
        WriteString(message, host);
        return message.ToArray();
    }

    private static byte[] FileSignature(ReadOnlySpan<byte> signingNamespace)
    {
        using var message = new MemoryStream();
        message.Write("SSHSIG"u8);
        WriteString(message, signingNamespace);
        WriteString(message, []);
        WriteString(message, "sha256"u8);
        WriteString(message, SHA256.HashData("synthetic test"u8));
        return message.ToArray();
    }

    private static void Require(bool observed, string message)
    {
        if (!observed) throw new InvalidOperationException(message);
    }
}
