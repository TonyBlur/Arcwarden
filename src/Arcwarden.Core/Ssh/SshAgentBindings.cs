using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Renci.SshNet.Common;
using Renci.SshNet.Security;
using static Arcwarden.Core.VaultSshKey;

namespace Arcwarden.Core;

internal readonly record struct SshAgentContext(string? Scope, string? HostFingerprint, string? SignatureNamespace, bool Forwarded);

internal sealed class SshAgentBindings
{
    private const int MaxBindings = 16;
    private sealed record Binding(byte[] HostKey, byte[] SessionId, string Fingerprint, string ScopeFingerprint, bool Forwarded);
    private readonly List<Binding> _bindings = [];
    private bool _bindingFailed;

    internal byte[] ReplyToExtension(ReadOnlySpan<byte> frame)
    {
        try
        {
            if (!ReadString(ref frame).SequenceEqual("session-bind@openssh.com"u8)) return [5];
        }
        catch (SshKeyImportException) { return [5]; }

        try
        {
            if (Bind(frame)) return [6];
        }
        catch (Exception error) when (error is SshKeyImportException or SshException
            or ArgumentException or CryptographicException or NotSupportedException or InvalidOperationException
            or EndOfStreamException or IndexOutOfRangeException or FormatException or OverflowException) { }
        _bindingFailed = true;
        return [28];
    }

    private bool Bind(ReadOnlySpan<byte> frame)
    {
        var host = ReadString(ref frame);
        var session = ReadString(ref frame);
        var signature = ReadString(ref frame);
        if (frame.Length != 1 || frame[0] > 1 || host.Length is 0 or > 8192 ||
            session.Length is 0 or > 128 || signature.Length is 0 or > 2048)
            return false;
        if (!VerifyHostSignature(host, session, signature, out var subjectFingerprint)) return false;
        var forwarded = frame[0] != 0;

        foreach (var existing in _bindings)
            if (session.SequenceEqual(existing.SessionId))
                return host.SequenceEqual(existing.HostKey) && forwarded == existing.Forwarded;
        if (_bindings.Count == MaxBindings || (_bindings.Count > 0 && !_bindings[^1].Forwarded))
            return false;

        var scopeFingerprint = SshAgentIdentity.PublicKeyFingerprint(host);
        _bindings.Add(new(host.ToArray(), session.ToArray(), subjectFingerprint ?? scopeFingerprint, scopeFingerprint, forwarded));
        return true;
    }

    internal SshAgentContext Describe(SshAgentSignRequest request)
    {
        var forwarded = _bindings.Count > 1 || (_bindings.Count == 1 && _bindings[0].Forwarded);
        var last = _bindings.Count > 0 ? _bindings[^1] : null;
        if (!_bindingFailed)
        {
            if (last is { Forwarded: false } && MatchesUserAuthentication(request, last))
            {
                // Keep permissions for direct connections and each forwarding chain separate.
                var scope = "ssh:" + string.Join(",", _bindings.Select(binding => binding.ScopeFingerprint));
                return new(scope, last.Fingerprint, null, forwarded);
            }
            if (last is null && ReadSignatureNamespace(request.Data) is { } fileNamespace)
                return new("file:" + fileNamespace, null, fileNamespace, false);
        }
        return new(null, null, null, forwarded);
    }

    private static bool MatchesUserAuthentication(SshAgentSignRequest request, Binding binding)
    {
        ReadOnlySpan<byte> data = request.Data;
        try
        {
            if (!ReadString(ref data).SequenceEqual(binding.SessionId) || data.IsEmpty || data[0] != 50) return false;
            data = data[1..];
            var user = ReadString(ref data);
            if (user.IsEmpty || user.Contains((byte)0) || !ReadString(ref data).SequenceEqual("ssh-connection"u8)) return false;
            var method = ReadString(ref data);
            var hostBound = method.SequenceEqual("publickey-hostbound-v00@openssh.com"u8);
            if ((!hostBound && !method.SequenceEqual("publickey"u8)) || data.IsEmpty || data[0] != 1)
                return false;
            data = data[1..];
            if (!ReadString(ref data).SequenceEqual(Encoding.ASCII.GetBytes(request.Algorithm))
                || !ReadString(ref data).SequenceEqual(request.PublicKey)) return false;
            return (!hostBound || ReadString(ref data).SequenceEqual(binding.HostKey)) && data.IsEmpty;
        }
        catch (SshKeyImportException) { return false; }
    }

    private static string? ReadSignatureNamespace(ReadOnlySpan<byte> data)
    {
        if (!data.StartsWith("SSHSIG"u8)) return null;
        try
        {
            data = data[6..];
            var name = ReadString(ref data);
            if (name.Length is 0 or > 128) return null;
            foreach (var character in name)
                if (character is < 33 or > 126) return null;
            if (!ReadString(ref data).IsEmpty) return null;
            var hash = ReadString(ref data);
            var digest = ReadString(ref data);
            return data.IsEmpty && ((hash.SequenceEqual("sha256"u8) && digest.Length == 32) ||
                (hash.SequenceEqual("sha512"u8) && digest.Length == 64)) ? Encoding.ASCII.GetString(name) : null;
        }
        catch (SshKeyImportException) { return null; }
    }

    private static bool VerifyHostSignature(ReadOnlySpan<byte> host, ReadOnlySpan<byte> session, ReadOnlySpan<byte> signature,
        out string? subjectFingerprint)
    {
        subjectFingerprint = null;
        var typeReader = host;
        var type = ReadString(ref typeReader);
        if (!type.EndsWith("-cert-v01@openssh.com"u8))
            return VerifyPlainHostSignature(host, session, signature);

        // OpenSSH checks the presented host certificate against known_hosts.
        // The agent verifies the certificate and key-exchange signatures and
        // scopes remembered approval to the exact certificate bytes.
        var certificate = new Certificate(host.ToArray());
        using var key = certificate.Key as IDisposable;
        var now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (certificate.Type != Certificate.CertificateType.Host || certificate.CriticalOptions.Count != 0
            || now < certificate.ValidAfterUnixSeconds || now >= certificate.ValidBeforeUnixSeconds)
            return false;

        var caSignature = certificate.Signature;
        var signedLength = host.Length - sizeof(uint) - caSignature.Length;
        if (signedLength <= 0 || BinaryPrimitives.ReadUInt32BigEndian(host[signedLength..]) != caSignature.Length
            || !host[(signedLength + sizeof(uint))..].SequenceEqual(caSignature)
            || !VerifyPlainHostSignature(certificate.CertificateAuthorityKey, host[..signedLength], caSignature))
            return false;

        var subjectName = certificate.Key switch
        {
            ED25519Key => "ssh-ed25519",
            RsaKey => "ssh-rsa",
            EcdsaKey => Encoding.ASCII.GetString(type[..^"-cert-v01@openssh.com"u8.Length]),
            _ => null,
        };
        if (subjectName is null) return false;
        var subject = new KeyHostAlgorithm(subjectName, certificate.Key).Data;
        if (!VerifyPlainHostSignature(subject, session, signature)) return false;
        subjectFingerprint = SshAgentIdentity.PublicKeyFingerprint(subject);
        return true;
    }

    private static bool VerifyPlainHostSignature(ReadOnlySpan<byte> host, ReadOnlySpan<byte> session, ReadOnlySpan<byte> signature)
    {
        var hostType = ReadString(ref host);
        var signType = ReadString(ref signature);
        var signed = ReadString(ref signature);
        if (!signature.IsEmpty) return false;
        if (hostType.SequenceEqual("ssh-ed25519"u8))
        {
            var key = ReadString(ref host);
            return host.IsEmpty && key.Length == Ed25519.PublicKeySize && signed.Length == Ed25519.SignatureSize
                && signType.SequenceEqual(hostType)
                && Ed25519.Verify(signed.ToArray(), 0, key.ToArray(), 0, session.ToArray(), 0, session.Length);
        }
        if (hostType.SequenceEqual("ssh-rsa"u8))
            return VerifyRsa(host, session, signType, signed);
        return hostType.StartsWith("ecdsa-sha2-"u8) && signType.SequenceEqual(hostType)
            && VerifyEcdsa(host, session, hostType[11..], signed);
    }

    private static bool VerifyRsa(ReadOnlySpan<byte> host, ReadOnlySpan<byte> session, ReadOnlySpan<byte> type, ReadOnlySpan<byte> signed)
    {
        var hash = type.SequenceEqual("rsa-sha2-256"u8) ? HashAlgorithmName.SHA256
            : type.SequenceEqual("rsa-sha2-512"u8) ? HashAlgorithmName.SHA512 : default;
        var exponent = PositiveInteger(ReadString(ref host));
        var modulus = PositiveInteger(ReadString(ref host));
        if (hash == default || !host.IsEmpty || exponent.Length is 0 or > 8 || (exponent[^1] & 1) == 0 || exponent is [1]
            || modulus.Length is < 128 or > 1024 || signed.IsEmpty || signed.Length > modulus.Length)
            return false;
        using var key = RSA.Create();
        key.ImportParameters(new RSAParameters { Exponent = exponent.ToArray(), Modulus = modulus.ToArray() });
        var padded = new byte[modulus.Length];
        signed.CopyTo(padded.AsSpan(padded.Length - signed.Length));
        return key.VerifyData(session, padded, hash, RSASignaturePadding.Pkcs1);
    }

    private static bool VerifyEcdsa(ReadOnlySpan<byte> host, ReadOnlySpan<byte> session, ReadOnlySpan<byte> expectedCurve, ReadOnlySpan<byte> signed)
    {
        var curve = ReadString(ref host);
        if (!curve.SequenceEqual(expectedCurve)) return false;
        var (parameters, hash, width) = Encoding.ASCII.GetString(curve) switch
        {
            "nistp256" => (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256, 32),
            "nistp384" => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384, 48),
            "nistp521" => (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512, 66),
            _ => default,
        };
        var point = ReadString(ref host);
        if (width == 0 || !host.IsEmpty || point.Length != 1 + 2 * width || point[0] != 4) return false;
        var r = PositiveInteger(ReadString(ref signed));
        var s = PositiveInteger(ReadString(ref signed));
        if (!signed.IsEmpty || r.Length == 0 || s.Length == 0 || r.Length > width || s.Length > width) return false;
        var signature = new byte[2 * width];
        r.CopyTo(signature.AsSpan(width - r.Length, r.Length));
        s.CopyTo(signature.AsSpan(2 * width - s.Length));
        using var key = ECDsa.Create(new ECParameters
        {
            Curve = parameters,
            Q = new ECPoint { X = point.Slice(1, width).ToArray(), Y = point[(1 + width)..].ToArray() },
        });
        return key.VerifyData(session, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    private static ReadOnlySpan<byte> PositiveInteger(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty || (value[0] & 0x80) != 0) return [];
        if (value[0] != 0) return value;
        return value.Length > 1 && (value[1] & 0x80) != 0 ? value[1..] : [];
    }
}
