using System.Diagnostics;
using System.Formats.Asn1;
using System.Security.Cryptography;
using Arcwarden.Core;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;

internal static class SshKeyChecks
{
    private const string Phrase = "synthetic key passphrase";

    internal static void Run()
    {
        var generated = VaultSshKey.Generate();
        Check(generated.PublicKey.StartsWith("ssh-ed25519 ", StringComparison.Ordinal)
            && generated.PublicKey != VaultSshKey.Generate().PublicKey && generated.Fingerprint.StartsWith("SHA256:", StringComparison.Ordinal),
            "New SSH items receive independent Ed25519 keys and SHA-256 fingerprints.");
        Compare(generated, VaultSshKey.Import(generated.PrivateKey.Replace("\n", "\r\n")), "Generated OpenSSH format must round-trip.");

        // RFC 8032 test vector 1 verifies the imported private seed is used to derive the public key.
        var seed = Convert.FromHexString("9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60");
        var der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(new Ed25519PrivateKeyParameters(seed)).GetEncoded();
        try
        {
            var imported = VaultSshKey.Import(PemEncoding.WriteString("PRIVATE KEY", der));
            Check(Convert.FromBase64String(imported.PublicKey.Split(' ')[1]).AsSpan()[^32..].SequenceEqual(
                Convert.FromHexString("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A")),
                "PKCS#8 Ed25519 imports must derive the RFC public key.");

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                using (writer.PushSequence()) writer.WriteObjectIdentifier("1.3.101.112");
                writer.WriteOctetString(seed);
            }
            var raw = writer.Encode();
            try { Compare(imported, VaultSshKey.Import(PemEncoding.WriteString("PRIVATE KEY", raw)), "Raw Ed25519 exports must derive the same public key."); }
            finally { CryptographicOperations.ZeroMemory(raw); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(der);
        }

        using var rsa = RSA.Create(2048);
        var clear = VaultSshKey.Import(rsa.ExportPkcs8PrivateKeyPem());
        var wrapped = rsa.ExportEncryptedPkcs8PrivateKeyPem(Phrase, new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 12_000));
        Reject(() => VaultSshKey.Import(wrapped), SshKeyImportProblem.PassphraseRequired);
        Reject(() => VaultSshKey.Import(wrapped, "incorrect"), SshKeyImportProblem.WrongPassphraseOrDamaged);
        Compare(clear, VaultSshKey.Import(wrapped, Phrase), "Encrypted PKCS#8 must derive the same RSA public key.");
        Compare(clear, VaultSshKey.Import(clear.PrivateKey), "Normalized OpenSSH RSA keys must round-trip.");
        Check(PemEncoding.TryFind(generated.PrivateKey, out var pem), "Expected an OpenSSH PEM block.");
        var damaged = Convert.FromBase64String(generated.PrivateKey[pem.Base64Data]);
        try
        {
            var publicKeyBytes = Convert.FromBase64String(generated.PublicKey.Split(' ')[1]);
            var index = damaged.AsSpan().IndexOf(publicKeyBytes);
            Check(index >= 0, "Expected the public key in the OpenSSH envelope.");
            damaged[index + publicKeyBytes.Length - 1] ^= 1;
            Reject(() => VaultSshKey.Import(PemEncoding.WriteString("OPENSSH PRIVATE KEY", damaged)), SshKeyImportProblem.Invalid);
        }
        finally { CryptographicOperations.ZeroMemory(damaged); }
        Reject(() => VaultSshKey.Import(generated.PrivateKey + generated.PrivateKey), SshKeyImportProblem.Invalid);
        Reject(() => VaultSshKey.Import("ssh-ed25519 public"), SshKeyImportProblem.Invalid);
        Reject(() => VaultSshKey.Import(new string('A', VaultSshKey.MaxPemLength + 1)), SshKeyImportProblem.Invalid);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Reject(() => VaultSshKey.Import(ecdsa.ExportPkcs8PrivateKeyPem()), SshKeyImportProblem.Unsupported);

        if (Environment.GetEnvironmentVariable("ARCWARDEN_TEST_SSH_DIR") is { Length: > 0 } directory)
            CheckSystemOpenSsh(directory, generated, clear);
        Console.WriteLine("PASS: SSH key generation and imports, RFC Ed25519 vector, RSA PKCS#8 and OpenSSH, passphrase and invalid inputs.");
    }

    private static void CheckSystemOpenSsh(string directory, VaultSshKey generated, VaultSshKey rsa)
    {
        foreach (var name in new[] { "ed25519", "rsa" })
        {
            var path = Path.Combine(directory, "native-" + name);
            var pem = File.ReadAllText(path);
            Reject(() => VaultSshKey.Import(pem), SshKeyImportProblem.PassphraseRequired);
            Reject(() => VaultSshKey.Import(pem, "incorrect"), SshKeyImportProblem.WrongPassphraseOrDamaged);
            var imported = VaultSshKey.Import(pem, Phrase);
            Check(File.ReadAllText(path + ".pub").StartsWith(imported.PublicKey + " ", StringComparison.Ordinal),
                "An encrypted OpenSSH key imported from the system tool must match its independent public key.");
        }

        foreach (var (key, name) in new[] { (generated, "generated"), (rsa, "normalized-rsa") })
        {
            // Seed each destination with a synthetic OpenSSH file to give it Windows private-key permissions.
            var path = Path.Combine(directory, name);
            File.WriteAllText(path, key.PrivateKey);
            Check(RunOpenSsh("-y", "-f", path).Trim() == key.PublicKey
                && RunOpenSsh("-lf", path).Contains(key.Fingerprint, StringComparison.Ordinal),
                "System OpenSSH must read the exported private key and reproduce its public key and fingerprint.");
        }
        Console.WriteLine("PASS: system OpenSSH encrypted Ed25519/RSA imports and independent public key and fingerprint verification.");
    }

    private static string RunOpenSsh(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh-keygen.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not launch system OpenSSH.");
        var result = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Check(process.ExitCode == 0, "System OpenSSH rejected an Arcwarden key.");
        return result;
    }

    private static void Compare(VaultSshKey first, VaultSshKey second, string message) =>
        Check(first.PublicKey == second.PublicKey && first.Fingerprint == second.Fingerprint, message);

    private static void Reject(Action load, SshKeyImportProblem problem)
    {
        try { load(); }
        catch (SshKeyImportException error) when (error.Problem == problem) { return; }
        catch (SshKeyImportException error) { throw new InvalidOperationException($"Unexpected SSH key error: {error.Problem}; expected {problem}."); }
        throw new InvalidOperationException($"Expected SSH key error {problem}.");
    }

    private static void Check(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}