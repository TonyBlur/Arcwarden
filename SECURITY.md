# Security Policy

## Supported Versions

Security fixes are released on the latest `1.x` stable release (and active release candidates / pre-releases) from the `main` branch. Please upgrade to the latest release before reporting an issue.

| Version | Supported |
| --- | --- |
| Latest release on `main` | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/TonyBlur/Arcwarden/security/advisories/new).

Please include as much of the following as you can (using synthetic accounts and redacted logs—**never** include real passwords, TOTP secrets, session tokens, or real vault exports):

- A clear description of the vulnerability and its security impact.
- Step-by-step reproduction instructions or a minimal proof of concept.
- The Arcwarden version, installation channel (Store, GitHub MSIX, or unpackaged build), Windows 11 build, and server type (Bitwarden cloud or Vaultwarden version).
- Any suggested fix or mitigation if you have one.

### Response Expectations

- Maintainers aim to acknowledge private reports within **5 business days** and provide status updates as investigation progresses.
- Coordinated disclosure is appreciated so users have a fixed release available before technical details are published.

## Threat Model & Scope

Arcwarden is a native Windows desktop client that connects directly to the Bitwarden or Vaultwarden server you configure.

### In Scope
- Cryptographic implementation errors (KDF, AES-CBC-HMAC, XAES-256-GCM COSE, RSA-OAEP, Ed25519/ML-DSA-44 verification, offline cache encryption, token storage, Send encryption, attachment encryption).
- Authentication, passkey/WebAuthn, Duo WebView, SSO callback, browser native-messaging Noise IPC, or Windows OpenSSH agent authorization bypasses.
- Secret leakage to disk, logs, clipboard history, unencrypted temp files, or unintended network endpoints.
- Privilege or permission enforcement bypasses on organization items, master-password re-prompted items, or locked vaults.

### Out of Scope
- Attacks requiring an adversary who already controls a privileged process or the same Windows user session while the vault is actively unlocked (Windows processes with sufficient access can inspect active process memory or UI).
- Physical access to an unlocked Windows session and unlocked vault.
- Compromised Bitwarden/Vaultwarden servers or server-side vulnerabilities (report those to the respective upstream project).
- Missing or misconfigured TLS on user-selected custom servers when explicitly overridden.
