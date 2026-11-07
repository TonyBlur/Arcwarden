# Feature coverage

Updated 2026-11-07. This is an implementation checklist, not a claim of full parity or a security audit.

| Area | Current implementation | Remaining work |
| --- | --- | --- |
| Personal vault | Login, card, identity, secure note and SSH key creation/editing; custom fields, multiple URIs, password history, attachments, folders, favorites, archive, trash and permanent deletion | Master-password reprompt authorization; changing item types; full organization permissions and ownership workflows |
| Item panels | Shared resizable view/edit pane with saved width; editor attachment entry after custom fields | Stage attachments for a new item before its first save |
| Account authentication | Password login, supported two-factor challenges, multiple accounts and self-hosted service URLs | SSO, passkey login, passwordless and organization-managed account flows |
| Encryption and offline use | Legacy AES-CBC vault protocol; PBKDF2 and Argon2id; encrypted synchronized records and Windows-protected session key | V2 encryption; encrypted offline cache and offline unlock; independent security review |
| Windows unlock | Per-account PIN and Hello preferences; first unlock after restart requires master password; timeouts and quick-lock shortcut | Additional policy compatibility and real-device coverage |
| Browser integration | Legacy native messaging host for Chrome and Edge with account matching and Hello approval | Current SDK IPC and end-to-end testing with official browser extensions |
| Generator | Passwords, passphrases, usernames, history and SimpleLogin aliases; generator reused inside the item editor | Remaining official alias providers and provider-specific options |
| TOTP | Login TOTP codes, countdown rings, copy and navigation to the owning item | Additional account-policy and unsupported secret-format coverage |
| Send | Text/file creation; search and type filters; text and metadata editing; private notes; max views; hiding email; deactivation; independent custom expiration/deletion; explicit access-password removal | Changing access type on an existing Send; item Sends; owner file download; complete server-policy compatibility and live verification |
| Import and export | Bitwarden JSON/CSV, selected password-manager/browser imports, encrypted JSON exports and ZIP with attachments | All remaining official importers, organization transfer and complete field-by-field compatibility |
| Distribution | Private source repository and local system-SDK builds | Manual installer-build workflow after the requested feature work; no release or prerelease without approval |

## Verification

- The Send regression executable exercises a synthetic current server and a synthetic legacy server. It validates encrypted requests, stable links, unchanged password protection, explicit password removal, dates, stale edits, file metadata preservation, and locked-session behavior.
- Native UI checks use isolated preferences and synthetic vault records. Production credentials and vault records are not used for automated writes.
- A successful build or synthetic test does not establish live-server or full official-client compatibility.

## Protocol references

- [Bitwarden Send request model](https://github.com/bitwarden/server/blob/main/src/Api/Tools/Models/Request/SendRequestModel.cs): required fields, expiration/deletion bounds, access settings and update semantics.
- [Bitwarden Sends controller](https://github.com/bitwarden/server/blob/main/src/Api/Tools/Controllers/SendsController.cs): owner read/update and explicit remove-password endpoint.
- [Bitwarden client Send request](https://github.com/bitwarden/clients/blob/main/libs/common/src/tools/send/models/request/send.request.ts): encrypted payload layout.
- [Vaultwarden Send endpoints](https://github.com/dani-garcia/vaultwarden/blob/main/src/api/core/sends.rs): legacy password-preservation and immutable file-data behavior.
- [Bitwarden desktop source](https://github.com/bitwarden/clients/tree/main/apps/desktop) and [Android source](https://github.com/bitwarden/android): ongoing behavior references.
