# Feature coverage

Updated 2026-11-07. This is an implementation checklist, not a claim of full parity or a security audit.

| Area | Current implementation | Remaining work |
| --- | --- | --- |
| Personal vault | Login, card, identity, secure note and SSH key creation/editing; custom fields, multiple URIs, password history, attachments, folders, favorites, archive, trash and permanent deletion; scoped master-password re-prompt for viewing, editing, copying and batch operations | Changing item types; newer bank-account, driver's-license and passport types; archive confirmation parity |
| Organization vault | RSA-OAEP SHA-256/SHA-1 organization-key unwrapping; legacy direct and per-item keys; organization/collection filters and ownership labels; editing existing projects with collection preservation; independent server delete/restore permissions; read-only and hidden-password viewing; protected organization key cache invalidated on lock and sync | Creating and cloning organization projects; transfers and changing collections; editing non-sensitive fields under hidden-password permissions; deprecated RSA envelopes, provider keys and V2 organization encryption; complete policy and live-server verification |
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
| Performance | Virtualized lists and indexed encrypted-cipher lookup; synthetic lookup timing is reported by the regression executable | Whole-app latency, memory and large-vault rendering benchmarks across supported hardware |

## Verification

- The Send regression executable exercises a synthetic current server and a synthetic legacy server. It validates encrypted requests, stable links, unchanged password protection, explicit password removal, dates, stale edits, file metadata preservation, and locked-session behavior.
- Item authorization checks cover incorrect/correct passwords; per-item and per-session scope; nested attachment/history access; batch actions; secret readers; saved re-prompt settings; denied permissions; malformed policy fields; duplicate identifiers; cancellation; and locking during verification. The same executable measures 20,000 permission lookups in a snapshot containing more than 20,000 encrypted records. This measures indexed lookup only, not whole-app responsiveness.
- Organization checks use generated RSA keys and synthetic encrypted records. They cover both supported RSA envelopes, collection metadata, both item-key layouts, encrypted edit round-trips, preservation of future fields, read-only access, hidden secrets across every reader, mixed-batch permission rejection, independent delete/restore flags, legacy deletion restrictions, current account-key envelopes, lock/unlock and membership revocation.
- Native UI checks use isolated preferences and synthetic vault records. Production credentials and vault records are not used for automated writes.
- Native re-prompt checks verified an incorrect-password error, Enter submission, protected-item viewing/editing/saving, re-verification after closing or restoring a project, batch prompting and cancellation. TOTP navigation was checked for protected and ordinary items, including cancellation without repeated prompts or opening details. Live-account re-prompt validation remains outstanding.
- Native organization UI checks verified organization and collection filtering, saving an edited project through synthetic sync, ownership labels, masked hidden-password details and a restricted menu without secret, edit or delete actions. The editor attachment entry remains after custom fields. These checks do not establish real organization-server compatibility.
- A successful build or synthetic test does not establish live-server or full official-client compatibility.

## Protocol references

- [Bitwarden Send request model](https://github.com/bitwarden/server/blob/main/src/Api/Tools/Models/Request/SendRequestModel.cs): required fields, expiration/deletion bounds, access settings and update semantics.
- [Bitwarden Sends controller](https://github.com/bitwarden/server/blob/main/src/Api/Tools/Controllers/SendsController.cs): owner read/update and explicit remove-password endpoint.
- [Bitwarden client Send request](https://github.com/bitwarden/clients/blob/main/libs/common/src/tools/send/models/request/send.request.ts): encrypted payload layout.
- [Vaultwarden Send endpoints](https://github.com/dani-garcia/vaultwarden/blob/main/src/api/core/sends.rs): legacy password-preservation and immutable file-data behavior.
- [Bitwarden desktop source](https://github.com/bitwarden/clients/tree/main/apps/desktop) and [Android source](https://github.com/bitwarden/android): ongoing behavior references.
- [Master password re-prompt](https://bitwarden.com/help/master-password-re-prompt/): desktop viewing/editing semantics. This is an interface guard, not an additional encryption mechanism.
- [Organization profile response](https://github.com/bitwarden/clients/blob/main/libs/common/src/admin-console/models/response/profile-organization.response.ts), [collection response](https://github.com/bitwarden/clients/blob/main/libs/common/src/admin-console/models/collections/collection.response.ts) and [SDK asymmetric envelopes](https://github.com/bitwarden/sdk-internal/blob/main/crates/bitwarden-crypto/src/enc_string/asymmetric.rs): organization metadata and key formats.
- [Cipher permissions](https://github.com/bitwarden/server/blob/main/src/Core/Vault/Authorization/Permissions/NormalCipherPermissions.cs) and [collection permissions](https://bitwarden.com/help/collection-permissions/): separate edit, secret visibility and delete/restore rules.
