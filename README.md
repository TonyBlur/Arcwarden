<p align="center">
  <img src="src/Bytewarden/Assets/Bytewarden.png" width="96" height="96" alt="Bytewarden shield">
</p>

<h1 align="center">Bytewarden</h1>

<p align="center">A native Windows 11 password manager for Bitwarden and Vaultwarden.</p>

<p align="center">
  <a href="#build-from-source"><img src="https://img.shields.io/badge/Windows-11%20x64-0078D4" alt="Windows 11 x64" height="20"></a>
  <a href="#build-from-source"><img src="https://img.shields.io/badge/.NET-11-512BD4?logo=dotnet" alt=".NET 11" height="20"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-238636" alt="MIT license" height="20"></a>
  <a href="https://crowdin.com/project/bytewarden"><img src="https://badges.crowdin.net/bytewarden/localized.svg" alt="Crowdin translation progress" height="20"></a>
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a><br>
  <a href="#screenshots">Screenshots</a> · <a href="#build-from-source">Build from source</a> · <a href="#compatibility">Compatibility</a> · <a href="#contributing-and-localization">Contribute</a> · <a href="LICENSE">MIT license</a>
</p>

Bytewarden is an independent client built with .NET, WinUI 3, and Microsoft UI Reactor. It connects directly to your configured server from the Windows app. Bitwarden and Vaultwarden are separate projects.

## Features

- **Vault** — Sign in to bitwarden.com, bitwarden.eu, or a self-hosted HTTPS server with optional service URLs. Create, clone, and edit logins, cards, identities, secure notes, SSH keys, bank accounts, driver's licenses, and passports. Manage attachments, copy fields from each item's menu, sort by name or date, and archive or delete selected items. Sync automatically while unlocked. Newer item types require a compatible server version.
- **Windows integration** — Choose Mica, acrylic, or a solid background. The app remembers window placement and supports startup, background operation, and a system tray menu. Vault and Tools are independent collapsible sidebar groups; customize visible categories and tools in Settings. Group expansion is remembered, and the scrolling menu is separated from fixed account and settings actions.
- **Security** — Configure when the session times out and whether Bytewarden locks or signs out. PIN and Windows Hello are saved per account. The first unlock after an app restart requires the master password. Individual items can require the master password again before viewing, editing or copying; closing their access scope or locking revokes that authorization.
- **Offline access** — Unlock the last synced vault with your master password without a server connection. Every local, PIN or Windows Hello unlock attempts one immediate sync, even with periodic sync turned off. If the connection fails, view, search, copy and generate verification codes in read-only mode, then reconnect through Sync. Local vault data and session tokens use authenticated encryption; Windows protects the password-unlock metadata. Signing out removes the local cache.
- **Generator and TOTP** — Generate passwords, passphrases, usernames, and email addresses. Create forwarded aliases through SimpleLogin, Addy.io, Firefox Relay, Fastmail, Forward Email, or DuckDuckGo. Use the same username and password generators when editing a login. Plus-addressed and catch-all emails support random labels and can use the login's website hostname when editing an item. The standalone generator and the editor share remembered options for each account. Copy rotating verification codes from login items that already contain a TOTP secret.
- **Send** — Share encrypted text or files with a time-limited link. Search and filter Sends, edit their content and settings, deactivate links, and set separate expiration and deletion dates, including custom dates and times. Change who can view an existing Send, replace its access password, or update its recipient list while keeping the link. Making a restricted Send accessible to anyone with the link requires confirmation. Share an eligible vault item from its action menu or detail pane, set a link lifetime and optional one-time access, and manage active links. Recipients verify their email to open the encrypted snapshot.
- **Transfer** — Import Bitwarden JSON and CSV, browser CSV, LastPass CSV, Dashlane CSV, ZIP or legacy JSON, 1Password CSV with headers and 1Password 8 .1pux or export.data, KeePass 2 XML or encrypted KDBX, and Proton Pass JSON or ZIP. After verifying the master password, export personal items as JSON, CSV, either Bitwarden encrypted JSON format, or ZIP with attachments. Export eligible items from collections you manage in JSON or CSV after syncing. CSV exports include logins and secure notes.

## Screenshots

Native Windows UI, shown with synthetic demonstration data. Click an image to view it at full size.

[![Vault with website icons and item actions](docs/screenshots/vault.jpg)](docs/screenshots/vault.jpg)

| Generator | Settings |
| --- | --- |
| [![Password generator and options](docs/screenshots/generator.jpg)](docs/screenshots/generator.jpg) | [![Startup, background operation, language and appearance settings](docs/screenshots/settings.jpg)](docs/screenshots/settings.jpg) |

## Build from source

Requirements: **Windows 11 x64**, **.NET 11 SDK**, and PowerShell. The current SDK version is pinned in [global.json](global.json) to **11.0.100**, the first stable release.

From the repository root, build and open the desktop app:

```powershell
.\build.ps1 -Run
```

Omit `-Run` to build without opening the app. The script finds the SDK on PATH and defaults to a per-user build cache under Windows local application data. Use `-Dotnet` or `-CacheRoot` to override these locations, choosing a drive with sufficient space for packages, temporary files, and build output. Machine-specific defaults can be stored in `.bytewarden-build.local.json` using `dotnet` and `cacheRoot` properties; this file is ignored by Git. Command-line parameters take precedence. Building the app does not publish a GitHub release.

The executable is under `artifacts\bin\Bytewarden\debug_win-x64\Bytewarden.exe` in the selected cache directory.

Local builds create a directory junction to reuse the selected system .NET installation, so the executable can be opened directly without copying another runtime. Set `BYTEWARDEN_APPDATA_DIR` to an absolute directory to place preferences, avatars, and encrypted offline vaults on a drive of your choice. Cache writes keep at least 1 GB free and retain the previous copy if saving fails.

## Security and privacy

- Bytewarden keeps synced vault records encrypted and holds the active key in Windows-protected process memory. It briefly decrypts data for display, editing, or copying. Windows processes with sufficient access can still read data while it is in use.
- The application persists an authenticated encrypted offline snapshot and encrypted session tokens. Its password-unlock metadata is protected for the current Windows user with DPAPI; the snapshot and tokens additionally require a key derived from the vault key. The master password is never stored. Offline data and permissions reflect the last successful sync; server-side changes take effect when you reconnect. Files you explicitly save through export or attachment download use the selected format. Choose an encrypted JSON format to protect a vault export. A PIN verifier is protected by the current Windows user. Generator history clears when the vault locks or the app exits. Generator options are encrypted locally using the account's vault key, restored after unlocking, and removed on sign-out. After a successful alias request, provider settings for the unlocked account are encrypted with a key derived from its vault key. The generator only reuses a saved API key for its original provider and server. You can remove a saved key from the generator.
- Website icons send the site's hostname to the Bitwarden icon service or the configured self-hosted icon endpoint. Copying a secret puts it on the Windows clipboard.

## Compatibility

Bytewarden currently supports personal vaults using Bitwarden's legacy AES-CBC encryption with PBKDF2 or Argon2id. These accounts can also read and edit field-based items that use XAES-256-GCM COSE keys and view supported whole-item encrypted records. Organization support includes supported RSA key envelopes, collection filters, creation, cloning, editing, collection reassignment, and personal-to-organization transfers with attachment migration and permission checks. V2 accounts support password sign-in, encrypted offline unlock, sync, and creation, editing, cloning, and encrypted attachments for personal whole-item records. Personal favorites, archive, trash, restore, permanent deletion, and encrypted folders are also supported. Editing and saving an older personal item with authenticated fields in a V2 account upgrades that item to whole-item encryption and retains existing attachments. Older items encrypted without an integrity check remain read-only for content edits. V2 personal vaults can be exported as account-restricted or password-protected encrypted JSON, unencrypted JSON or CSV, and ZIP with attachments. Personal import supports plain, account-restricted and password-protected Bitwarden JSON, Bitwarden CSV, and the supported browser and password-manager formats. Organization policies apply to imports and exports, including ownership and item-type restrictions. V2 accounts can also create, edit, and revoke text, file, and vault item Sends. V2 organization writes and account-wide V1-to-V2 upgrades remain under development, along with SSO and passkey authentication. Send file uploads and recipient verification depend on server version and account policy.

The Chrome, Edge, and Firefox browser bridge supports both the legacy native messaging protocol and the P-256 Noise channel used by Bitwarden SDK IPC. Firefox has its own switch under **Settings → Connections**. Legacy and V2 unlock requests require a matching account and confirmation through Windows Hello. An existing Bitwarden host registration takes precedence for the affected browser group. Recent Bitwarden desktop builds register this connection automatically at startup. The browser can connect to one desktop host at a time. The official SDK has been tested against the Windows host with synthetic accounts and keys. Live extension unlock with Windows Hello remains to be verified.

The [feature coverage checklist](docs/feature-coverage.md) tracks implemented behavior and remaining differences from the official clients. Full feature parity has not been reached.

## Regression checks

Run the protocol and security regression checks using the system .NET SDK on Windows:

```powershell
dotnet run --project tests/Bytewarden.Core.Tests --artifacts-path artifacts/checks
```

The checks use synthetic HTTP handlers and do not contact a live server. They cover current and legacy Send response formats, encrypted content, link and password preservation, dates, stale edits, file metadata, scoped item re-prompt authorization, organization keys and collection permissions, encrypted creation and cloning, ownership policies, cancellation and locking. Additional checks exercise all fields in bank accounts, driver's licenses and passports, document-date encryption, quick-copy permissions, and JSON/ZIP export and import with both supported user-key lengths. They also report indexed item lookup timing on a large synthetic snapshot. Live Bitwarden and Vaultwarden verification is separate.

Attachment checks cover encrypted upload/download, independent file keys, duplicate names, separate deletion permissions, queued access changes, cancellation, lock/reunlock, and failed-upload cleanup.

Offline-cache checks cover PBKDF2 and Argon2id, both supported user-key lengths, local password verification, organization keys and TOTP, read-only guards, encrypted token refresh, metadata/ciphertext tampering, account and endpoint binding, cancellation, low-space preservation and sign-out cleanup.

## Source layout

| Path | Contents |
| --- | --- |
| [src/Bytewarden](src/Bytewarden) | WinUI pages organized by feature. Shared styling and dialog headers live in [Controls](src/Bytewarden/Controls), Windows APIs in [Desktop](src/Bytewarden/Desktop), and translation catalogs in [Strings](src/Bytewarden/Strings). |
| [src/Bytewarden.Core](src/Bytewarden.Core) | Protocols, cryptography, vault operations and storage. [Transfer](src/Bytewarden.Core/Transfer) contains import, export and backup formats. New file parsers belong in [Transfer/Importers](src/Bytewarden.Core/Transfer/Importers). |
| [tests/Bytewarden.Core.Tests](tests/Bytewarden.Core.Tests) | Regression checks organized by feature, with synthetic inputs in [Fixtures](tests/Bytewarden.Core.Tests/Fixtures). |
| [docs](docs) and [scripts](scripts) | Feature coverage, localization guides, screenshots and resource validation. |

Open [Bytewarden.slnx](Bytewarden.slnx) to browse the app, core library, and regression checks in one solution. Put reusable WinUI controls in Controls and keep the vault permissions and encryption in the core library.

## Contributing and localization

Contributions to code, native Windows design, accessibility, documentation, and translations are welcome.

- **Report a problem or suggest a feature:** open an [issue](https://github.com/TonyBlur/Bytewarden/issues) with reproduction steps, the app and Windows versions, server type, and expected behavior. Redact screenshots and logs; never include passwords, verification codes, session tokens, or real vault exports. For a suspected vulnerability, contact a maintainer privately before sharing technical details in an issue.
- **Contribute a change:** check the [feature coverage checklist](docs/feature-coverage.md), discuss larger changes in an issue, and keep each pull request focused. Build with the system .NET SDK, run the relevant [regression checks](#regression-checks), and describe the behavior changed and how it was verified. Use synthetic accounts and records for automated tests.
- **Improve localization:** Choose a language and suggest translations on the [Bytewarden Crowdin project](https://crowdin.com/project/bytewarden). The [localization guide](docs/localization.md) also explains how to edit or add language resources through GitHub.
- **Keep documentation aligned:** update both this English README and [简体中文](README.zh-CN.md) when changing shared instructions or feature descriptions. The default README remains English. Contributions are covered by the project's [MIT license](LICENSE); preserve third-party licenses and attribution.

## License and credits

Bytewarden is licensed under the [MIT License](LICENSE). The desktop app uses [Microsoft UI Reactor](https://github.com/microsoft/microsoft-ui-reactor), [Windows App SDK](https://github.com/microsoft/WindowsAppSDK), [Konscious.Security.Cryptography](https://github.com/kmaragon/Konscious.Security.Cryptography), [BouncyCastle.Cryptography](licenses/BouncyCastle.Cryptography.md), and [System.Formats.Cbor](https://www.nuget.org/packages/System.Formats.Cbor). The passphrase word list is the [EFF Long Wordlist](https://www.eff.org/dice), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Protocol and design references include the [Bitwarden desktop clients](https://github.com/bitwarden/clients) and [Bitwarden Android](https://github.com/bitwarden/android).
