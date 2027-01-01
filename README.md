<p align="center">
  <img src="src/Arcwarden/Assets/Arcwarden.png" width="96" height="96" alt="Arcwarden shield">
</p>

<h1 align="center">Arcwarden</h1>

<p align="center">A native Windows 11 password manager for Bitwarden and Vaultwarden.</p>

<p align="center">
  <a href="https://github.com/TonyBlur/Arcwarden/releases"><img src="https://img.shields.io/github/v/release/TonyBlur/Arcwarden?include_prereleases&label=Release&color=0078D4" alt="GitHub release" height="20"></a>
  <a href="#build-from-source"><img src="https://img.shields.io/badge/Windows-11%20x64-0078D4" alt="Windows 11 x64" height="20"></a>
  <a href="#build-from-source"><img src="https://img.shields.io/badge/.NET-11-512BD4?logo=dotnet" alt=".NET 11" height="20"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-238636" alt="MIT license" height="20"></a>
  <a href="https://crowdin.com/project/arcwarden"><img src="https://badges.crowdin.net/arcwarden/localized.svg" alt="Crowdin translation progress" height="20"></a>
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a><br>
  <a href="#screenshots">Screenshots</a> · <a href="#install">Download &amp; Install</a> · <a href="#build-from-source">Build from source</a> · <a href="#compatibility">Compatibility</a> · <a href="PRIVACY.md">Privacy</a> · <a href="LICENSE">MIT license</a>
</p>

Arcwarden is an independent client built with .NET, WinUI 3, and Microsoft UI Reactor. It connects directly to your configured server from the Windows app. Bitwarden and Vaultwarden are separate projects; Arcwarden is not affiliated with, endorsed by, or sponsored by Bitwarden Inc.

## Features

- **Full Bitwarden & Vaultwarden Vault** — Supports bitwarden.com, bitwarden.eu, and self-hosted servers with legacy and V2 encryption, multi-account switching, organizations/collections, 2FA (WebAuthn, TOTP, Email, YubiKey, Duo), passkey login, and all 8 item types with drag-and-drop attachments and safe type conversion.
- **Standalone Command Palette & Pop-out Windows** — Summon the floating Command Palette from any app (`Ctrl+Shift+Space`) for instant search (including Chinese Pinyin initials and `>` field queries), live verification codes (`@`), quick settings (`/`), password generation, and independent always-on-top View/Edit pop-out windows.
- **Native Windows 11 Integration** — Built with WinUI 3 and Native AOT featuring Mica/Acrylic backdrops, Snap Layouts down to `420×500` DIPs, customizable global shortcuts, Windows 11 Passkey Provider, browser extension biometric unlock & lock sync, OpenSSH agent, taskbar Jump List, and automatic background memory trimming.
- **Windows Hello & Security** — Per-account PIN, Windows Hello (with opt-in TPM/NGC hardware-backed unlock after restart), item master-password re-prompt, screen-capture protection, auto-clearing clipboard, and in-app master password change.
- **Offline-First Access** — Unlock your encrypted local vault offline and continue browsing, copying, generating codes, and editing personal items; pending writes are encrypted locally and synced automatically on reconnect.
- **Generator, TOTP & Password Health** — Color-coded password/passphrase generator, 6 email alias providers, rotating TOTP codes with QR export, and a vault-wide Password Health score & breach report with direct pop-out editing.
- **Bitwarden Send & Transfer** — Create and manage encrypted text, file, and vault-item Sends with QR sharing; import from 25+ password managers/browsers and export encrypted or plaintext backups (JSON, CSV, ZIP).

For full implementation details, supported formats, and development progress, see [docs/feature-coverage.md](docs/feature-coverage.md).

## Screenshots

Native Windows UI, shown with synthetic demonstration data. Click an image to view it at full size.

[![Vault list and item details](docs/screenshots/en-US/vault.png)](docs/screenshots/en-US/vault.png)

| Generator | Settings |
| --- | --- |
| [![Password generator and options](docs/screenshots/en-US/generator.png)](docs/screenshots/en-US/generator.png) | [![Startup, background operation, language and appearance settings](docs/screenshots/en-US/settings.png)](docs/screenshots/en-US/settings.png) |

<p align="center">
  <a href="docs/screenshots/en-US/command-palette.png"><img src="docs/screenshots/en-US/command-palette.png" width="560" alt="Standalone floating Command Palette"></a><br>
  <sub>Standalone floating Command Palette (<code>Ctrl+Shift+Space</code>)</sub>
</p>

## Build from source

Requirements: **Windows 11 x64**, **.NET 11 SDK**, and PowerShell. The current SDK version is pinned in [global.json](global.json) to **11.0.100**, the first stable release.

From the repository root, build and open the desktop app:

```powershell
.\build.ps1 -Run
```

Omit `-Run` to build without opening the app. The script finds the SDK on PATH and defaults to a per-user build cache under Windows local application data. Use `-Dotnet` or `-CacheRoot` to override these locations, choosing a drive with sufficient space for packages, temporary files, and build output. Machine-specific defaults can be stored in `.arcwarden-build.local.json` using `dotnet` and `cacheRoot` properties; this file is ignored by Git. Command-line parameters take precedence. Building the app does not publish a GitHub release.

The executable is under `artifacts\bin\Arcwarden\debug_win-x64\Arcwarden.exe` in the selected cache directory.

Local builds create a directory junction to reuse the selected system .NET installation, so the executable can be opened directly without copying another runtime. Set `ARCWARDEN_APPDATA_DIR` to an absolute directory to place preferences, avatars, and encrypted offline vaults on a drive of your choice. Cache writes keep at least 1 GB free and retain the previous copy if saving fails.

## Install

Download the latest signed **Native AOT MSIX** (recommended) or **Managed MSIX** ZIP from [GitHub Releases](https://github.com/TonyBlur/Arcwarden/releases), extract it, and run `Install.ps1` in Windows PowerShell (`powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1`). Arcwarden also supports Microsoft Store packaging—see [Windows distribution and installation](docs/msix-packaging.md#store-and-github-distribution) for channel differences and [Microsoft Store & WinGet submission guide](docs/store-submission.md) for Store certification notes.

## Uninstall

Close Arcwarden and use the [complete MSIX uninstall steps](docs/msix-packaging.md#uninstall-and-local-data) to remove your local application data and desktop browser integration.

## Security and privacy

- Arcwarden keeps synced vault records encrypted and holds the active key in Windows-protected process memory. It briefly decrypts data for display, editing, or copying. Windows processes with sufficient access can still read data while it is in use.
- The application persists an authenticated encrypted offline snapshot and encrypted session tokens. Its password-unlock metadata is protected for the current Windows user with DPAPI; the snapshot and tokens additionally require a key derived from the vault key. The master password is never stored. Offline data and permissions reflect the last successful sync; server-side changes take effect when you reconnect. Files you explicitly save through export or attachment download use the selected format. Choose an encrypted JSON format to protect a vault export. A PIN verifier is protected by the current Windows user. Generator history clears when the vault locks or the app exits. Generator options are encrypted locally using the account's vault key, restored after unlocking, and removed on sign-out. After a successful alias request, provider settings for the unlocked account are encrypted with a key derived from its vault key. The generator only reuses a saved API key for its original provider and server. You can remove a saved key from the generator.
- Website icons send the site's hostname to the Bitwarden icon service or the configured self-hosted icon endpoint. Copying a secret puts it on the Windows clipboard.
- See [PRIVACY.md](PRIVACY.md) for the complete privacy policy and [SECURITY.md](SECURITY.md) for vulnerability disclosure guidelines.

## Compatibility

Arcwarden currently supports personal vaults using Bitwarden's legacy AES-CBC encryption with PBKDF2 or Argon2id. These accounts can also read and edit field-based items that use XAES-256-GCM COSE keys and view supported whole-item encrypted records. Organization support includes supported RSA key envelopes, collection filters, creation, cloning, editing, collection reassignment, and personal-to-organization transfers with attachment migration and permission checks. V2 accounts support password sign-in, encrypted offline unlock, sync, and creation, editing, cloning, and encrypted attachments for personal whole-item records. Personal favorites, archive, trash, restore, permanent deletion, and encrypted folders are also supported. Editing and saving an older personal item with authenticated fields in a V2 account upgrades that item to whole-item encryption and retains existing attachments. Older items encrypted without an integrity check remain read-only for content edits. V2 personal vaults can be exported as account-restricted or password-protected encrypted JSON, unencrypted JSON or CSV, and ZIP with attachments. Personal import supports plain, account-restricted and password-protected Bitwarden JSON, Bitwarden CSV, and the supported browser and password-manager formats. Organization policies apply to imports and exports, including ownership and item-type restrictions. V2 accounts can also create, edit, and revoke text, file, and vault item Sends. V2 accounts can also create, edit, clone, and organize shared items in organizations using the current authenticated field encryption, subject to collection and item permissions. Both legacy and V2 accounts can import supported backups into collections they manage. Arcwarden checks the destination permissions and key against a fresh sync before uploading. V2 accounts can move supported personal items into a shared collection with their original item IDs, password history, passkeys and keyed attachments. A newer or unsupported record format stops the transfer. Enterprise SSO trusted-device and Key Connector decryption remain under development. Send file uploads and recipient verification depend on server version and account policy.

The Chrome, Edge, and Firefox browser bridge supports both the legacy native messaging protocol and the P-256 Noise channel used by Bitwarden SDK IPC, including Windows Hello process matching for 15+ Chromium and Gecko browsers and opt-in Desktop ↔ Browser lock status synchronization (verified against server `/api/config`). One switch under **Settings → Connections** controls all three browser registries with one-click repair. Legacy and V2 unlock requests require a matching account and confirmation through Windows Hello. Arcwarden asks before replacing another active desktop registration. End-to-end Windows Hello unlock has been verified live with Microsoft Edge and the official Bitwarden browser extension.

The [feature coverage checklist](docs/feature-coverage.md) tracks implemented behavior and remaining differences from the official clients. Full feature parity has not been reached.

## Regression checks

Run the protocol and security regression checks using the system .NET SDK on Windows:

```powershell
dotnet run --project tests/Arcwarden.Core.Tests --artifacts-path artifacts/checks
```

Windows CI builds the x64 solution, runs the core regression suites, and validates the localization catalogs on pull requests and pushes to main. Pass `-- --list` to see available suites or `-- --filter Browser` to run matching suites. The runner reports all suite failures before exiting.

The checks use synthetic HTTP handlers and do not contact a live server. They cover current and legacy Send response formats, encrypted content, link and password preservation, dates, stale edits, file metadata, scoped item re-prompt authorization, organization keys and collection permissions, encrypted creation and cloning, ownership policies, cancellation and locking. Additional checks exercise all fields in bank accounts, driver's licenses and passports, document-date encryption, quick-copy permissions, and JSON/ZIP export and import with both supported user-key lengths. They also report indexed item lookup timing on a large synthetic snapshot. Live Bitwarden and Vaultwarden verification is separate.

Attachment checks cover encrypted upload/download, independent file keys, duplicate names, separate deletion permissions, queued access changes, cancellation, lock/reunlock, and failed-upload cleanup.

Offline-cache checks cover PBKDF2 and Argon2id, both supported user-key lengths, local password verification, organization keys and TOTP, read-only guards, encrypted token refresh, metadata/ciphertext tampering, account and endpoint binding, cancellation, low-space preservation and sign-out cleanup.

## Source layout

| Path | Contents |
| --- | --- |
| [src/Arcwarden](src/Arcwarden) | WinUI pages organized by feature. Standalone secondary windows live in [Windows](src/Arcwarden/Windows), shared styling and dialog chrome in [Controls](src/Arcwarden/Controls), Windows APIs in [Desktop](src/Arcwarden/Desktop), and translation catalogs in [Strings](src/Arcwarden/Strings). |
| [src/Arcwarden.Core](src/Arcwarden.Core) | Protocols, cryptography, vault operations and storage. [Transfer](src/Arcwarden.Core/Transfer) contains import, export and backup formats. New file parsers belong in [Transfer/Importers](src/Arcwarden.Core/Transfer/Importers). |
| [tests/Arcwarden.Core.Tests](tests/Arcwarden.Core.Tests) | Regression checks organized by feature, with synthetic inputs in [Fixtures](tests/Arcwarden.Core.Tests/Fixtures). |
| [docs](docs) and [scripts](scripts) | Feature coverage, localization guides, screenshots and resource validation. |

Open [Arcwarden.slnx](Arcwarden.slnx) to browse the app, core library, and regression checks in one solution. Put reusable WinUI controls in Controls and keep the vault permissions and encryption in the core library.

## Contributing and localization

Contributions to code, native Windows design, accessibility, documentation, and translations are welcome.

- **Report a problem or suggest a feature:** open an [issue](https://github.com/TonyBlur/Arcwarden/issues) with reproduction steps, the app and Windows versions, server type, and expected behavior. Redact screenshots and logs; never include passwords, verification codes, session tokens, or real vault exports. For a suspected vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- **Contribute a change:** read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md), check the [feature coverage checklist](docs/feature-coverage.md), discuss larger changes in an issue, and keep each pull request focused. Build with the system .NET SDK, run the relevant [regression checks](#regression-checks), and describe the behavior changed and how it was verified. Use synthetic accounts and records for automated tests.
- **Update the app version:** bump the shared version when handing off an app change. See the [versioning rules](docs/msix-packaging.md#increment-the-version) for fixes, features, and breaking changes.
- **Improve localization:** Choose a language and suggest translations on the [Arcwarden Crowdin project](https://crowdin.com/project/arcwarden). The [localization guide](docs/localization.md) also explains how to edit or add language resources through GitHub.
- **Keep documentation aligned:** update both this English README and [简体中文](README.zh-CN.md) when changing shared instructions or feature descriptions. The default README remains English. Contributions are covered by the project's [MIT license](LICENSE); preserve third-party licenses and attribution.

## License and credits

Arcwarden is licensed under the [MIT License](LICENSE). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for complete third-party license attributions. The desktop app uses [Microsoft UI Reactor](https://github.com/microsoft/microsoft-ui-reactor), [Windows App SDK](https://github.com/microsoft/WindowsAppSDK), [Microsoft Fluent UI System Icons](licenses/fluentui-system-icons.txt), [BouncyCastle.Cryptography](licenses/BouncyCastle.Cryptography.md), [zxcvbn-core](licenses/zxcvbn-core.txt), [SSH.NET](licenses/SSH.NET.txt), [System.Formats.Cbor](https://www.nuget.org/packages/System.Formats.Cbor), and [ASP.NET Core SignalR](https://github.com/dotnet/aspnetcore). The passphrase word list is the [EFF Long Wordlist](https://www.eff.org/dice), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Protocol and design references include the [Bitwarden desktop clients](https://github.com/bitwarden/clients) and [Bitwarden Android](https://github.com/bitwarden/android).
