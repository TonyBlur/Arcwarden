# Contributing to Arcwarden

Thank you for your interest in contributing to Arcwarden! Contributions to code, native Windows 11 UI/UX, accessibility, documentation, tests, and translations are all welcome.

## Before You Start

- Read [README.md](README.md) and [docs/feature-coverage.md](docs/feature-coverage.md) to understand the current architecture and scope.
- For significant features or architectural changes, open an issue first to align on the design.
- **Security issues:** Never open a public issue or pull request for a suspected vulnerability. Follow [SECURITY.md](SECURITY.md).
- **Community standards:** All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Development Setup

Requirements:

- **Windows 11 x64**
- **.NET 11 SDK** (pinned in [global.json](global.json) with `latestPatch` roll-forward)
- **PowerShell** (`powershell.exe` or `pwsh`)

Build and run the desktop app from the repository root:

```powershell
.\build.ps1 -Run
```

Omit `-Run` to build without launching. Use `-Dotnet` or `-CacheRoot` (or a git-ignored `.arcwarden-build.local.json`) to store build caches on a drive of your choice.

## Project Structure & Guidelines

- **`src/Arcwarden.Core`** — Cryptography, Bitwarden/Vaultwarden API protocols, vault operations, offline storage, search, and transfer importers/exporters. Keep this project **UI-free** and **free of `unsafe` code**.
- **`src/Arcwarden`** — WinUI 3 / Microsoft UI Reactor desktop views, shared controls (`Controls/`), Windows integrations (`Desktop/`, `Accounts/`, `Browser/`), and localization catalogs (`Strings/`).
- **`tests/Arcwarden.Core.Tests`** — Regression test suites organized by feature with synthetic fixtures (`Fixtures/`).
- **Central Package Management** — All NuGet versions are managed centrally in [Directory.Packages.props](Directory.Packages.props). Avoid adding unnecessary dependencies and check Native AOT compatibility when updating packages.
- **Native AOT** — Keep code trim- and AOT-friendly (avoid reflection-based JSON/serialization).

## Running Verification Checks

Before opening a pull request, run the same checks enforced by Windows CI:

```powershell
# 1. Build x64 Release solution (0 warnings expected)
dotnet build Arcwarden.slnx --configuration Release -p:Platform=x64

# 2. Run all core regression suites (synthetic only; no live server required)
dotnet run --project tests/Arcwarden.Core.Tests --configuration Release --no-build

# 3. Validate localization catalogs
pwsh -NoProfile -File scripts/Test-Localization.ps1 -RequireCompleteLocale zh-CN
```

You can filter tests with `-- --list` or `-- --filter <Keyword>`.

## Privacy & Test Data Rules

- Always use **synthetic accounts, passwords, keys, and `.invalid` hostnames** in tests, fixtures, and screenshots.
- Never commit real credentials, vault exports, session tokens, personal server URLs, or signing certificates.

## Localization & Documentation

- User-facing UI strings live in `src/Arcwarden/Strings/en-US/App.resw` (source) and `src/Arcwarden/Strings/zh-CN/App.resw`. Every new key must be added to both catalogs and pass `scripts/Test-Localization.ps1`.
- Translations for additional languages are managed via [Crowdin](https://crowdin.com/project/arcwarden); see [docs/localization.md](docs/localization.md).
- Keep [README.md](README.md) and [README.zh-CN.md](README.zh-CN.md) aligned when updating user-facing instructions or features.
- Follow the versioning rules in [docs/msix-packaging.md](docs/msix-packaging.md#increment-the-version) when changing app behavior.

## Pull Requests

- Keep pull requests focused on a single bug fix or feature.
- Describe what changed, why, and how it was verified (tests run, manual UI checks, Dark/Light theme and narrow/wide window checks for UI changes).
- By contributing, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
