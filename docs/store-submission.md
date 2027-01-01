# Microsoft Store & WinGet 1.0 Submission Guide

This document collects the certification notes, capability justifications, pre-flight WACK checks, and WinGet metadata needed when submitting **Arcwarden 1.0.0** to Partner Center and `microsoft/winget-pkgs`.

## 1. Store Package Identity

Defined in [`packaging/msix/Channels.psd1`](../packaging/msix/Channels.psd1):

- **Package Identity Name**: `TonyBlu.Arcwarden`
- **Publisher**: `CN=0629F7FE-23FD-4D3E-86BF-E6430A574079`
- **Publisher Display Name**: `TonyBlu`
- **Package Family Name**: `TonyBlu.Arcwarden_f54m1gmpq7zpg`
- **Channel Behavior**: Store packages (`!AppStorage.IsGitHubPackage`) automatically hide the manual GitHub update checker because updates are delivered through the Microsoft Store.
- **Privacy Policy URL**: `https://github.com/TonyBlur/Arcwarden/blob/main/PRIVACY.md` (source: [`PRIVACY.md`](../PRIVACY.md))

Build the unsigned Store MSIX after setting `<Version>1.0.0</Version>` in `src/Arcwarden/Arcwarden.csproj` (Partner Center re-signs Store submissions):

```powershell
dotnet publish src\Arcwarden\Arcwarden.csproj -c Release -r win-x64 -p:Platform=x64 -p:PublishAot=true -p:SelfContained=true -o artifacts\publish-store-aot
.\scripts\Build-Distribution.ps1 -Channel Store -Mode NativeAot -PublishDirectory artifacts\publish-store-aot -OutputDirectory artifacts\store-1.0.0
```

## 2. Partner Center — Notes for Certification

Copy and adapt the following text into **Submission → Notes for certification**:

> **Application overview**
> Arcwarden is an independent, open-source native Windows 11 (WinUI 3 / Native AOT) desktop client for Bitwarden and Vaultwarden password vaults. Source code is publicly available at https://github.com/TonyBlur/Arcwarden.
>
> **Restricted capability justification (`runFullTrust`)**
> Required by `packagedClassicApp` (WinUI 3 desktop app) to host the local Windows Passkey Provider COM server (`windows.comServer`), Windows OpenSSH Agent named pipe, local browser Native Messaging host execution alias (`ArcwardenBrowserHost.exe`), and system tray integration.
>
> **Restricted capability justification (`unvirtualizedResources`)**
> Used strictly and exclusively with `virtualization:RegistryWriteVirtualization/ExcludedKeys` in `AppxManifest.xml` for three per-user (`HKCU`) registry paths:
> - `HKEY_CURRENT_USER\Software\Google\Chrome\NativeMessagingHosts`
> - `HKEY_CURRENT_USER\Software\Microsoft\Edge\NativeMessagingHosts`
> - `HKEY_CURRENT_USER\Software\Mozilla\NativeMessagingHosts`
>
> **Why this is required:** When a user explicitly enables **Settings → Connections → Browser extension connection**, Arcwarden writes a single `com.8bit.bitwarden` Native Messaging host manifest pointer under those three HKCU keys so Chrome, Microsoft Edge, and Firefox (running outside the MSIX container) can locate `ArcwardenBrowserHost.exe` and perform Windows Hello biometric unlock for the Bitwarden browser extension. All other registry and filesystem virtualization remains fully enabled. Toggling the setting off removes both the registry values and manifest files cleanly.
>
> **Testing instructions**
> 1. Launch Arcwarden; verify the Welcome / Sign-in screen renders cleanly in both Light and Dark themes.
> 2. Sign in with any Bitwarden (`vault.bitwarden.com` / `vault.bitwarden.eu`) or self-hosted Vaultwarden account (or create a free test account).
> 3. Optional integrations (Browser extension connection, Windows Passkey Provider, OpenSSH Agent, Windows Hello unlock after restart, Launch at startup) are all **opt-in** and disabled by default.

## 3. WACK (Windows App Certification Kit) Pre-Flight Checklist

Before uploading the Store `.msix`:

- [ ] Build `Store` + `NativeAot` x64 MSIX with `0` warnings and `0` errors.
- [ ] Verify all `Arcwarden.Core.Tests` regression suites pass (`72/72`).
- [ ] Verify `en-US` and `zh-CN` `.resw` localization keys match 100% with zero missing or extra keys.
- [ ] Run **Windows App Certification Kit (WACK)** locally against the Store MSIX and verify **PASSED** (check App manifest compliance, Supported API test, Bytecode / Native binary security flags, Crash and Hang, Clean reversible install).
- [ ] Verify Store & GitHub side-by-side coexistence (`TonyBlu.Arcwarden` vs `TonyBlu.Arcwarden.GitHub` separate `LocalState` directories and AppExecutionAliases).
- [ ] Verify `Settings → About` hides the GitHub manual update check button on the Store package.
- [ ] Verify clean uninstall leaves zero residual files in `%LocalAppData%\Packages\TonyBlu.Arcwarden_f54m1gmpq7zpg` and zero orphaned `NativeMessagingHosts` registry entries when disabled.

## 4. WinGet (`microsoft/winget-pkgs`) Submission Checklist

Once `v1.0.0` is published on GitHub Releases:

- **PackageIdentifier**: `TonyBlu.Arcwarden`
- **InstallerType**: `zip` or `msix` (recommended: publish the signed `.msix` or Store `msstore` manifest once Store Product ID is assigned!)
- **Localization**: `en-US` (`defaultLocale`) + `zh-CN` (`locale`)
- **Validation**: run `winget validate --manifest <path>` and `winget install --manifest <path>` in Windows Sandbox before opening the PR to `microsoft/winget-pkgs`.
