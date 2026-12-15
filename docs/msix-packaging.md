# MSIX packaging

Arcwarden's development build runs unpackaged. To produce an x64 MSIX, publish the application into a clean directory and pass that directory to `scripts/Package-Msix.ps1`. The script stages the published payload, creates the package logos from the app icon, merges the published WinUI resources with the package logos and localized manifest description using MakePri, applies the package identity, and runs MakeAppx. Keep the two publish outputs in separate directories.

## Store and GitHub distribution

Run **Build Windows distribution** from the Actions tab on the main branch. The application, both runtime variants, and the workflow share the version in [Arcwarden.csproj](../src/Arcwarden/Arcwarden.csproj). Preview builds use 0.x.x and the GitHub channel. The first stable release uses 1.0.0. Starting with 1.0.0, choose Store, GitHub, or both. Store submissions require a nonzero major version. MSIX uses four components, so 0.1.0 becomes 0.1.0.0. [Microsoft Store MSIX version requirements](https://learn.microsoft.com/windows/apps/publish/publish-your-app/app-package-requirements)

The workflow produces downloadable build artifacts. The optional GitHub draft switch creates an unpublished draft with both runtime ZIPs and checksums. Drafts for 0.x.x are marked as prereleases. Publishing a draft is a separate manual step.

| Channel | Output | Windows package identity |
| --- | --- | --- |
| Microsoft Store | One x64 MSIX for Partner Center, Native AOT by default with Managed available | `TonyBlu.Arcwarden` |
| GitHub | Separate self-contained Managed and Native AOT x64 ZIPs with a signed MSIX, public certificate, install and uninstall scripts | `TonyBlu.Arcwarden.GitHub` |

The Store signs the submission. The GitHub ZIPs use the project's self-signed certificate, and their installer asks for administrator approval to trust the certificate on the PC. The two channels can coexist and have separate local settings and encrypted caches. Set up or sign in again when switching channels. The official Bitwarden extension can use only one desktop connection at a time. Each new GitHub version upgrades the same-channel installation when its package version increases. Choose either Managed or Native AOT at a given version. [Microsoft MSIX signing guide](https://learn.microsoft.com/windows/msix/package/sign-msix-package-guide)

### Increment the version

Update the project version with each batch of app changes handed off for testing or release. Use the highest-impact change in that batch to choose the increment. [Semantic Versioning 2.0.0](https://semver.org/)

- **Patch** for backward-compatible fixes, such as `0.2.0` to `0.2.1`.
- **Minor** for backward-compatible features. Reset the patch number, such as `0.2.1` to `0.3.0`.
- **Major** for breaking changes after the first stable release. Reset the minor and patch numbers, such as `1.4.2` to `2.0.0`.

Keep development builds in `0.x.x` until the first stable release at `1.0.0`. During this period, breaking changes increment the minor number. Managed and Native AOT use the same value. The build reads it from the project and appends `.0` for the MSIX manifest.

### Set up GitHub signing

Run the following from Windows PowerShell in the repository. Choose a private directory outside the repository for the certificate files.

```powershell
.\scripts\New-GitHubSigningCertificate.ps1 -OutputDirectory <private-directory>
```

The script prompts for a password and defaults to two years of validity. Add the Base64-encoded `Arcwarden-GitHub.pfx` to the GitHub Actions secret `MSIX_CERTIFICATE_BASE64`, and its password to `MSIX_CERTIFICATE_PASSWORD`. Keep the PFX and password in a protected backup. Reuse the same certificate for subsequent builds until renewal, sign with the same subject when renewing, and have users trust the renewed public certificate. The workflow timestamps the signature and includes only the public `.cer` in downloads. [GitHub Actions secrets](https://docs.github.com/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions)

## Publish and package

Use the .NET SDK selected by `global.json` and MakeAppx and MakePri from the same Windows SDK. Point the publish and package directories at a drive with room for both the published files and the MSIX. For Native AOT, the Windows build machine also needs the [MSVC and Windows SDK prerequisites](https://learn.microsoft.com/dotnet/core/deploying/native-aot/#prerequisites).

```powershell
$buildRoot = Join-Path $PWD 'artifacts/msix'
$project = 'src/Arcwarden/Arcwarden.csproj'
$version = dotnet msbuild $project -getProperty:Version

dotnet publish $project -c Release -r win-x64 -p:Platform=x64 -p:SelfContained=true --artifacts-path "$buildRoot/build-managed" -o "$buildRoot/managed"
dotnet publish $project -c Release -r win-x64 -p:Platform=x64 -p:PublishAot=true -p:SelfContained=true --artifacts-path "$buildRoot/build-native-aot" -o "$buildRoot/native-aot"

$identity = @{
    PackageName = 'Arcwarden.Validation'
    Publisher = 'CN=Arcwarden Packaging Validation'
    PublisherDisplayName = 'Arcwarden Packaging Validation'
    PackageVersion = "$version.0"
}
./scripts/Package-Msix.ps1 @identity -Mode Managed -PublishDirectory "$buildRoot/managed" -OutputDirectory "$buildRoot/packages"
./scripts/Package-Msix.ps1 @identity -Mode NativeAot -PublishDirectory "$buildRoot/native-aot" -OutputDirectory "$buildRoot/packages"
```

Run each packaging command after its corresponding publish succeeds. Supply `-MakeAppx` with the full path to `makeappx.exe` if the tool is outside PATH. MakePri is discovered beside MakeAppx or on PATH, or can be supplied via `-MakePri`. For side-by-side local validation, give the two packages different test identities. Builds with the same identity, architecture, and version are alternative payloads for the same package slot.

## Validate before distribution

- Unpack the MSIX with MakeAppx and check the manifest, the app entry point, logos, and packaged runtime files. Windows Developer Mode supports registering the extracted layout with `Add-AppxPackage -Register <path-to-AppxManifest.xml>`.
- For GitHub distribution, sign with an appropriate code-signing certificate and timestamp the signature. The certificate subject must match the manifest's publisher. Verify the signed package with SignTool and test installing and upgrading the actual MSIX on a clean Windows machine. [Microsoft MSIX signing guide](https://learn.microsoft.com/windows/msix/package/sign-msix-package-guide)
- For Microsoft Store, use the exact identity, publisher, and publisher display name from Partner Center, and use a version with a fourth component of zero. Microsoft signs the Store package. [Microsoft Store readiness checklist](https://learn.microsoft.com/windows/apps/publish/store-readiness-checklist)
- In the installed app, verify startup, updating while preserving local data, vault unlock, Windows Hello, browser integration, startup-at-logon, and toast actions with a disposable test account.

## Windows passkey provider

The package declares an out-of-process COM class for Windows WebAuthn. The packaging script derives its ID from the package name and publisher, so updates retain the same provider while separately installed channels have distinct providers. On Windows versions with the plugin APIs, unlock the vault and choose **Settings → Connections → Windows passkey provider → Manage in Windows**. The app registers its provider and opens Windows Settings, where the user enables it. [Microsoft passkey provider sample](https://learn.microsoft.com/en-us/samples/microsoft/windows-classic-samples/passkeymanager/)

When enabled in Windows, Arcwarden gives the local Windows WebAuthn cache website names, website usernames, credential IDs, and site-specific account IDs for eligible passkeys. The password vault retains the private keys. Arcwarden clears its cached suggestions on startup, lock, account switch, provider disable, and normal exit. Items requiring a master-password re-prompt are excluded. [Windows credential metadata API](https://learn.microsoft.com/windows/win32/api/webauthnplugin/nf-webauthnplugin-webauthnpluginauthenticatoraddcredentials)

## Uninstall and local data

Windows removes the current user's MSIX data, including local settings, encrypted offline vaults and cached account state. Installed builds keep that data inside the package. The data-directory override is for unpackaged builds. Files you exported or downloaded to a location you chose and data on your Bitwarden server remain available.

With browser integration enabled, the Chrome, Edge, and Firefox registration values live outside the MSIX container. Windows can remove the package and execution alias while leaving these inactive values behind. [Microsoft flexible virtualization documentation](https://learn.microsoft.com/windows/msix/desktop/flexible-virtualization)

For a complete uninstall of the Microsoft Store package, exit Arcwarden and run [Uninstall-Arcwarden.ps1](../scripts/Uninstall-Arcwarden.ps1) from Windows PowerShell:

```powershell
.\scripts\Uninstall-Arcwarden.ps1
```

For a GitHub installation, use the `Uninstall.ps1` included in its ZIP or pass `-Channel GitHub` to the repository script.

The script asks for confirmation, uninstalls the current user's package, and removes only the registry values that still point to that package's host manifests. It also works after uninstalling from Windows Settings. Preview the operation with `-WhatIf`. To use Windows Settings alone, turn off browser integration in Arcwarden before uninstalling.

## Microsoft Store submission readiness

Store candidates use the Partner Center package name, publisher, and display name, with a package revision of zero. Verify the package family name from the packaged manifest using the Windows identity API. Select one x64 payload for a given version.

MSIX installs keep preferences and encrypted vault caches in the package's Windows-managed local data directory. The packaged startup switch uses a native Windows startup task and is disabled by default. Windows can manage this switch independently of Arcwarden.

Both rebuilt x64 candidates with package version 1.0.0.0 matched the Partner Center package family. Windows App Certification Kit 10.0.26100.9457 returned PASS for the managed and Native AOT candidates with PerMonitorV2 manifests. Both reports list two optional failures in bundled metadata validation and process-launch detection. These runs used a Windows Insider installation.

An isolated Native AOT package test installed and launched versions 1.0.0.0 and 1.0.1.0 under a separate package identity on the same Windows Insider installation. Both versions exited normally. Windows retained the synthetic account preferences and encrypted vault cache byte for byte after the update, and the production cache decoder opened the test note without a network request.

A later developer-mode test registered the extracted Managed 1.0.0.0 package and updated it in place to Native AOT 1.0.1.0 with the same package identity. Both versions launched through Windows package activation. Preferences and the encrypted fixture survived byte for byte, and the cache decoder unlocked the fixture offline. Normal uninstall cleared LocalState and preserved a synthetic file outside the package. Same-identity reinstallation launched without the previous settings or cache.

Signed GitHub preview ZIPs for Managed and Native AOT 0.1.0 passed Windows signature checks, package identity and localization checks, and runtime payload checks. On Windows Insider, a separately named test package signed with the same certificate installed Managed 0.1.0.0 and upgraded in place to Native AOT 0.1.1.0. Both versions launched and exited normally. The update preserved the settings and encrypted synthetic vault byte for byte, and the current cache decoder unlocked the test note offline. Windows uninstall cleared the test package's local data. Reinstallation launched with a fresh profile, and a synthetic export outside the package was preserved.

An isolated Windows development registration using the production startup task changed its state from off to on and back to off through the native Windows API. A Windows sign-in cycle remains untested.

The MSIX manifest exposes only the three current-user native messaging registry keys used by Chrome, Edge, and Firefox. Browser host manifests point to the registered ArcwardenBrowserHost.exe execution alias. It has a stable path across updates and gives the native messaging process package identity. The application creates the registrations when users enable browser integration. An isolated development fixture verified external discovery and activation with package identity. An update from version 1.0.1.0 to 1.0.2.0 preserved the exact native host manifests and startup setting. The same alias started the new version and preserved framed standard input and output. Switching off removed all three active test registrations, and unregistering the test package removed its alias. Verification used isolated browser keys and development registrations. The rebuilt managed and Native AOT candidates were unpacked and checked for the Partner Center identity, alias, and exact registry scope. Before submission, verify the exact signed package, upgrade and uninstall behavior, and live browser-extension authentication. [Flexible virtualization](https://learn.microsoft.com/en-us/windows/msix/desktop/flexible-virtualization) [Windows packaging extensions](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/desktop-to-uwp-extensions)

The local encryption contexts use the Arcwarden name. Profiles created with earlier development builds should sign in online to rebuild the offline cache, then reconfigure saved alias credentials and generator options as needed. Validate the next same-identity package update with caches created by a build using the Arcwarden contexts.

Before requesting submission approval, verify these checks against the exact candidate:

- Unpack the MSIX and verify package identity, architecture, version, logos, supported languages and bundled runtime.
- Run Windows App Certification Kit in an active Windows session. Record the report for the selected package and investigate failures. [Certification kit instructions](https://learn.microsoft.com/windows/uwp/debug-test-perf/windows-app-certification-kit)
- On clean supported Windows installations, verify install, launch and same-identity update with a disposable vault. Verify encrypted data after an update. Uninstall normally and reinstall with the same identity to check that package-local data is cleared and files outside the package are preserved. Test login, sync, offline unlock, lock, Windows Hello, tray, Windows startup task, browser integration and device approval notifications from the installed package. Check keyboard and screen reader access to the sign-in and vault flows.
- Prepare the Store description, screenshots with synthetic data, support contact, privacy policy and certification notes. Review the selected markets and age rating in Partner Center. [Microsoft Store readiness checklist](https://learn.microsoft.com/windows/apps/publish/store-readiness-checklist)


## Native AOT toolchain

The standard publish command uses the MSVC and Windows SDK installed through Visual Studio Build Tools. A separate-drive setup can install the MSVC x64/x86 tools through the Visual Studio installer and obtain SDK import libraries from the official [Windows SDK for C++ x64 NuGet package](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP.x64/10.0.26100.4654). For that setup, put the MSVC x64 tools directory on PATH and prepare LIB for the x64 MSVC libraries and the SDK package's `c/ucrt/x64` and `c/um/x64` directories. Pass `-p:IlcUseEnvironmentalTools=true` so Native AOT uses that environment.

Arcwarden has produced x64 managed and Native AOT packages. A Native AOT probe using the application code received item updates and device approvals against local TLS fixtures. The same probe passed scoped search, query operators, field privacy, cancellation, and vault-lock invalidation against an encrypted fixture. The notification protocol uses typed MessagePack reads and the build is clear of MessagePack trim and AOT warnings. LunrCore 2.3.10 emits IL2104 and IL3053 from JSON index converters. A detailed compiler dependency graph traced these to the JsonConverter attribute on InvertedIndexEntry, which roots the converter methods in Native AOT. Arcwarden rebuilds its index in memory and only calls the indexing and query APIs. A separate Native AOT search probe exercises the query, field access, cancellation and lock paths. [LunrCore InvertedIndexEntry](https://github.com/bleroy/lunr-core/blob/6d2e7e919c6ed23d854d57fe489d0cd01719a485/LunrCore/InvertedIndexEntry.cs)
