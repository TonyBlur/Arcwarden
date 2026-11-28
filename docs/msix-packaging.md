# MSIX packaging

Arcwarden's development build runs unpackaged. To produce an x64 MSIX, publish the application into a clean directory and pass that directory to `scripts/Package-Msix.ps1`. The script stages the published payload, creates the package logos from the app icon, applies the package identity, and runs MakeAppx. Keep the two publish outputs in separate directories.

## Publish and package

Use the .NET SDK selected by `global.json` and MakeAppx from the Windows SDK. Point the publish and package directories at a drive with room for both the published files and the MSIX. For Native AOT, the Windows build machine also needs the [MSVC and Windows SDK prerequisites](https://learn.microsoft.com/dotnet/core/deploying/native-aot/#prerequisites).

```powershell
$buildRoot = Join-Path $PWD 'artifacts/msix'
$project = 'src/Arcwarden/Arcwarden.csproj'

dotnet publish $project -c Release -r win-x64 -p:Platform=x64 -p:SelfContained=true --artifacts-path "$buildRoot/build-managed" -o "$buildRoot/managed"
dotnet publish $project -c Release -r win-x64 -p:Platform=x64 -p:PublishAot=true -p:SelfContained=true --artifacts-path "$buildRoot/build-native-aot" -o "$buildRoot/native-aot"

$identity = @{
    PackageName = 'Arcwarden.Validation'
    Publisher = 'CN=Arcwarden Packaging Validation'
    PublisherDisplayName = 'Arcwarden Packaging Validation'
    PackageVersion = '0.0.1.0'
}
./scripts/Package-Msix.ps1 @identity -Mode Managed -PublishDirectory "$buildRoot/managed" -OutputDirectory "$buildRoot/packages"
./scripts/Package-Msix.ps1 @identity -Mode NativeAot -PublishDirectory "$buildRoot/native-aot" -OutputDirectory "$buildRoot/packages"
```

Run each packaging command after its corresponding publish succeeds. Supply `-MakeAppx` with the full path to `makeappx.exe` if the tool is outside PATH. For side-by-side local validation, give the two packages different test identities. Builds with the same identity, architecture, and version are alternative payloads for the same package slot.

## Validate before distribution

- Unpack the MSIX with MakeAppx and check the manifest, the app entry point, logos, and packaged runtime files. Windows Developer Mode supports registering the extracted layout with `Add-AppxPackage -Register <path-to-AppxManifest.xml>`.
- For GitHub distribution, sign with an appropriate code-signing certificate and timestamp the signature. The certificate subject must match the manifest's publisher. Verify the signed package with SignTool and test installing and upgrading the actual MSIX on a clean Windows machine. [Microsoft MSIX signing guide](https://learn.microsoft.com/windows/msix/package/sign-msix-package-guide)
- For Microsoft Store, use the exact identity, publisher, and publisher display name from Partner Center, and use a version with a fourth component of zero. Microsoft signs the Store package. [Microsoft Store readiness checklist](https://learn.microsoft.com/windows/apps/publish/store-readiness-checklist)
- In the installed app, verify startup, updating while preserving local data, vault unlock, Windows Hello, browser integration, startup-at-logon, and toast actions with a disposable test account.

## Microsoft Store submission readiness

Store candidates use the Partner Center package name, publisher, and display name, with a package revision of zero. Verify the package family name from the packaged manifest using the Windows identity API. Select one x64 payload for a given version.

MSIX installs keep preferences and encrypted vault caches in the package's Windows-managed local data directory. The packaged startup switch uses a native Windows startup task and is disabled by default. Windows can manage this switch independently of Arcwarden.

Both rebuilt x64 candidates with package version 1.0.0.0 matched the Partner Center package family. Windows App Certification Kit 10.0.26100.9457 returned PASS for the managed and Native AOT candidates with PerMonitorV2 manifests. Both reports list two optional failures in bundled metadata validation and process-launch detection. These runs used a Windows Insider installation.

An isolated Native AOT package test installed and launched versions 1.0.0.0 and 1.0.1.0 under a separate package identity on the same Windows Insider installation. Both versions exited normally. Windows retained the synthetic account preferences and encrypted vault cache byte for byte after the update, and the production cache decoder opened the test note without a network request.

An isolated Windows development registration using the production startup task changed its state from off to on and back to off through the native Windows API. A Windows sign-in cycle remains untested.

The MSIX manifest exposes only the three current-user native messaging registry keys used by Chrome, Edge, and Firefox. Browser host manifests point to the registered ArcwardenBrowserHost.exe execution alias. It has a stable path across updates and gives the native messaging process package identity. The application creates the registrations when users enable browser integration. An isolated development fixture verified external discovery and activation with package identity. An update from version 1.0.1.0 to 1.0.2.0 preserved the exact native host manifests and startup setting. The same alias started the new version and preserved framed standard input and output. Switching off removed all three active test registrations, and unregistering the test package removed its alias. Verification used isolated browser keys and development registrations. The rebuilt managed and Native AOT candidates were unpacked and checked for the Partner Center identity, alias, and exact registry scope. Before submission, verify the exact signed package, upgrade and uninstall behavior, and live browser-extension authentication. [Flexible virtualization](https://learn.microsoft.com/en-us/windows/msix/desktop/flexible-virtualization) [Windows packaging extensions](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/desktop-to-uwp-extensions)

The local encryption contexts use the Arcwarden name. Profiles created with earlier development builds should sign in online to rebuild the offline cache, then reconfigure saved alias credentials and generator options as needed. Validate the next same-identity package update with caches created by a build using the Arcwarden contexts.

Before requesting submission approval, verify these checks against the exact candidate:

- Unpack the MSIX and verify package identity, architecture, version, logos, supported languages and bundled runtime.
- Run Windows App Certification Kit in an active Windows session. Record the report for the selected package and investigate failures. [Certification kit instructions](https://learn.microsoft.com/windows/uwp/debug-test-perf/windows-app-certification-kit)
- On clean supported Windows installations, verify install, launch and same-identity update with a disposable vault. Verify encrypted data after an update. Test login, sync, offline unlock, lock, Windows Hello, tray, Windows startup task, browser integration and device approval notifications from the installed package. Check keyboard and screen reader access to the sign-in and vault flows.
- Prepare the Store description, screenshots with synthetic data, support contact, privacy policy and certification notes. Review the selected markets and age rating in Partner Center. [Microsoft Store readiness checklist](https://learn.microsoft.com/windows/apps/publish/store-readiness-checklist)


## Native AOT toolchain

The standard publish command uses the MSVC and Windows SDK installed through Visual Studio Build Tools. A separate-drive setup can install the MSVC x64/x86 tools through the Visual Studio installer and obtain SDK import libraries from the official [Windows SDK for C++ x64 NuGet package](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP.x64/10.0.26100.4654). For that setup, put the MSVC x64 tools directory on PATH and prepare LIB for the x64 MSVC libraries and the SDK package's `c/ucrt/x64` and `c/um/x64` directories. Pass `-p:IlcUseEnvironmentalTools=true` so Native AOT uses that environment.

Arcwarden has produced x64 managed and Native AOT packages. A Native AOT probe using the application code received item updates and device approvals against local TLS fixtures. The same probe passed scoped search, query operators, field privacy, cancellation, and vault-lock invalidation against an encrypted fixture. The notification protocol uses typed MessagePack reads and the build is clear of MessagePack trim and AOT warnings. LunrCore still produces trim and AOT diagnostics for its JSON index converters. Arcwarden keeps its search index in memory and rebuilds it from the vault.
