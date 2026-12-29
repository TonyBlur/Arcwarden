#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Store', 'GitHub')][string]$Channel,
    [Parameter(Mandatory)][ValidateSet('Managed', 'NativeAot')][string]$Mode,
    [string]$Version,
    [Parameter(Mandatory)][string]$PublishDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$WindowsSdkBin,
    [ValidatePattern('^[a-fA-F0-9]{40}$')][string]$SigningThumbprint,
    [uri]$TimestampUrl
)

$ErrorActionPreference = 'Stop'
$project = [xml][IO.File]::ReadAllText((Join-Path $PSScriptRoot '../src/Arcwarden/Arcwarden.csproj'))
$projectVersion = [string]$project.Project.PropertyGroup.Version
if ($projectVersion -cnotmatch '^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})(?:-rc\.([1-9]\d{0,3}))?$') {
    throw 'Set the project version to major.minor.patch or major.minor.patch-rc.N with components in the MSIX range.'
}
$major = [int]$Matches[1]
$minor = [int]$Matches[2]
$patch = [int]$Matches[3]
$rcNumber = if ($Matches[4]) { [int]$Matches[4] } else { 0 }
if ($major -gt 65535 -or $minor -gt 65535 -or $patch -gt 65535 -or $rcNumber -gt 9999) {
    throw 'Set the project version components within the MSIX range.'
}
if ($rcNumber -gt 0 -and $major -eq 0) {
    throw 'Release candidate (-rc.N) versions require a nonzero major version (e.g. 1.0.0-rc.1).'
}
if ($Version -and $Version -cne $projectVersion) { throw "The requested version must match the project version $projectVersion." }
$Version = $projectVersion
$coreVersion = "$major.$minor.$patch"
$msixVersion = if ($rcNumber -eq 0) {
    "$coreVersion.0"
} elseif ($patch -gt 0) {
    "$major.$minor.$($patch - 1).$rcNumber"
} elseif ($minor -gt 0) {
    "$major.$($minor - 1).$(55000 + $rcNumber).0"
} else {
    "$($major - 1).99.$rcNumber.0"
}
if ($Channel -eq 'Store' -and ($major -eq 0 -or $rcNumber -gt 0)) {
    throw 'Microsoft Store submission packages require a stable version starting at 1.0.0 (without -rc). Use the GitHub channel for preview and RC builds.'
}
$exe = (Resolve-Path -LiteralPath (Join-Path $PublishDirectory 'Arcwarden.exe')).ProviderPath
$versionInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
$productSemVer = ($versionInfo.ProductVersion -split '\+')[0]
if ($versionInfo.FileVersion -cne "$coreVersion.0" -or $productSemVer -cne $Version) {
    throw "The published executable ($productSemVer / $($versionInfo.FileVersion)) does not match version $Version. Publish it again from this source."
}
$packaging = Join-Path $PSScriptRoot '../packaging/msix'
$identity = (Import-PowerShellDataFile (Join-Path $packaging 'Channels.psd1'))[$Channel]
if (!$WindowsSdkBin) {
    $kits = Join-Path $([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits/10/bin'
    $WindowsSdkBin = Get-ChildItem -LiteralPath $kits -Directory |
        Where-Object Name -Match '^\d+\.\d+\.\d+\.\d+$' |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64' } |
        Where-Object { (Test-Path -LiteralPath "$_/makeappx.exe") -and
            (Test-Path -LiteralPath "$_/makepri.exe") -and (Test-Path -LiteralPath "$_/signtool.exe") } |
        Select-Object -First 1
    if (!$WindowsSdkBin) { throw 'Install the Windows SDK build tools or pass -WindowsSdkBin.' }
}
if ($Channel -eq 'GitHub') {
    if (!$SigningThumbprint) { throw 'GitHub distribution requires the signing certificate thumbprint.' }
    $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$SigningThumbprint"
    if (!$certificate.HasPrivateKey -or $certificate.Subject -cne $identity.Publisher -or
        $certificate.NotAfter -le (Get-Date) -or $certificate.NotBefore -gt (Get-Date)) {
        throw 'The signing certificate must be current, have a private key, and match the GitHub publisher.'
    }
}

$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$base = "Arcwarden-$Version-x64-$Mode"
if ($Channel -eq 'Store') {
    $target = Join-Path $out "$base-Store.msix"
} else {
    $target = Join-Path $out "$base-GitHub.zip"
}
if (Test-Path -LiteralPath $target) { throw "The distribution output already exists: $target" }

$packageArgs = @{
    PublishDirectory = $PublishDirectory
    OutputDirectory = $out
    Mode = $Mode
    PackageName = $identity.Name
    Publisher = $identity.Publisher
    PublisherDisplayName = $identity.PublisherDisplayName
    ApplicationDisplayName = $identity.DisplayName
    BrowserAlias = $identity.BrowserAlias
    ToastActivator = $identity.ToastActivator
    PackageVersion = $msixVersion
    MakeAppx = Join-Path $WindowsSdkBin 'makeappx.exe'
    MakePri = Join-Path $WindowsSdkBin 'makepri.exe'
}
$package = & (Join-Path $PSScriptRoot 'Package-Msix.ps1') @packageArgs
if ($Channel -eq 'Store') {
    [IO.File]::Move($package.FullName, $target)
    Get-Item -LiteralPath $target
    return
}

$staging = Join-Path $out ("sideload-" + [guid]::NewGuid().ToString('N'))
$payload = Join-Path $staging 'payload'
[IO.Directory]::CreateDirectory($payload) | Out-Null
try {
    $msix = Join-Path $payload 'Arcwarden.msix'
    [IO.File]::Move($package.FullName, $msix)
    $signArgs = @('sign', '/fd', 'SHA256', '/s', 'My', '/sha1', $certificate.Thumbprint)
    if ($TimestampUrl) { $signArgs += @('/tr', $TimestampUrl.AbsoluteUri, '/td', 'SHA256') }
    & (Join-Path $WindowsSdkBin 'signtool.exe') @signArgs $msix | Write-Host
    if ($LASTEXITCODE -ne 0) { throw 'SignTool failed to sign the GitHub package.' }

    Export-Certificate -Cert $certificate -FilePath (Join-Path $payload 'Arcwarden-GitHub.cer') -Type CERT | Out-Null
    foreach ($name in @('Install.ps1', 'Channels.psd1')) {
        Copy-Item -LiteralPath (Join-Path $packaging $name) -Destination $payload
    }
    Copy-Item -LiteralPath (Join-Path $packaging 'sideload-readme.md') -Destination (Join-Path $payload 'README.md')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Uninstall-Arcwarden.ps1') -Destination (Join-Path $payload 'Uninstall.ps1')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../LICENSE') -Destination (Join-Path $payload 'LICENSE.txt')
    & (Join-Path $payload 'Install.ps1') -VerifyOnly

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = Join-Path $staging 'Arcwarden.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($payload, $zip, [IO.Compression.CompressionLevel]::NoCompression, $false)
    [IO.File]::Move($zip, $target)
    Get-Item -LiteralPath $target
} finally {
    $resolved = (Resolve-Path -LiteralPath $staging).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -eq $out.TrimEnd('\')) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
