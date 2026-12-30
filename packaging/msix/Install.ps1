#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([switch]$VerifyOnly)

$ErrorActionPreference = 'Stop'
$channel = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'Channels.psd1')).GitHub
$msix = Join-Path $PSScriptRoot 'Arcwarden.msix'
$cer = Join-Path $PSScriptRoot 'Arcwarden-GitHub.cer'
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
$usage = $certificate.Extensions['2.5.29.37']
$constraints = $certificate.Extensions['2.5.29.19']
if ($certificate.Subject -cne $channel.Publisher -or $certificate.Issuer -cne $certificate.Subject -or
    $certificate.HasPrivateKey -or !$constraints -or $constraints.CertificateAuthority -or !$usage -or
    '1.3.6.1.5.5.7.3.3' -notin $usage.EnhancedKeyUsages.Value) {
    throw 'The public certificate is not the expected Arcwarden GitHub code-signing certificate.'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Security
$zip = [IO.Compression.ZipFile]::OpenRead($msix)
try {
    $reader = [IO.StreamReader]::new($zip.GetEntry('AppxManifest.xml').Open())
    try { [xml]$manifest = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $identity = $manifest.Package.Identity
    if ($identity.Name -cne $channel.Name -or $identity.Publisher -cne $channel.Publisher -or
        $identity.ProcessorArchitecture -cne 'x64') {
        throw 'The MSIX does not have the expected Arcwarden GitHub identity.'
    }

    $entry = $zip.GetEntry('AppxSignature.p7x')
    if (!$entry -or $entry.Length -lt 5 -or $entry.Length -gt 1048576) { throw 'The MSIX signature is missing or invalid.' }
    $stream = $entry.Open()
    $memory = [IO.MemoryStream]::new()
    try {
        $stream.CopyTo($memory)
        $signature = $memory.ToArray()
    } finally {
        $stream.Dispose()
        $memory.Dispose()
    }
} finally { $zip.Dispose() }

if ([Text.Encoding]::ASCII.GetString($signature, 0, 4) -cne 'PKCX') { throw 'Invalid MSIX signature header.' }
$cms = [Security.Cryptography.Pkcs.SignedCms]::new()
$cms.Decode([byte[]]$signature[4..($signature.Length - 1)])
$cms.CheckSignature($true)
if ($cms.SignerInfos.Count -ne 1 -or
    $cms.SignerInfos[0].Certificate.Thumbprint -cne $certificate.Thumbprint) {
    throw 'The MSIX signer does not match the accompanying certificate.'
}

if ($VerifyOnly) { return }

$installed = Get-AppxPackage -Name $channel.Name | Where-Object PackageFamilyName -EQ $channel.Family
if ($installed -and [version]$installed.Version -gt [version]$identity.Version) {
    throw 'A newer version of Arcwarden from GitHub is already installed.'
}
$sameVersion = [bool]($installed -and [version]$installed.Version -eq [version]$identity.Version)

$getRunning = {
    if (!$installed -or !$installed.InstallLocation) { return @() }
    $installPrefix = $installed.InstallLocation.TrimEnd('\') + '\'
    @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        try { $_.Path -and $_.Path.StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase) }
        catch { $false }
    })
}
$stopRunning = {
    $procs = & $getRunning
    if ($procs.Count -eq 0) { return }
    foreach ($proc in $procs) {
        Stop-Process -Id $proc.Id -Force -Confirm:$false -ErrorAction SilentlyContinue
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ((& $getRunning).Count -gt 0 -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 150
    }
    Start-Sleep -Milliseconds 350
}
$running = & $getRunning

$store = "Cert:\LocalMachine\TrustedPeople\$($certificate.Thumbprint)"
$needsTrust = !(Test-Path -LiteralPath $store)
$action = if ($needsTrust -and $running.Count -gt 0) { 'Close running Arcwarden, trust the public signing certificate on this PC, and install for the current user' }
    elseif ($needsTrust) { 'Trust the public signing certificate on this PC and install for the current user' }
    elseif ($sameVersion -and $running.Count -gt 0) { 'Close running Arcwarden and reinstall the same version for the current user (preserving local data)' }
    elseif ($sameVersion) { 'Reinstall the same version for the current user (preserving local data)' }
    elseif ($running.Count -gt 0) { 'Close running Arcwarden and upgrade for the current user' }
    else { 'Install for the current user' }
$target = "Arcwarden $($identity.Version) ($($certificate.Subject), $($certificate.Thumbprint))"
if (!$PSCmdlet.ShouldProcess($target, $action)) { return }

if ($needsTrust) {
    # Forward the verified public bytes to the administrator process, not a mutable file path.
    $publicBytes = [Convert]::ToBase64String($certificate.RawData)
    $command = @'
$ErrorActionPreference = 'Stop';
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String('CERTIFICATE_BYTES'));
$store = [Security.Cryptography.X509Certificates.X509Store]::new('TrustedPeople', 'LocalMachine');
try { $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite); $store.Add($certificate) } finally { $store.Dispose() }
'@
    $command = $command.Replace('CERTIFICATE_BYTES', $publicBytes)
    $arguments = @('-NoProfile', '-NonInteractive', '-Command', ('"' + ($command -replace '\r?\n', ' ') + '"'))
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $trustProcess = Start-Process -FilePath $windowsPowerShell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList $arguments
    if ($trustProcess.ExitCode -ne 0 -or !(Test-Path -LiteralPath $store)) {
        throw 'Windows did not add the public signing certificate to Trusted People.'
    }
}

& $stopRunning

$reinstallSameVersion = {
    $localState = Join-Path $env:LOCALAPPDATA ("Packages\" + $channel.Family + "\LocalState")
    $backupDir = $null
    $expectedFiles = 0
    if (Test-Path -LiteralPath $localState) {
        $sourceFiles = @(Get-ChildItem -LiteralPath $localState -File -Recurse -Force -ErrorAction SilentlyContinue)
        $expectedFiles = $sourceFiles.Count
        if ($expectedFiles -gt 0) {
            $tempRoot = Join-Path $env:LOCALAPPDATA 'Temp'
            if (!(Test-Path -LiteralPath $tempRoot)) { New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null }
            $backupDir = Join-Path $tempRoot ('Arcwarden-Reinstall-Backup-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
            Copy-Item -Path (Join-Path $localState '*') -Destination $backupDir -Recurse -Force
            $backedUpFiles = @(Get-ChildItem -LiteralPath $backupDir -File -Recurse -Force).Count
            if ($backedUpFiles -lt $expectedFiles) {
                throw "Local data backup verification failed ($backedUpFiles/$expectedFiles files). Aborted before removing the installed package."
            }
        }
    }

    & $stopRunning
    Remove-AppxPackage -Package $installed.PackageFullName -Confirm:$false

    try {
        Add-AppxPackage -Path $msix -ForceApplicationShutdown -Confirm:$false
    } catch {
        if ($backupDir) {
            throw "Failed to install replacement package: $($_.Exception.Message). Your local data backup was preserved at: $backupDir"
        }
        throw
    }

    if ($backupDir) {
        if (!(Test-Path -LiteralPath $localState)) {
            New-Item -ItemType Directory -Path $localState -Force | Out-Null
        }
        Copy-Item -Path (Join-Path $backupDir '*') -Destination $localState -Recurse -Force
        $restoredFiles = @(Get-ChildItem -LiteralPath $localState -File -Recurse -Force).Count
        if ($restoredFiles -lt $expectedFiles) {
            throw "Installed Arcwarden $($identity.Version), but restoring local data was incomplete ($restoredFiles/$expectedFiles). Your backup was preserved at: $backupDir"
        }
        Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$installedOk = $false
for ($attempt = 1; $attempt -le 3; $attempt++) {
    try {
        if ($sameVersion) {
            Add-AppxPackage -Path $msix -ForceUpdateFromAnyVersion -ForceApplicationShutdown -Confirm:$false
        } else {
            Add-AppxPackage -Path $msix -ForceApplicationShutdown -Confirm:$false
        }
        $installedOk = $true
        break
    } catch {
        $message = $_.Exception.Message
        if ($attempt -lt 3 -and ($message -match '0x80073D02|in use|正在使用')) {
            & $stopRunning
            Start-Sleep -Milliseconds 600
            continue
        }
        if ($sameVersion -and ($message -match '0x80073CFB|0x80073D06|already installed|已安装')) {
            & $reinstallSameVersion
            $installedOk = $true
            break
        }
        throw
    }
}
if (!$installedOk) {
    throw 'Arcwarden is still running. Quit Arcwarden from the system tray and run Install.ps1 again.'
}
$installed = Get-AppxPackage -Name $channel.Name | Where-Object PackageFamilyName -EQ $channel.Family
if (!$installed -or [version]$installed.Version -ne [version]$identity.Version) {
    throw 'Windows did not register the requested version of Arcwarden from GitHub.'
}
Write-Output "Installed Arcwarden $($identity.Version)."
