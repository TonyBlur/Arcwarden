#Requires -Version 5.1
<#
.SYNOPSIS
Uninstalls Arcwarden for the current Windows user and removes its browser registrations and local files cleanly.
.DESCRIPTION
Use Windows PowerShell. By default this script removes the Arcwarden MSIX package for the current user
and cleans up any browser native-messaging registrations pointing to Arcwarden (deleting empty
com.8bit.bitwarden subkeys so no registry residue remains).
Pass -Unpackaged to remove local data, startup registration, and browser registrations for an unpackaged installation.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateSet('Store', 'GitHub')][string]$Channel = 'Store',
    [switch]$Unpackaged,
    [string]$AppDataDir
)

$ErrorActionPreference = 'Stop'
$hostName = 'com.8bit.bitwarden'
$routes = [ordered]@{
    'Software\Google\Chrome\NativeMessagingHosts'   = 'browser-host.json'
    'Software\Microsoft\Edge\NativeMessagingHosts'  = 'browser-host.json'
    'Software\Chromium\NativeMessagingHosts'        = 'browser-host.json'
    'Software\Mozilla\NativeMessagingHosts'         = 'firefox-host.json'
}

function Remove-ArcwardenBrowserRegistrations([string]$ManifestDirectory) {
    $removed = 0
    $user = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        foreach ($route in $routes.GetEnumerator()) {
            $subKeyPath = "$($route.Key)\$hostName"
            $shouldDeleteSubKey = $false
            $key = $user.OpenSubKey($subKeyPath, $true)
            if ($null -eq $key) { continue }
            try {
                $manifest = Join-Path $ManifestDirectory $route.Value
                $current = $key.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($current -is [string] -and $current -ieq $manifest -and
                    $key.GetValueKind('') -eq [Microsoft.Win32.RegistryValueKind]::String) {
                    $key.DeleteValue('', $false)
                    $removed++
                    if ($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) {
                        $shouldDeleteSubKey = $true
                    }
                }
            } finally { $key.Dispose() }

            if ($shouldDeleteSubKey) {
                $user.DeleteSubKey($subKeyPath, $false)
            }
        }
    } finally { $user.Dispose() }
    return $removed
}

if ($Unpackaged) {
    $dataDir = if ([string]::IsNullOrWhiteSpace($AppDataDir)) {
        Join-Path $env:LOCALAPPDATA 'Arcwarden'
    } else {
        if (!([System.IO.Path]::IsPathRooted($AppDataDir) -and $AppDataDir -match '^[A-Za-z]:[\\/]')) {
            throw 'AppDataDir must be an absolute local drive path.'
        }
        [System.IO.Path]::GetFullPath($AppDataDir)
    }

    if (!$PSCmdlet.ShouldProcess($dataDir, 'Remove unpackaged Arcwarden local data, startup entry, and browser registrations')) {
        return
    }

    $removed = Remove-ArcwardenBrowserRegistrations $dataDir

    # Remove HKCU Run entry only when it points to Arcwarden.
    $startupRemoved = 0
    $runKeyPath = 'Software\Microsoft\Windows\CurrentVersion\Run'
    $runKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($runKeyPath, $true)
    if ($null -ne $runKey) {
        try {
            $entry = $runKey.GetValue('Arcwarden.Desktop', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($entry -is [string] -and $entry -match 'Arcwarden\.exe"?$') {
                $runKey.DeleteValue('Arcwarden.Desktop', $false)
                $startupRemoved = 1
            }
        } finally { $runKey.Dispose() }
    }

    $removedData = $false
    if (Test-Path -LiteralPath $dataDir) {
        $item = Get-Item -LiteralPath $dataDir -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to delete reparse point: $dataDir"
        }
        Remove-Item -LiteralPath $dataDir -Recurse -Force
        $removedData = $true
    }

    Write-Output "Unpackaged Arcwarden cleanup complete. Removed $removed browser registration(s), $startupRemoved startup entry, local data removed: $removedData."
    return
}

$channelsFile = Join-Path $PSScriptRoot 'Channels.psd1'
if (Test-Path -LiteralPath $channelsFile -PathType Leaf) {
    $Channel = 'GitHub'
} else {
    $channelsFile = Join-Path $PSScriptRoot '../packaging/msix/Channels.psd1'
}
$identity = (Import-PowerShellDataFile $channelsFile)[$Channel]
$packageName = $identity.Name
$family = $identity.Family
$localState = Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState"

function Get-ArcwardenPackage {
    Get-AppxPackage -Name $packageName -PackageTypeFilter Main,Bundle |
        Where-Object PackageFamilyName -EQ $family
}

$getRunningFor = {
    param($package)
    if (!$package -or !$package.InstallLocation) { return @() }
    $installPrefix = $package.InstallLocation.TrimEnd('\') + '\'
    @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        try { $_.Path -and $_.Path.StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase) }
        catch { $false }
    })
}
$stopRunningFor = {
    param($package)
    $running = & $getRunningFor $package
    if ($running.Count -eq 0) { return }
    foreach ($proc in $running) {
        Stop-Process -Id $proc.Id -Force -Confirm:$false -ErrorAction SilentlyContinue
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ((& $getRunningFor $package).Count -gt 0 -and [DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 150
    }
    Start-Sleep -Milliseconds 350
}

$packages = @(Get-ArcwardenPackage)
$hasRunning = ($packages | ForEach-Object { & $getRunningFor $_ }).Count -gt 0
$operation = if ($packages.Count -and $hasRunning) { 'Close running Arcwarden, uninstall, and remove local data and browser registrations' }
    elseif ($packages.Count) { 'Uninstall and remove local data and browser registrations' }
    else { 'Remove remaining browser registrations' }
if (!$PSCmdlet.ShouldProcess($family, $operation)) { return }

# Close running processes for the target package channel.
foreach ($package in $packages) {
    & $stopRunningFor $package
}

# Remove the bundle first when present. Windows owns the package data and activation registrations.
foreach ($package in $packages | Sort-Object -Property IsBundle -Descending) {
    if (Get-ArcwardenPackage | Where-Object PackageFullName -EQ $package.PackageFullName) {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try {
                Remove-AppxPackage -Package $package.PackageFullName -Confirm:$false
                break
            } catch {
                $message = $_.Exception.Message
                if ($attempt -lt 3 -and ($message -match '0x80073D02|in use|正在使用')) {
                    & $stopRunningFor $package
                    Start-Sleep -Milliseconds 600
                    continue
                }
                throw
            }
        }
    }
}
if (Get-ArcwardenPackage) { throw 'Arcwarden is still installed. Exit it and run this script again.' }

$removed = Remove-ArcwardenBrowserRegistrations $localState

# Remove residual LocalState manifest files if Windows left an empty/stale package folder behind.
foreach ($manifestName in @('browser-host.json', 'firefox-host.json')) {
    $manifestPath = Join-Path $localState $manifestName
    if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "Arcwarden is uninstalled for the current Windows user. Removed $removed Arcwarden browser registration(s)."
