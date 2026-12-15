#Requires -Version 5.1
<#
.SYNOPSIS
Uninstalls the Arcwarden MSIX for the current Windows user and removes its browser registrations.
.DESCRIPTION
Use Windows PowerShell. This script can also clean up browser registrations after Windows
has already uninstalled Arcwarden. In the repository it defaults to the Store package.
The copy shipped in the GitHub download targets that distribution.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([ValidateSet('Store', 'GitHub')][string]$Channel = 'Store')

$ErrorActionPreference = 'Stop'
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
$hostName = 'com.8bit.bitwarden'

function Get-ArcwardenPackage {
    Get-AppxPackage -Name $packageName -PackageTypeFilter Main,Bundle |
        Where-Object PackageFamilyName -EQ $family
}

$packages = @(Get-ArcwardenPackage)
$operation = if ($packages.Count) { 'Uninstall and remove local data and browser registrations' }
    else { 'Remove remaining browser registrations' }
if (!$PSCmdlet.ShouldProcess($family, $operation)) { return }

# Remove the bundle first when present. Windows owns the package data and activation registrations.
foreach ($package in $packages | Sort-Object -Property IsBundle -Descending) {
    if (Get-ArcwardenPackage | Where-Object PackageFullName -EQ $package.PackageFullName) {
        Remove-AppxPackage -Package $package.PackageFullName -Confirm:$false
    }
}
if (Get-ArcwardenPackage) { throw 'Arcwarden is still installed. Exit it and run this script again.' }

$routes = [ordered]@{
    'Software\Google\Chrome\NativeMessagingHosts' = 'browser-host.json'
    'Software\Microsoft\Edge\NativeMessagingHosts' = 'browser-host.json'
    'Software\Mozilla\NativeMessagingHosts' = 'firefox-host.json'
}
$removed = 0
$user = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryView]::Registry64)
try {
    foreach ($route in $routes.GetEnumerator()) {
        $key = $user.OpenSubKey("$($route.Key)\$hostName", $true)
        if ($null -eq $key) { continue }
        try {
            $manifest = Join-Path $localState $route.Value
            $current = $key.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($current -is [string] -and $current -ieq $manifest -and
                $key.GetValueKind('') -eq [Microsoft.Win32.RegistryValueKind]::String) {
                $key.DeleteValue('', $false)
                $removed++
            }
        } finally { $key.Dispose() }
    }
} finally { $user.Dispose() }

Write-Output "Arcwarden is uninstalled for the current Windows user. Removed $removed Arcwarden browser registration(s)."
