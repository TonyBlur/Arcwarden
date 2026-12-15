#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1, 3)][int]$Years = 2
)

$ErrorActionPreference = 'Stop'
$channel = (Import-PowerShellDataFile (Join-Path $PSScriptRoot '../packaging/msix/Channels.psd1')).GitHub
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$pfx = Join-Path $output 'Arcwarden-GitHub.pfx'
$cer = Join-Path $output 'Arcwarden-GitHub.cer'
if ((Test-Path -LiteralPath $pfx) -or (Test-Path -LiteralPath $cer)) {
    throw 'The output directory already contains an Arcwarden signing certificate.'
}

$password = Read-Host 'Set a strong password for the signing PFX' -AsSecureString
if ($password.Length -lt 16) { throw 'Use a PFX password of at least 16 characters.' }
[IO.Directory]::CreateDirectory($output) | Out-Null
$options = @{
    Type = 'Custom'
    Subject = $channel.Publisher
    KeyUsage = 'DigitalSignature'
    KeyAlgorithm = 'RSA'
    KeyLength = 3072
    HashAlgorithm = 'SHA256'
    KeyExportPolicy = 'Exportable'
    CertStoreLocation = 'Cert:\CurrentUser\My'
    NotAfter = (Get-Date).AddYears($Years)
    FriendlyName = 'TonyBlu'
    TextExtension = @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
}
$certificate = New-SelfSignedCertificate @options
Export-PfxCertificate -Cert $certificate -FilePath $pfx -Password $password | Out-Null
Export-Certificate -Cert $certificate -FilePath $cer -Type CERT | Out-Null
$certificate | Select-Object Subject, Thumbprint, NotAfter
