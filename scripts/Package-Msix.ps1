[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PublishDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidateSet('Managed', 'NativeAot')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]{3,50}$')][string]$PackageName,
    [Parameter(Mandatory)][string]$Publisher,
    [Parameter(Mandatory)][string]$PublisherDisplayName,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.\d+$')][string]$PackageVersion,
    [string]$MakeAppx
)

$ErrorActionPreference = 'Stop'
if (!$MakeAppx) { $MakeAppx = (Get-Command makeappx.exe -CommandType Application).Source }
$MakeAppx = (Resolve-Path -LiteralPath $MakeAppx).ProviderPath
$publish = (Resolve-Path -LiteralPath $PublishDirectory).ProviderPath
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$publishPrefix = $publish.TrimEnd('\') + '\'
if ($output -eq $publish -or $output.StartsWith($publishPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The output directory must be outside the publish directory.'
}

foreach ($relativePath in @('Arcwarden.exe', 'Arcwarden.pri', 'Microsoft.UI.Xaml.dll',
        'Assets/Arcwarden.ico', 'Assets/Arcwarden.Locked.ico', 'Assets/Arcwarden.png', 'Assets/EffWords.txt')) {
    if (!(Test-Path -LiteralPath (Join-Path $publish $relativePath) -PathType Leaf)) {
        throw "Missing publish file: $relativePath"
    }
}

$managedPayload = @('Arcwarden.dll', 'Arcwarden.Core.dll', 'Arcwarden.runtimeconfig.json', 'coreclr.dll')
foreach ($name in $managedPayload) {
    $present = Test-Path -LiteralPath (Join-Path $publish $name) -PathType Leaf
    if ($present -ne ($Mode -eq 'Managed')) {
        throw "$Mode publish output has unexpected contents for $name. Publish into a clean directory."
    }
}

$reader = [IO.BinaryReader]::new([IO.File]::OpenRead((Join-Path $publish 'Arcwarden.exe')))
try {
    if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'Arcwarden.exe has no DOS header.' }
    $reader.BaseStream.Position = 0x3C
    $reader.BaseStream.Position = $reader.ReadUInt32()
    if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
        throw 'The package requires an x64 Windows executable.'
    }
} finally {
    $reader.Dispose()
}

[IO.Directory]::CreateDirectory($output) | Out-Null
$package = Join-Path $output "$PackageName-$PackageVersion-x64-$Mode.msix"
if (Test-Path -LiteralPath $package) { throw "Package already exists: $package" }

$stagingRoot = Join-Path $output ("msix-stage-" + [Guid]::NewGuid().ToString('N'))
$stage = Join-Path $stagingRoot 'payload'
[IO.Directory]::CreateDirectory($stage) | Out-Null
try {
    foreach ($item in Get-ChildItem -LiteralPath $publish -Force) {
        Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse
    }
    Get-ChildItem -LiteralPath $stage -Recurse -File -Filter '*.pdb' |
        Remove-Item

    $template = Join-Path $PSScriptRoot '../packaging/msix/AppxManifest.xml'
    [xml]$manifest = [IO.File]::ReadAllText($template)
    $manifest.Package.Identity.SetAttribute('Name', $PackageName)
    $manifest.Package.Identity.SetAttribute('Publisher', $Publisher)
    $manifest.Package.Identity.SetAttribute('Version', $PackageVersion)
    $manifest.Package.Properties.PublisherDisplayName = $PublisherDisplayName
    $manifest.Save((Join-Path $stage 'AppxManifest.xml'))

    Add-Type -AssemblyName System.Drawing
    $assets = Join-Path $stage 'Assets'
    $logo = [Drawing.Image]::FromFile((Join-Path $assets 'Arcwarden.png'))
    try {
        foreach ($entry in @(@('StoreLogo', 50), @('Square44x44Logo', 44), @('Square150x150Logo', 150))) {
            $name, $size = $entry
            $bitmap = [Drawing.Bitmap]::new($size, $size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
            try {
                $graphics = [Drawing.Graphics]::FromImage($bitmap)
                try {
                    $graphics.CompositingMode = [Drawing.Drawing2D.CompositingMode]::SourceCopy
                    $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
                    $graphics.DrawImage($logo, 0, 0, $size, $size)
                } finally {
                    $graphics.Dispose()
                }
                $bitmap.Save((Join-Path $assets "$name.png"), [Drawing.Imaging.ImageFormat]::Png)
            } finally {
                $bitmap.Dispose()
            }
        }
    } finally {
        $logo.Dispose()
    }

    $temporary = Join-Path $stagingRoot 'Arcwarden.msix'
    $packLog = Join-Path $stagingRoot 'makeappx.log'
    & $MakeAppx pack /d $stage /p $temporary /o *> $packLog
    if ($LASTEXITCODE -ne 0) {
        $details = (Get-Content -LiteralPath $packLog -Tail 25) -join [Environment]::NewLine
        throw "MakeAppx could not create the MSIX (exit $LASTEXITCODE).`n$details"
    }
    [IO.File]::Move($temporary, $package)
    Get-Item -LiteralPath $package
} finally {
    $resolved = (Resolve-Path -LiteralPath $stagingRoot).ProviderPath
    if ([IO.Path]::GetDirectoryName($resolved) -eq $output.TrimEnd('\')) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
