[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PublishDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidateSet('Managed', 'NativeAot')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]{3,50}$')][string]$PackageName,
    [Parameter(Mandatory)][string]$Publisher,
    [Parameter(Mandatory)][string]$PublisherDisplayName,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.\d+$')][string]$PackageVersion,
    [string]$ApplicationDisplayName = 'Arcwarden',
    [string]$BrowserAlias = 'ArcwardenBrowserHost.exe',
    [guid]$ToastActivator = '362F8ED6-BCF1-41EE-9754-A352AFE1A90C',
    [string]$MakeAppx,
    [string]$MakePri
)

$ErrorActionPreference = 'Stop'
if (!$MakeAppx) { $MakeAppx = (Get-Command makeappx.exe -CommandType Application).Source }
$MakeAppx = (Resolve-Path -LiteralPath $MakeAppx).ProviderPath
if (!$MakePri) {
    $sibling = Join-Path (Split-Path -Parent $MakeAppx) 'makepri.exe'
    $MakePri = if (Test-Path -LiteralPath $sibling -PathType Leaf) { $sibling }
        else { (Get-Command makepri.exe -CommandType Application).Source }
}
$MakePri = (Resolve-Path -LiteralPath $MakePri).ProviderPath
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

# These files distinguish the two outputs and are required for a self-contained managed launch.
$managedPayload = @('Arcwarden.dll', 'Arcwarden.Core.dll', 'Arcwarden.deps.json', 'Arcwarden.runtimeconfig.json',
    'coreclr.dll', 'clrjit.dll', 'hostfxr.dll', 'hostpolicy.dll')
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

function Write-PackageLogo($source, [int]$size, [string]$path) {
    $bitmap = [Drawing.Bitmap]::new($size, $size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.CompositingMode = [Drawing.Drawing2D.CompositingMode]::SourceCopy
            $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
            $graphics.DrawImage($source, 0, 0, $size, $size)
        } finally {
            $graphics.Dispose()
        }
        $bitmap.Save($path, [Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $bitmap.Dispose()
    }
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
    $manifest.Package.Properties.DisplayName = $ApplicationDisplayName
    $manifest.Package.Applications.Application.VisualElements.SetAttribute('DisplayName', $ApplicationDisplayName)
    $extensions = $manifest.Package.Applications.Application.Extensions.Extension
    foreach ($extension in $extensions) {
        switch ($extension.Category) {
            'windows.appExecutionAlias' { $extension.AppExecutionAlias.ExecutionAlias.SetAttribute('Alias', $BrowserAlias) }
            'windows.startupTask' { $extension.StartupTask.SetAttribute('DisplayName', $ApplicationDisplayName) }
            'windows.toastNotificationActivation' {
                $extension.ToastNotificationActivation.SetAttribute('ToastActivatorCLSID', $ToastActivator.ToString())
            }
            'windows.comServer' {
                # Keep a provider stable across updates while isolating different package identities.
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $key = [Text.Encoding]::UTF8.GetBytes("Arcwarden passkey provider|" + $PackageName + "|" + $Publisher)
                    $digest = $sha.ComputeHash($key)
                } finally { $sha.Dispose() }
                [byte[]]$guidBytes = $digest[0..15]
                $guidBytes[7] = ($guidBytes[7] -band 0x0F) -bor 0x80
                $guidBytes[8] = ($guidBytes[8] -band 0x3F) -bor 0x80
                $provider = [Guid]::new($guidBytes).ToString()
                foreach ($server in $extension.ComServer.ExeServer) {
                    $id = if ($server.Arguments -eq '--passkey-activated') { $provider } else { $ToastActivator.ToString() }
                    $server.Class.SetAttribute('Id', $id)
                    $server.SetAttribute('DisplayName', $ApplicationDisplayName)
                }
                [IO.File]::WriteAllText((Join-Path $stage 'passkey-provider.clsid'), $provider)
            }
        }
    }
    $manifest.Save((Join-Path $stage 'AppxManifest.xml'))

    Add-Type -AssemblyName System.Drawing
    $resourceRoot = Join-Path $stagingRoot 'resources'
    $resourceAssets = Join-Path $resourceRoot 'Assets'
    [IO.Directory]::CreateDirectory($resourceAssets) | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../packaging/msix/Strings') -Destination $resourceRoot -Recurse

    # Packaged WinUI loads the root resources.pri, which must include the published XAML resources.
    Copy-Item -LiteralPath (Join-Path $stage 'Arcwarden.pri') -Destination $resourceRoot

    $assets = Join-Path $stage 'Assets'
    $logo = [Drawing.Image]::FromFile((Join-Path $assets 'Arcwarden.png'))
    try {
        foreach ($entry in @(@('StoreLogo', 50), @('Square44x44Logo', 44), @('Square150x150Logo', 150))) {
            $name, $baseSize = $entry
            foreach ($scale in @(100, 125, 150, 200, 250, 300, 400)) {
                $size = [int][Math]::Round($baseSize * $scale / 100, [MidpointRounding]::AwayFromZero)
                Write-PackageLogo $logo $size (Join-Path $resourceAssets "$name.scale-$scale.png")
            }
        }
        foreach ($size in @(16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256)) {
            $name = "Square44x44Logo.targetsize-$size"
            $image = Join-Path $resourceAssets "$name.png"
            Write-PackageLogo $logo $size $image
            Copy-Item -LiteralPath $image -Destination (Join-Path $resourceAssets "${name}_altform-unplated.png")
            Copy-Item -LiteralPath $image -Destination (Join-Path $resourceAssets "${name}_altform-lightunplated.png")
        }
    } finally {
        $logo.Dispose()
    }

    $jumpListAssets = Join-Path $PSScriptRoot '../packaging/msix/Assets/JumpList'
    if (Test-Path -LiteralPath $jumpListAssets -PathType Container) {
        Copy-Item -LiteralPath $jumpListAssets -Destination $resourceAssets -Recurse -Force
    }

    $config = Join-Path $PSScriptRoot '../packaging/msix/pri.config.xml'
    $priLog = Join-Path $stagingRoot 'makepri.log'
    & {
        $ErrorActionPreference = 'Continue'
        & $MakePri new /pr $resourceRoot /cf $config /in $PackageName /of (Join-Path $stage 'resources.pri') *> $priLog
    }
    if ($LASTEXITCODE -ne 0) {
        $details = ((Get-Content -LiteralPath $priLog -Tail 25) -join [Environment]::NewLine) -replace '\x00', ''
        throw "MakePri could not index package resources (exit $LASTEXITCODE).`n$details"
    }
    foreach ($image in Get-ChildItem -LiteralPath $resourceAssets) {
        Copy-Item -LiteralPath $image.FullName -Destination $assets -Recurse -Force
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
