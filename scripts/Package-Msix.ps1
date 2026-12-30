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
        'Assets/Arcwarden.ico', 'Assets/Arcwarden.Locked.ico', 'Assets/Arcwarden.png', 'Assets/EffWords.txt',
        'Assets/Fonts/FluentSystemIcons-Regular.ttf')) {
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

Add-Type -AssemblyName System.Drawing
if (-not ([Management.Automation.PSTypeName]'ArcwardenMsixPngEncoder').Type) {
    Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;

public static class ArcwardenMsixPngEncoder
{
    private const int StoreMaxImageBytes = 204800;
    private static readonly uint[] CrcTable = BuildCrcTable();

    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            uint c = n;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[n] = c;
        }
        return table;
    }

    private static uint Crc32(byte[] data, int offset, int length)
    {
        uint c = 0xFFFFFFFFu;
        for (int i = offset; i < offset + length; i++) c = CrcTable[(c ^ data[i]) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFFu;
    }

    private static byte Paeth(byte a, byte b, byte c)
    {
        int p = a + b - c;
        int pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c);
        if (pa <= pb && pa <= pc) return a;
        return pb <= pc ? b : c;
    }

    private static void WriteBigEndian(Stream stream, uint value)
    {
        stream.WriteByte((byte)(value >> 24));
        stream.WriteByte((byte)(value >> 16));
        stream.WriteByte((byte)(value >> 8));
        stream.WriteByte((byte)value);
    }

    private static void WriteChunk(Stream stream, string type, byte[] payload)
    {
        WriteBigEndian(stream, (uint)payload.Length);
        var buf = new byte[4 + payload.Length];
        for (int i = 0; i < 4; i++) buf[i] = (byte)type[i];
        Buffer.BlockCopy(payload, 0, buf, 4, payload.Length);
        stream.Write(buf, 0, buf.Length);
        WriteBigEndian(stream, Crc32(buf, 0, buf.Length));
    }

    private static byte[] Encode(byte[] bgra, int width, int height, int shiftBits)
    {
        int rowBytes = width * 4;
        var rgba = new byte[height * rowBytes];
        int half = shiftBits > 0 ? (1 << (shiftBits - 1)) : 0;
        for (int i = 0; i < bgra.Length; i += 4)
        {
            byte a = bgra[i + 3];
            if (a == 0) continue;
            byte r = bgra[i + 2], g = bgra[i + 1], b = bgra[i];
            if (shiftBits > 0)
            {
                r = (byte)Math.Min(255, ((r + half) >> shiftBits) << shiftBits);
                g = (byte)Math.Min(255, ((g + half) >> shiftBits) << shiftBits);
                b = (byte)Math.Min(255, ((b + half) >> shiftBits) << shiftBits);
                if (a < 255) a = (byte)Math.Min(255, ((a + half) >> shiftBits) << shiftBits);
            }
            rgba[i] = r;
            rgba[i + 1] = g;
            rgba[i + 2] = b;
            rgba[i + 3] = a;
        }

        var raw = new byte[height * (1 + rowBytes)];
        var candidate = new byte[rowBytes];
        var best = new byte[rowBytes];
        for (int y = 0; y < height; y++)
        {
            int rowOff = y * rowBytes, prevOff = (y - 1) * rowBytes;
            int bestScore = int.MaxValue;
            byte bestFilter = 0;
            for (byte f = 0; f <= 4; f++)
            {
                int score = 0;
                for (int x = 0; x < rowBytes; x++)
                {
                    byte cur = rgba[rowOff + x];
                    byte left = x >= 4 ? rgba[rowOff + x - 4] : (byte)0;
                    byte up = y > 0 ? rgba[prevOff + x] : (byte)0;
                    byte upLeft = (y > 0 && x >= 4) ? rgba[prevOff + x - 4] : (byte)0;
                    byte pred = f == 0 ? (byte)0 : f == 1 ? left : f == 2 ? up : f == 3 ? (byte)((left + up) >> 1) : Paeth(left, up, upLeft);
                    byte diff = (byte)(cur - pred);
                    candidate[x] = diff;
                    score += diff < 128 ? diff : (256 - diff);
                }
                if (score < bestScore)
                {
                    bestScore = score;
                    bestFilter = f;
                    Buffer.BlockCopy(candidate, 0, best, 0, rowBytes);
                }
            }
            int dst = y * (1 + rowBytes);
            raw[dst] = bestFilter;
            Buffer.BlockCopy(best, 0, raw, dst + 1, rowBytes);
        }

        uint s1 = 1, s2 = 0;
        for (int i = 0; i < raw.Length; i++)
        {
            s1 = (s1 + raw[i]) % 65521u;
            s2 = (s2 + s1) % 65521u;
        }
        uint adler = (s2 << 16) | s1;
        byte[] idat;
        using (var ms = new MemoryStream())
        {
            ms.WriteByte(0x78);
            ms.WriteByte(0xDA);
            using (var deflate = new DeflateStream(ms, CompressionLevel.Optimal, true))
                deflate.Write(raw, 0, raw.Length);
            WriteBigEndian(ms, adler);
            idat = ms.ToArray();
        }

        using (var output = new MemoryStream())
        {
            output.Write(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }, 0, 8);
            var ihdr = new byte[13];
            ihdr[0] = (byte)(width >> 24); ihdr[1] = (byte)(width >> 16); ihdr[2] = (byte)(width >> 8); ihdr[3] = (byte)width;
            ihdr[4] = (byte)(height >> 24); ihdr[5] = (byte)(height >> 16); ihdr[6] = (byte)(height >> 8); ihdr[7] = (byte)height;
            ihdr[8] = 8;
            ihdr[9] = 6;
            WriteChunk(output, "IHDR", ihdr);
            WriteChunk(output, "IDAT", idat);
            WriteChunk(output, "IEND", new byte[0]);
            return output.ToArray();
        }
    }

    public static void SaveWithinStoreLimit(Bitmap bitmap, string path)
    {
        int width = bitmap.Width, height = bitmap.Height;
        var data = bitmap.LockBits(new Rectangle(0, 0, width, height), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        var bgra = new byte[width * height * 4];
        try
        {
            for (int y = 0; y < height; y++)
                Marshal.Copy(IntPtr.Add(data.Scan0, y * data.Stride), bgra, y * width * 4, width * 4);
        }
        finally { bitmap.UnlockBits(data); }

        byte[] encoded = null;
        for (int shift = 0; shift <= 3; shift++)
        {
            encoded = Encode(bgra, width, height, shift);
            if (encoded.Length < StoreMaxImageBytes) break;
        }
        if (encoded == null || encoded.Length >= StoreMaxImageBytes)
            throw new InvalidOperationException("Generated MSIX logo exceeds the 204800-byte Microsoft Store limit: " + path);
        File.WriteAllBytes(path, encoded);
    }
}
'@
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
        [ArcwardenMsixPngEncoder]::SaveWithinStoreLimit($bitmap, $path)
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
