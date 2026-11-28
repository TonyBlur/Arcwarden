param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $Destination
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$destinationPath = [IO.Path]::GetFullPath($Destination)
$resourceName = [IO.Path]::GetFileName($destinationPath)
$archive = [IO.Compression.ZipFile]::OpenRead($Package)
try {
    $resource = $archive.GetEntry($resourceName)
    if ($null -eq $resource) { throw "The Windows App SDK runtime package does not contain $resourceName." }
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destinationPath)) | Out-Null
    [IO.Compression.ZipFileExtensions]::ExtractToFile($resource, $destinationPath, $true)
} finally {
    $archive.Dispose()
}
