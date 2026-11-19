[CmdletBinding()]
param(
    [string]$Dotnet,
    [string]$CacheRoot,
    [switch]$Run
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$localConfigPath = Join-Path $PSScriptRoot '.arcwarden-build.local.json'
if (!(Test-Path -LiteralPath $localConfigPath -PathType Leaf)) {
    $localConfigPath = Join-Path $PSScriptRoot '.bytewarden-build.local.json'
}
$localConfig = if (Test-Path -LiteralPath $localConfigPath -PathType Leaf) {
    Get-Content -LiteralPath $localConfigPath -Raw | ConvertFrom-Json
} else { $null }
if ([string]::IsNullOrWhiteSpace($Dotnet)) { $Dotnet = $localConfig.dotnet }
if ([string]::IsNullOrWhiteSpace($Dotnet)) {
    $Dotnet = (Get-Command dotnet -CommandType Application -ErrorAction Stop).Source
}
if ([string]::IsNullOrWhiteSpace($CacheRoot)) { $CacheRoot = $localConfig.cacheRoot }
if ([string]::IsNullOrWhiteSpace($CacheRoot)) {
    $CacheRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Arcwarden/Build'
}
if (-not [IO.Path]::IsPathRooted($CacheRoot)) { $CacheRoot = Join-Path $PSScriptRoot $CacheRoot }
$CacheRoot = [IO.Path]::GetFullPath($CacheRoot)
if (-not (Test-Path -LiteralPath $Dotnet -PathType Leaf)) {
    throw "The .NET SDK executable was not found at $Dotnet. Pass -Dotnet with its full path."
}

$paths = @{
    DOTNET_CLI_HOME = Join-Path $CacheRoot 'dotnet-cli'
    DOTNET_ROOT = Split-Path -Parent $Dotnet
    NUGET_PACKAGES = Join-Path $CacheRoot 'nuget-packages'
    NUGET_HTTP_CACHE_PATH = Join-Path $CacheRoot 'nuget-http'
    NUGET_PLUGINS_CACHE_PATH = Join-Path $CacheRoot 'nuget-plugins'
    TEMP = Join-Path $CacheRoot 'temp'
    TMP = Join-Path $CacheRoot 'temp'
    DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    DOTNET_NOLOGO = '1'
}
$previous = @{}
try {
    foreach ($name in $paths.Keys) {
        $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $paths[$name], 'Process')
    }
    [IO.Directory]::CreateDirectory($paths.TEMP) | Out-Null
    $artifacts = Join-Path $CacheRoot 'artifacts'
    $project = Join-Path $PSScriptRoot 'src/Arcwarden/Arcwarden.csproj'
    Push-Location -LiteralPath $PSScriptRoot
    try {
        $selectedSdk = & $Dotnet --version
        if ($LASTEXITCODE -ne 0 -or -not ([string]$selectedSdk).StartsWith('11.')) {
            throw 'Arcwarden requires the .NET 11 SDK selected by global.json. Install it or pass -Dotnet with the correct SDK host.'
        }
        # Reuse the selected system runtime when opening the built EXE directly,
        # including SDKs installed on a different drive. A junction adds no copy.
        $runtimeRoot = [IO.Path]::GetFullPath($paths.DOTNET_ROOT)
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $runtimeId = ([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($runtimeRoot.ToUpperInvariant())))).Replace('-', '').Substring(0, 12) }
        finally { $hasher.Dispose() }
        $runtimeLinks = Join-Path $artifacts 'dotnet'
        [IO.Directory]::CreateDirectory($runtimeLinks) | Out-Null
        $runtimeLink = Join-Path $runtimeLinks $runtimeId
        if (Test-Path -LiteralPath $runtimeLink) {
            $existingLink = Get-Item -LiteralPath $runtimeLink -Force
            $existingTarget = [string](@($existingLink.Target)[0])
            if ($existingLink.LinkType -ne 'Junction' -or [IO.Path]::GetFullPath($existingTarget) -ne $runtimeRoot) {
                throw 'The build runtime link is occupied by another file or directory. Choose a different cache root.'
            }
        } else {
            New-Item -ItemType Junction -Path $runtimeLink -Target $runtimeRoot | Out-Null
        }
        $hostRuntime = "-p:AppHostRelativeDotNet=../../../dotnet/$runtimeId"
        & $Dotnet build $project -p:Platform=x64 $hostRuntime --artifacts-path $artifacts
        if ($LASTEXITCODE -ne 0) { throw "Arcwarden build failed with exit code $LASTEXITCODE." }
        if ($Run) {
            & $Dotnet run --project $project -p:Platform=x64 $hostRuntime --artifacts-path $artifacts --no-build
            if ($LASTEXITCODE -ne 0) { throw "Arcwarden exited with code $LASTEXITCODE." }
        }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}
