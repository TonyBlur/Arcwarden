[CmdletBinding()]
param(
    [string]$Dotnet = 'D:\DevTools\dotnet\dotnet.exe',
    [string]$CacheRoot = 'D:\DevCache\Bytewarden',
    [switch]$Run
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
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
    $project = Join-Path $PSScriptRoot 'src/Bytewarden/Bytewarden.csproj'
    Push-Location -LiteralPath $PSScriptRoot
    try {
        $selectedSdk = & $Dotnet --version
        if ($LASTEXITCODE -ne 0 -or -not ([string]$selectedSdk).StartsWith('11.')) {
            throw 'Bytewarden requires the .NET 11 SDK selected by global.json. Install it or pass -Dotnet with the correct SDK host.'
        }
        & $Dotnet build $project -p:Platform=x64 --artifacts-path $artifacts
        if ($LASTEXITCODE -ne 0) { throw "Bytewarden build failed with exit code $LASTEXITCODE." }
        if ($Run) {
            & $Dotnet run --project $project -p:Platform=x64 --artifacts-path $artifacts --no-build
            if ($LASTEXITCODE -ne 0) { throw "Bytewarden exited with code $LASTEXITCODE." }
        }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}
