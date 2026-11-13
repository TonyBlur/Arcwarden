[CmdletBinding()]
param(
    [string]$SourceDirectory,
    [switch]$RequireComplete,
    [string[]]$RequireCompleteLocale = @(),
    [switch]$RemoveEmptyNewCatalogs
)

$ErrorActionPreference = 'Stop'
if (-not $SourceDirectory) { $SourceDirectory = Join-Path $PSScriptRoot '../src/Bytewarden' }
$strings = Join-Path $SourceDirectory 'Strings'
$catalogs = @{}
$problems = [Collections.Generic.List[string]]::new()
$pattern = [regex]'(?<!\{)(?:\{\{)*\{((\d+)(?:,[+-]?\d+)?(?::[^{}]+)?)\}'

function Get-Placeholders([string]$Value) {
    @($pattern.Matches($Value) | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
}

foreach ($file in Get-ChildItem -LiteralPath $strings -Filter App.resw -File -Recurse) {
    $tag = $file.Directory.Name
    $xml = [Xml.XmlDocument]::new()
    $xml.PreserveWhitespace = $true
    $reader = [Xml.XmlReader]::Create($file.FullName)
    try { $xml.Load($reader) }
    finally { $reader.Dispose() }
    if ($xml.DocumentElement.Name -ne 'root') {
        $problems.Add("Expected a root element for '$tag'.")
        continue
    }
    if ($RemoveEmptyNewCatalogs -and $xml.SelectNodes('/root/data').Count -eq 0) {
        $tracked = git ls-files -- $file.FullName
        if ($LASTEXITCODE -ne 0) { throw "Could not check whether '$($file.FullName)' is tracked." }
        if (-not $tracked) {
            Write-Output "Skipping empty Crowdin export for '$tag'."
            Remove-Item -LiteralPath $file.FullName
            continue
        }
    }
    try { $culture = [Globalization.CultureInfo]::GetCultureInfo($tag) }
    catch [Globalization.CultureNotFoundException] {
        $problems.Add("Unknown culture directory '$tag'.")
        continue
    }
    if ($tag -cne $culture.Name -or $file.Directory.Parent.FullName -ne (Resolve-Path -LiteralPath $strings).Path) {
        $problems.Add("Use a canonical locale directly under Strings for '$tag'.")
        continue
    }
    $entries = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach ($node in $xml.SelectNodes('/root/data')) {
        $key = $node.GetAttribute('name')
        $value = $node.SelectSingleNode('value')
        if ($key -cnotmatch '^[A-Za-z][A-Za-z0-9]*(\.[A-Za-z][A-Za-z0-9]*)+$') {
            $problems.Add("Invalid key '$key' in '$tag'.")
        } elseif ($entries.ContainsKey($key)) {
            $problems.Add("Duplicate key '$key' in '$tag'.")
        } elseif ($null -eq $value -or [string]::IsNullOrWhiteSpace($value.InnerText)) {
            $problems.Add("Empty translation for '$key' in '$tag'. Omit untranslated entries to use the fallback.")
        } else {
            $entries.Add($key, $value.InnerText)
        }
    }
    $catalogs.Add($tag, $entries)
}

if (-not $catalogs.ContainsKey('en-US')) { throw 'The English source catalog is missing.' }
$source = $catalogs['en-US']
foreach ($requiredLocale in $RequireCompleteLocale) {
    if (-not $catalogs.ContainsKey($requiredLocale)) {
        $problems.Add("Required catalog '$requiredLocale' is missing.")
    }
}
foreach ($locale in $catalogs.Keys | Sort-Object) {
    $catalog = $catalogs[$locale]
    foreach ($key in $catalog.Keys) {
        if (-not $source.ContainsKey($key)) {
            $problems.Add("Unknown key '$key' in '$locale'.")
            continue
        }
        $expected = (Get-Placeholders $source[$key]) -join '|'
        $actual = (Get-Placeholders $catalog[$key]) -join '|'
        if ($actual -cne $expected) {
            $problems.Add("Placeholders differ for '$key' in '$locale'. Expected [$expected], found [$actual].")
        }

        if ($expected.Length -gt 0 -or $catalog[$key] -match '[{}]') {
            $argumentCount = 0
            foreach ($match in $pattern.Matches($source[$key])) {
                $argumentCount = [Math]::Max($argumentCount, 1 + [int]$match.Groups[2].Value)
            }
            try { [void][string]::Format($catalog[$key], [object[]]::new($argumentCount)) }
            catch [FormatException] { $problems.Add("Invalid format for '$key' in '$locale'.") }
        }
    }
    $missing = $source.Count - $catalog.Count
    if (($RequireComplete -or $locale -in $RequireCompleteLocale) -and $missing -gt 0) {
        $problems.Add("'$locale' is missing $missing translations.")
    }
    Write-Output "$locale $($catalog.Count)/$($source.Count)"
}

foreach ($file in Get-ChildItem -LiteralPath $SourceDirectory -Filter '*.cs' -File) {
    $text = [IO.File]::ReadAllText($file.FullName)
    foreach ($call in [regex]::Matches($text, '\b(?:t|text)\.(?:Get|Format)\("([A-Za-z0-9.]+)"')) {
        $key = $call.Groups[1].Value
        if (-not $source.ContainsKey($key)) {
            $problems.Add("Missing source key '$key' used by $($file.Name).")
        }
    }
    if ($text -match '\.(Choose)\(') { $problems.Add("Inline language selection in $($file.Name).") }
}

if ($problems.Count -gt 0) { throw ($problems -join [Environment]::NewLine) }
