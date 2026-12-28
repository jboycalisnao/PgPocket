param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$')]
    [string]$Version
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# 1. pgpocket/Cargo.toml
$cargoPath = Join-Path $root 'pgpocket\Cargo.toml'
$cargo = Get-Content $cargoPath -Raw
$cargo = [regex]::Replace($cargo, '(?m)^version\s*=\s*"[^"]+"', "version = `"$Version`"", 1)
Set-Content -Path $cargoPath -Value $cargo -NoNewline

# 2. pgpocket-js/package.json
$pkgPath = Join-Path $root 'pgpocket-js\package.json'
$pkg = Get-Content $pkgPath -Raw
$pkg = [regex]::Replace($pkg, '(?m)^(\s*"version"\s*:\s*)"[^"]+"', "`${1}`"$Version`"", 1)
Set-Content -Path $pkgPath -Value $pkg -NoNewline

# 3. pgpocket/homepage/*.html
foreach ($page in @('index.html', 'docs.html', 'branding.html')) {
    $htmlPath = Join-Path $root "pgpocket\homepage\$page"
    if (Test-Path $htmlPath) {
        $html = Get-Content $htmlPath -Raw
        $html = [regex]::Replace($html, '<span class="brand-version">v[^<]+</span>', "<span class=`"brand-version`">v$Version</span>")
        Set-Content -Path $htmlPath -Value $html -NoNewline
    }
}

Write-Output "Unified version updated to v$Version across Cargo.toml, pgpocket-js/package.json, and homepage/*.html."
