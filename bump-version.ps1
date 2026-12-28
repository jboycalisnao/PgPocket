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

# 3. pgpocket/homepage/*.html and pgpocket/homepage/docs/*.html
$htmlFiles = @(Get-ChildItem (Join-Path $root 'pgpocket\homepage\*.html') -ErrorAction SilentlyContinue) + @(Get-ChildItem (Join-Path $root 'pgpocket\homepage\docs\*.html') -ErrorAction SilentlyContinue)
foreach ($f in $htmlFiles) {
    $html = Get-Content $f.FullName -Raw
    $updated = [regex]::Replace($html, '<span class="brand-version">v[^<]+</span>', "<span class=`"brand-version`">v$Version</span>")
    if ($updated -ne $html) {
        Set-Content -Path $f.FullName -Value $updated -NoNewline
    }
}

# 4. pgpocket/src/admin_ui.html fallback version
$adminUiPath = Join-Path $root 'pgpocket\src\admin_ui.html'
if (Test-Path $adminUiPath) {
    $ui = Get-Content $adminUiPath -Raw
    $ui = [regex]::Replace($ui, "version:\s*'[^']+'", "version: '$Version'", 1)
    $ui = [regex]::Replace($ui, "state\.version \|\| '[^']+'", "state.version || '$Version'")
    Set-Content -Path $adminUiPath -Value $ui -NoNewline
}

Write-Output "Unified version updated to v$Version across Cargo.toml, pgpocket-js/package.json, homepage/*.html, homepage/docs/*.html, and admin_ui.html."
