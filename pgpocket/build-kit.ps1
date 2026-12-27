param(
    [string]$PgVersion = "19.0-2"
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$VendorDir = Join-Path $Root "vendor"
$RawZip = Join-Path $VendorDir "postgresql-$PgVersion-windows-x64-binaries.zip"
$ExtractDir = Join-Path $VendorDir "raw"
$MinimalDir = Join-Path $VendorDir "pgsql-min"
$BundledZip = Join-Path $VendorDir "pgsql.zip"
$DistDir = Join-Path $Root "dist"

New-Item -ItemType Directory -Force -Path $VendorDir, $DistDir | Out-Null

if (-not (Test-Path $RawZip)) {
    $Url = "https://get.enterprisedb.com/postgresql/postgresql-$PgVersion-windows-x64-binaries.zip"
    Write-Host "Downloading PostgreSQL $PgVersion binaries..."
    Invoke-WebRequest -Uri $Url -OutFile $RawZip
}

if (Test-Path $ExtractDir) { Remove-Item -Recurse -Force $ExtractDir }
if (Test-Path $MinimalDir) { Remove-Item -Recurse -Force $MinimalDir }
New-Item -ItemType Directory -Force -Path $ExtractDir, $MinimalDir | Out-Null

Write-Host "Extracting and stripping unused files for a lightweight kit..."
Expand-Archive -Path $RawZip -DestinationPath $ExtractDir -Force

$PgSrc = Join-Path $ExtractDir "pgsql"
$BinDst = Join-Path $MinimalDir "bin"
$LibDst = Join-Path $MinimalDir "lib"
$ShareDst = Join-Path $MinimalDir "share"
New-Item -ItemType Directory -Force -Path $BinDst, $LibDst, $ShareDst | Out-Null

# Keep only essential server and upgrade binaries and DLLs
$KeepExes = @("postgres.exe", "initdb.exe", "pg_ctl.exe", "createdb.exe", "pg_isready.exe", "pg_dump.exe", "pg_dumpall.exe", "psql.exe", "pg_upgrade.exe")
Get-ChildItem (Join-Path $PgSrc "bin") | Where-Object {
    $_.Extension -eq ".dll" -or ($KeepExes -contains $_.Name)
} | Copy-Item -Destination $BinDst -Force

# Keep core lib DLLs (skip static .lib/.a)
Get-ChildItem (Join-Path $PgSrc "lib") -Filter "*.dll" | Copy-Item -Destination $LibDst -Force

# Keep essential share files (skip heavy locales/man/doc)
Get-ChildItem (Join-Path $PgSrc "share") | Where-Object {
    $_.Name -notin @("locale", "man", "doc", "gtk-doc")
} | Copy-Item -Destination $ShareDst -Recurse -Force

# Stamp bundled PostgreSQL version (UTF-8 without BOM) for seamless runtime refresh & major-version upgrades
[System.IO.File]::WriteAllText((Join-Path $MinimalDir "PG_RUNTIME_VERSION"), $PgVersion, (New-Object System.Text.UTF8Encoding $false))

if (Test-Path $BundledZip) { Remove-Item -Force $BundledZip }
Compress-Archive -Path "$MinimalDir\*" -DestinationPath $BundledZip -CompressionLevel Optimal
$ZipSizeMB = [math]::Round((Get-Item $BundledZip).Length / 1MB, 2)
Write-Host "Created stripped Postgres runtime archive: $BundledZip ($ZipSizeMB MB)"

# Compile single self-contained pgpocket.exe with embedded Postgres
$env:PATH = ($env:PATH -split ';' | Where-Object { $_ -notmatch 'Dev-Cpp' }) -join ';'
Push-Location $Root
try {
    cargo build --release --features bundled-pg
    Copy-Item "target\release\pgpocket.exe" (Join-Path $DistDir "pgpocket.exe") -Force
    $ExeSizeMB = [math]::Round((Get-Item (Join-Path $DistDir "pgpocket.exe")).Length / 1MB, 2)
    Write-Host "Built single self-contained executable: dist\pgpocket.exe ($ExeSizeMB MB)"
} finally {
    Pop-Location
}
