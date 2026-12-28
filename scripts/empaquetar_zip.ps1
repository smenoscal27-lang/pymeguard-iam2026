# ==============================================================================
# PymeGuard IAM - Empaquetado limpio para entrega (.zip)
# ==============================================================================
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression.FileSystem

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$DistDir = Join-Path $RootDir "dist"
$ZipPath = Join-Path $DistDir "PymeGuard-IAM-Entrega.zip"
$StageDir = Join-Path $env:TEMP ("pymeguard_stage_" + [guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

try {
    $itemsToCopy = @("backend", "frontend", "docs", "scripts", "README.md", ".gitignore")
    foreach ($item in $itemsToCopy) {
        $src = Join-Path $RootDir $item
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination (Join-Path $StageDir $item) -Recurse -Force
        }
    }

    # Eliminar carpetas y archivos sensibles o temporales excluidos obligatoriamente
    $excludedDirNames = @(".venv", "venv", "__pycache__", ".pytest_cache", "certs", "dist")
    Get-ChildItem -Path $StageDir -Directory -Recurse -Force | Where-Object {
        $excludedDirNames -contains $_.Name
    } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Get-ChildItem -Path $StageDir -File -Recurse -Force | Where-Object {
        $_.Name -eq ".env" -or
        $_.Name -like "*.db-wal" -or
        $_.Name -like "*.db-shm" -or
        $_.Name -like "test_*.db" -or
        $_.Extension -eq ".pyc"
    } | Remove-Item -Force -ErrorAction SilentlyContinue

    if (Test-Path $ZipPath) {
        Remove-Item -Path $ZipPath -Force
    }

    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $StageDir,
        $ZipPath,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false
    )

    $zipInfo = Get-Item $ZipPath
    $sizeKB = [math]::Round($zipInfo.Length / 1KB, 2)
    Write-Host "Paquete generado exitosamente: $($zipInfo.FullName) ($sizeKB KB)" -ForegroundColor Green
} finally {
    if (Test-Path $StageDir) {
        Remove-Item -Path $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
