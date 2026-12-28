# ==============================================================================
# PymeGuard IAM - Arranque Rápido Completo (Backend + Frontend + Navegador)
# ==============================================================================
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$BackendDir = Join-Path $RootDir "backend"
$FrontendDir = Join-Path $RootDir "frontend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"
$EnvFile = Join-Path $BackendDir ".env"
$EnvExample = Join-Path $BackendDir ".env.example"
$DbFile = Join-Path $BackendDir "pymeguard.db"

if (-not (Test-Path $VenvPython)) {
    Write-Error "No se encontró $VenvPython. Ejecuta primero: cd backend; python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt"
    exit 1
}

if (-not (Test-Path $EnvFile)) {
    Write-Host "Creando backend\.env desde .env.example con secreto JWT aleatorio..." -ForegroundColor Yellow
    $secret = & $VenvPython -c "import secrets; print(secrets.token_urlsafe(64))"
    $envContent = (Get-Content $EnvExample -Raw) -replace 'REEMPLAZAR_CON_SECRETO_ALEATORIO_DE_AL_MENOS_64_CARACTERES_EN_PRODUCCION', $secret
    Set-Content -Path $EnvFile -Value $envContent -Encoding UTF8
}

if (-not (Test-Path $DbFile)) {
    Write-Host "Base de datos no encontrada. Ejecutando seed.py..." -ForegroundColor Yellow
    Push-Location $BackendDir
    try {
        & $VenvPython seed.py
    } finally {
        Pop-Location
    }
}

Write-Host "Abriendo terminal de Backend (http://127.0.0.1:8000)..." -ForegroundColor Cyan
$backendCmd = "Set-Location '$BackendDir'; & '$VenvPython' -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $backendCmd

Write-Host "Abriendo terminal de Frontend (http://127.0.0.1:5500)..." -ForegroundColor Cyan
$frontendCmd = "Set-Location '$FrontendDir'; & '$VenvPython' -m http.server 5500 --bind 127.0.0.1"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $frontendCmd

Start-Sleep -Seconds 2
$portalUrl = "http://127.0.0.1:5500/index.html"
Write-Host "Abriendo navegador en $portalUrl ..." -ForegroundColor Green
Start-Process $portalUrl
