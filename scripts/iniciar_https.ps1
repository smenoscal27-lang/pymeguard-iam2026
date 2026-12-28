# ==============================================================================
# PymeGuard IAM - Iniciar Backend con HTTPS/TLS local
# ==============================================================================
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$BackendDir = Join-Path $RootDir "backend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"
$CertFile = Join-Path $RootDir "certs\localhost.pem"
$KeyFile = Join-Path $RootDir "certs\localhost-key.pem"

if (-not (Test-Path $VenvPython)) {
    Write-Error "No se encontró el entorno virtual en $VenvPython. Crea .venv e instala backend\requirements.txt."
    exit 1
}

if (-not (Test-Path $CertFile) -or -not (Test-Path $KeyFile)) {
    Write-Host "Certificados no encontrados. Generando certificados TLS locales..." -ForegroundColor Yellow
    & $VenvPython (Join-Path $ScriptDir "generar_cert_tls.py")
}

Write-Host "Iniciando PymeGuard IAM en https://127.0.0.1:8000 ..." -ForegroundColor Cyan
Write-Host "Recuerda cambiar API_BASE_URL a 'https://127.0.0.1:8000' en frontend/js/config.js" -ForegroundColor DarkYellow

Set-Location $BackendDir
& $VenvPython -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --ssl-keyfile $KeyFile --ssl-certfile $CertFile
