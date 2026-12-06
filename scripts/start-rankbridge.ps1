$ErrorActionPreference = "Stop"

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.11+ is required. Install Python and reopen PowerShell."
}

try {
    python -c "import fastapi, uvicorn, rankbridge" 2>$null
} catch {
    throw "RankBridge is not installed in this Python environment. Run: python -m pip install -e ."
}
if ($LASTEXITCODE -ne 0) {
    throw "RankBridge is not installed in this Python environment. Run: python -m pip install -e ."
}

$dataDirectory = Join-Path $env:LOCALAPPDATA "RankBridgeAI"
New-Item -ItemType Directory -Force -Path $dataDirectory | Out-Null
$env:RANKBRIDGE_DATABASE_PATH = Join-Path $dataDirectory "rankbridge.sqlite3"

if (-not $env:RANKBRIDGE_API_KEY -or $env:RANKBRIDGE_API_KEY.Length -lt 24) {
    $env:RANKBRIDGE_API_KEY = (& python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Could not generate an API key."
    }
    Write-Host ""
    Write-Host "Your temporary RankBridge API key (copy it into the dashboard):" -ForegroundColor Yellow
    Write-Host $env:RANKBRIDGE_API_KEY -ForegroundColor Cyan
    Write-Host "This key is held in this PowerShell session only. A new key is generated next time unless you set RANKBRIDGE_API_KEY yourself."
    Write-Host ""
}

Write-Host "RankBridge dashboard: http://127.0.0.1:8000/dashboard" -ForegroundColor Green
Write-Host "Database: $env:RANKBRIDGE_DATABASE_PATH"
Write-Host "Press Ctrl+C to stop the local server."
python -m uvicorn rankbridge.api:app --host 127.0.0.1 --port 8000
