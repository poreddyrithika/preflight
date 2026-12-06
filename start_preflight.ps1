<#
.SYNOPSIS
    Starts the local Preflight demo dashboard and mock payment API on port 8000.
#>

$ErrorActionPreference = "Stop"

# 1. Change working directory to the Preflight project root
$ProjectRoot = if ($PSScriptRoot) { $PSScriptRoot } else { "C:\Users\pored\OneDrive\Desktop\preflight\preflight" }
Set-Location -Path $ProjectRoot

# 2. Check if port 8000 is already occupied before starting a new server
$portInUse = $false
try {
    $listening = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue
    if ($listening) {
        $portInUse = $true
    }
} catch {
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect("127.0.0.1", 8000)
        $portInUse = $true
    } catch {
        $portInUse = $false
    } finally {
        if ($client) { $client.Dispose() }
    }
}

if ($portInUse) {
    Write-Host "Port 8000 is already in use. Preflight (or another service) appears to be running." -ForegroundColor Yellow
    Write-Host "Open http://127.0.0.1:8000/ in your browser, or stop the existing process on port 8000 before retrying." -ForegroundColor Yellow
    exit 1
}

# 3. Activate the project virtual environment
$ActivateScript = ".\.venv\Scripts\Activate.ps1"
if (-not (Test-Path -Path $ActivateScript)) {
    Write-Error "Virtual environment activation script not found at $ActivateScript"
    exit 1
}
. $ActivateScript

# 4. Ensure the local demo_run directory exists for runtime ledger, state, and audit logs
if (-not (Test-Path -Path "demo_run")) {
    New-Item -ItemType Directory -Path "demo_run" -Force | Out-Null
}

# 5. Configure local sandbox/mock environment variables (no paid OpenAI calls or real banking)
$env:PREFLIGHT_BACKEND = "mock"
$env:PREFLIGHT_LEDGER_PATH = "demo_run\ledger.json"
$env:PREFLIGHT_STATE_PATH = "demo_run\gateway_state.json"
$env:PREFLIGHT_AUDIT_PATH = "demo_run\audit.jsonl"
$env:PREFLIGHT_SECRET = "demo-preflight-secret"
$env:RECEIPT_SECRET = "demo-receipt-secret"

# 6. Start the FastAPI dashboard and mock payment API
Write-Host "Starting Preflight demo dashboard at http://127.0.0.1:8000/ ..." -ForegroundColor Cyan
Write-Host "Press Ctrl+C in this window to stop the server." -ForegroundColor Gray
uvicorn mock_api:app --port 8000
