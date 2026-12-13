# CyberSentry launcher: always runs with the project's own venv
# (CyberSentry\.venv), whatever Python VS Code or PATH would pick.
#
#   .\run_cybersentry.ps1              # all-in-one app (CyberSentry_single.py)
#   .\run_cybersentry.ps1 login        # login.py -> dashboard.py
#   .\run_cybersentry.ps1 dashboard    # dashboard.py (built-in login)
#   .\run_cybersentry.ps1 api          # FastAPI service on http://127.0.0.1:8000/docs
#   .\run_cybersentry.ps1 evaluate <labelled.csv>   # offline TON_IoT evaluation
#   .\run_cybersentry.ps1 demo [<csv>] # labelled TON_IoT replay window (presentation demo)
#   .\run_cybersentry.ps1 replay-check [<csv>]  # same replay, headless, prints its metrics
#   .\run_cybersentry.ps1 tests        # regression tests
#   .\run_cybersentry.ps1 set-password # recovery: set an Administrator's password (salted hash in System Code\config\accounts.json)
param(
    [ValidateSet("single", "login", "dashboard", "api", "evaluate", "demo", "replay-check", "tests", "set-password")]
    [string]$App = "single",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$Python = Join-Path $Root ".venv\Scripts\python.exe"
$SystemCode = Join-Path $Root "System Code"

if (-not (Test-Path $Python)) {
    Write-Error "Project venv not found at $Python. See CYBERSENTRY_FIX_LOG.md (issue 7) to recreate it."
}

& $Python -c "import sys; print('[launcher] Python:', sys.executable)"

switch ($App) {
    "single"    { & $Python (Join-Path $SystemCode "frontend\CyberSentry_single.py") @Rest }
    "login"     { & $Python (Join-Path $SystemCode "frontend\login.py") @Rest }
    "dashboard" { & $Python (Join-Path $SystemCode "frontend\dashboard.py") @Rest }
    "api"       { & $Python -m uvicorn main:app --app-dir $Root @Rest }
    "evaluate"  { & $Python (Join-Path $SystemCode "backend\evaluate_ton_iot.py") @Rest }
    "demo"      { & $Python (Join-Path $SystemCode "frontend\replay_demo.py") @Rest }
    "replay-check" { & $Python (Join-Path $SystemCode "backend\replay_source.py") @Rest }
    "tests"     { & $Python -m unittest discover -s (Join-Path $SystemCode "tests") -v }
    "set-password" { & $Python (Join-Path $SystemCode "backend\account_store.py") set-password }
}
exit $LASTEXITCODE
