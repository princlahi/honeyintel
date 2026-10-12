# One-command local demo (Windows PowerShell): creates .venv, installs honeyintel and
# starts sensors on 127.0.0.1 + the analysis loop + the dashboard.
# Nothing is exposed beyond this machine. Ctrl+C stops everything.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$python = if ($env:PYTHON) { $env:PYTHON } else { "python" }
& $python -c "import sys; sys.exit(sys.version_info < (3, 12))"
if ($LASTEXITCODE -ne 0) { throw "Python 3.12+ required" }

if (-not (Test-Path ".venv\Scripts\honeyintel.exe")) {
    & $python -m venv .venv
    & .\.venv\Scripts\python.exe -m pip install --quiet --upgrade pip
    & .\.venv\Scripts\python.exe -m pip install --quiet -e ".[all]"
}

Write-Host "Try it from another terminal while the demo runs:"
Write-Host "  ssh -o StrictHostKeyChecking=no -p 2222 root@127.0.0.1"
Write-Host "  curl.exe http://127.0.0.1:8080/   and   curl.exe http://127.0.0.1:8080/.env"
Write-Host "  telnet 127.0.0.1 2323   (enable the Windows Telnet client feature first)"
& .\.venv\Scripts\honeyintel.exe demo @args
