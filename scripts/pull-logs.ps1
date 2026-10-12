<#
.SYNOPSIS
Download new honeypot logs from a sensors-only server and analyse them on this PC.

.DESCRIPTION
Runs the server's log-export command over SSH (only files changed since the last
pull), unpacks them into data\vps\logs, then runs ingest, detect and a 7-day
report locally. Use -Dashboard to open the dashboard afterwards.

Requires: an SSH host alias (default "honeypot" in ~/.ssh/config) with key login,
and deploy/scripts/setup-log-export.sh run once on the server.

.EXAMPLE
.\scripts\pull-logs.ps1
.\scripts\pull-logs.ps1 -Dashboard
.\scripts\pull-logs.ps1 -Server myvps -Full
#>
param(
    [string]$Server = "honeypot",
    [string]$DataDir = "data\vps",
    [switch]$Dashboard,
    [switch]$Full
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function Invoke-Native {
    # Windows PowerShell 5.1 turns a native program's stderr into terminating errors when
    # output is redirected (log files, scheduled tasks). honeyintel logs to stderr by design,
    # so judge success by exit code and print stderr lines as plain text.
    param([string]$What, [scriptblock]$Command)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $Command 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

$hi = ".\.venv\Scripts\honeyintel.exe"
if (-not (Test-Path $hi)) { throw "honeyintel is not installed here yet - run .\scripts\demo.ps1 once (or pip install -e "".[all]"")" }
if ($Server -notmatch '^[A-Za-z0-9._@-]+$') { throw "invalid -Server value: $Server" }

$logs = Join-Path $DataDir "logs"
New-Item -ItemType Directory -Force $logs | Out-Null
$marker = Join-Path $DataDir ".last-pull"
$since = 0
if (-not $Full -and (Test-Path $marker)) { $since = [int64]((Get-Content $marker -Raw).Trim()) }
$started = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$archive = Join-Path $DataDir "pull.tar.gz"

Write-Host "Downloading logs changed since $(if ($since) { [DateTimeOffset]::FromUnixTimeSeconds($since).ToString('u') } else { 'the beginning' }) from $Server ..."
# cmd /c keeps the archive byte-exact: Windows PowerShell 5.1 re-encodes redirected native output.
try {
    Invoke-Native "download" { cmd /c "ssh -o BatchMode=yes $Server sudo /usr/local/sbin/honeyintel-export-logs $since > `"$archive`"" }
} catch {
    throw "$_. Check that 'ssh $Server' works without a password and that setup-log-export.sh was run on the server."
}
$size = (Get-Item $archive).Length
# Windows ships bsdtar in System32; prefer it over any GNU tar on PATH (which misreads "C:" paths).
$tar = Join-Path $env:SystemRoot "System32\tar.exe"
if (-not (Test-Path $tar)) { $tar = "tar" }
Invoke-Native "unpack" { & $tar -xzf $archive -C $logs }
Remove-Item $archive
# 15 minutes of overlap absorbs clock skew between this PC and the server; re-reading is harmless.
Set-Content -Path $marker -Value ($started - 900) -Encoding ascii
Write-Host ("Downloaded {0:N0} KB" -f ($size / 1KB))

Invoke-Native "ingest" { & $hi --data-dir $DataDir ingest }
Invoke-Native "detect" { & $hi --data-dir $DataDir detect }
Invoke-Native "report" { & $hi --data-dir $DataDir report --days 7 }
if ($Dashboard) { & $hi --data-dir $DataDir dashboard }
