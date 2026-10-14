<#
.SYNOPSIS
Download new honeypot logs from a sensors-only server and analyse them on this PC.

.DESCRIPTION
Runs the server's log-export command over SSH (only files changed since the last
pull), unpacks them into data\vps\logs, then runs ingest, detect and a 7-day
report locally. Use -Dashboard to open the dashboard afterwards.

If data\vps\geoip holds DB-IP Lite databases, the current month's release is fetched
once at the start of each month (validated, then older months are removed). Skip that
with -NoGeoUpdate.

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
    [switch]$Full,
    [switch]$NoGeoUpdate
)
$ErrorActionPreference = "Stop"
# Also print the reason as plain output, so it lands in the log when this runs as a scheduled task.
trap { Write-Host "pull-logs failed: $_"; break }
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

function Update-DbIp {
    # Keep an existing DB-IP Lite setup current. Runs only when dbip-*-lite-*.mmdb files are
    # already in use (no surprise downloads) and MaxMind GeoLite2 is not; fetches the current
    # month once, checks it opens, swaps it in, then deletes older months. A release that is
    # not published yet is simply retried on the next pull.
    param([string]$GeoDir, [string]$Python)
    if (-not (Test-Path $GeoDir) -or (Test-Path (Join-Path $GeoDir "GeoLite2-City.mmdb"))) { return }
    $GeoDir = (Resolve-Path $GeoDir).Path   # .NET file APIs need absolute paths
    $month = [DateTime]::UtcNow.ToString("yyyy-MM")
    foreach ($kind in "city", "asn") {
        $current = @(Get-ChildItem $GeoDir -Filter "dbip-$kind-lite-*.mmdb" | Sort-Object Name)
        $name = "dbip-$kind-lite-$month.mmdb"
        $target = Join-Path $GeoDir $name
        if ($current.Count -eq 0 -or (Test-Path $target)) { continue }
        $gz = "$target.gz.partial"
        $tmp = "$target.partial"
        try {
            Invoke-Native "download" { curl.exe -sS -f --retry 3 --proto =https -o $gz "https://download.db-ip.com/free/$name.gz" }
            $in = [IO.File]::OpenRead($gz)
            try {
                $unzip = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
                $out = [IO.File]::Create($tmp)
                try { $unzip.CopyTo($out) } finally { $out.Dispose(); $unzip.Dispose() }
            } finally { $in.Dispose() }
            Invoke-Native "validate" { & $Python -I -c "import maxminddb, sys; maxminddb.open_database(sys.argv[1]).close()" $tmp }
            Move-Item -Force $tmp $target
            $current | Remove-Item
            Write-Host "GeoIP: updated to $name"
        } catch {
            Write-Host "GeoIP: $name not available yet ($_); keeping $($current[-1].Name)"
        } finally {
            Remove-Item -ErrorAction SilentlyContinue -LiteralPath $gz, $tmp
        }
    }
}

$hi = ".\.venv\Scripts\honeyintel.exe"
$py = ".\.venv\Scripts\python.exe"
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

if (-not $NoGeoUpdate) { Update-DbIp -GeoDir (Join-Path $DataDir "geoip") -Python $py }

Invoke-Native "ingest" { & $hi --data-dir $DataDir ingest }
Invoke-Native "detect" { & $hi --data-dir $DataDir detect }
Invoke-Native "report" { & $hi --data-dir $DataDir report --days 7 }
if ($Dashboard) { & $hi --data-dir $DataDir dashboard }
