[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PythonPath,
    [Parameter(Mandatory = $true)][string]$StudyStart,
    [ValidatePattern('^[A-Za-z0-9_.-]+$')][string]$CowrieHost = 'capstone',
    [ValidatePattern('^[A-Za-z0-9_.-]+$')][string]$WazuhHost = 'capstone-wazuh',
    [string]$ProjectDir = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = 'Stop'
$ProjectDir = (Resolve-Path -LiteralPath $ProjectDir).Path
$PythonPath = (Resolve-Path -LiteralPath $PythonPath).Path
$tracker = Join-Path $ProjectDir 'agent\q_agent.py'
$exporter = Join-Path $ProjectDir 'agent\wazuh_export.py'
$db = Join-Path $ProjectDir 'live.sqlite3'
$controls = Join-Path $ProjectDir 'controlled-sessions.csv'
$policy = Join-Path $ProjectDir 'live-policy.json'
$hosted = Join-Path $ProjectDir 'hosted-alerts.csv'
$authExclusions = Join-Path $ProjectDir 'wazuh-auth-exclude.txt'
$commandOptIn = Join-Path $ProjectDir 'wazuh-command-export.enabled'
$sensor = 'sg-cowrie-01'

if ($StudyStart -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$') {
    throw 'StudyStart must be an ISO timestamp with an offset, such as 2026-11-25T20:00:00+08:00.'
}
$startTime = [DateTimeOffset]::Parse($StudyStart)
foreach ($required in @($tracker, $exporter, $db, $controls)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Missing file: $required" }
}

$evidence = Join-Path $ProjectDir 'evidence'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$lockPath = Join-Path $evidence 'wazuh-sync.lock'
$guard = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
$transcribing = $false
$networkOptions = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3')

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE." }
}

try {
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
    $run = Join-Path $evidence "wazuh-sync-$stamp"
    New-Item -ItemType Directory -Path $run | Out-Null
    Start-Transcript -LiteralPath (Join-Path $run 'sync.log') | Out-Null
    $transcribing = $true

    Invoke-Checked ssh ($networkOptions + @($CowrieHost, 'sudo -n /usr/local/sbin/capstone-snapshot'))
    $archive = Join-Path $run 'cowrie-logs.tgz'
    Invoke-Checked scp ($networkOptions + @("${CowrieHost}:capstone-auto-logs.tgz", $archive))
    Invoke-Checked tar @('-xzf', $archive, '-C', $run)

    $cutoff = (Get-Content -LiteralPath (Join-Path $run 'cutoff-utc.txt') -Raw).Trim()
    if ([DateTimeOffset]::Parse($cutoff) -le $startTime) {
        throw 'The snapshot cutoff is earlier than the selected collection period.'
    }
    $logs = @(Get-ChildItem -LiteralPath $run -Filter 'cowrie.json*' -File)
    if ($logs.Count -eq 0) { throw 'Snapshot contained no Cowrie JSON logs.' }
    foreach ($log in $logs) {
        Invoke-Checked $PythonPath @($tracker, '--db', $db, 'ingest', $log.FullName, '--sensor', $sensor)
    }

    $batch = Join-Path $run 'capstone-batch.jsonl'
    $exportArgs = @(
        $exporter, '--db', $db, '--sensor', $sensor, '--since', $StudyStart, '--until', $cutoff,
        '--controlled-sessions', $controls, '--output', $batch
    )
    if (Test-Path -LiteralPath $policy -PathType Leaf) { $exportArgs += @('--policy', $policy) }
    if (Test-Path -LiteralPath $hosted -PathType Leaf) { $exportArgs += @('--hosted-alerts', $hosted) }
    if (Test-Path -LiteralPath $commandOptIn -PathType Leaf) {
        foreach ($log in $logs) { $exportArgs += @('--command-log', $log.FullName) }
    }
    if (Test-Path -LiteralPath $authExclusions -PathType Leaf) {
        foreach ($log in $logs) { $exportArgs += @('--auth-log', $log.FullName) }
        foreach ($address in (Get-Content -LiteralPath $authExclusions)) {
            $address = $address.Trim()
            if ($address -and -not $address.StartsWith('#')) {
                $exportArgs += @('--exclude-source', $address)
            }
        }
    }
    Invoke-Checked $PythonPath $exportArgs

    if ((Get-Item -LiteralPath $batch).Length -gt 0) {
        Invoke-Checked scp ($networkOptions + @($batch, "${WazuhHost}:capstone-auto-batch.jsonl"))
        Invoke-Checked ssh ($networkOptions + @(
            $WazuhHost, 'sudo -n /usr/local/sbin/capstone-wazuh-publish < "$HOME/capstone-auto-batch.jsonl"'
        ))
    } else {
        Write-Output 'No eligible capstone records in this collection period.'
    }
} finally {
    if ($transcribing) { Stop-Transcript | Out-Null }
    $guard.Dispose()
}
