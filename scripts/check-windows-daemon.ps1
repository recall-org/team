$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP ("Team test & " + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $root
$env:RECALL_TEAM_CONFIG_DIR = $root
$env:RECALL_BIN = Join-Path $root 'recall.exe'
$client = Join-Path $root 'recall-team.exe'
Copy-Item target/debug/recall-team.exe $client
$fixture = Join-Path $root 'fixture.rs'
@'
fn main() {
    if std::env::args().nth(1).as_deref() == Some("session") {
        println!(r#"{{"protocol_version":2,"retraction_version":1,"index_id":"test","records":[],"has_more":false,"reset":false}}"#);
        return;
    }
    let path = std::path::PathBuf::from(std::env::var_os("RECALL_TEAM_CONFIG_DIR").unwrap());
    if std::env::args().nth(2).as_deref() == Some("wait") {
        if std::env::args().any(|arg| arg == "--after") {
            std::fs::write(path.join("waiting"), std::process::id().to_string()).unwrap();
            std::fs::rename(path.join("waiting"), path.join("wait-child")).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(30));
        } else {
            println!(r#"{{"wait_version":1,"status":"initial","changed":[],"watermark":"first"}}"#);
        }
    } else if std::env::args().nth(1).as_deref() == Some("sync") {
        std::fs::write(path.join("starting"), std::process::id().to_string()).unwrap();
        std::fs::rename(path.join("starting"), path.join("child")).unwrap();
        while path.join("hold").exists() {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    } else {
        println!(r#"{{"record_type":"scope","protocol_version":2,"changes_version":2,"index_id":"test","stream_id":"63c4f00185b7063e84c4fd1866fc913cbc4675c2ae35599132e5df29ba114f80","after":"0","sources":null,"remote":"github.com/acme/repo","include":"metadata,messages,events-hot","filter_event_files_to_project":true}}"#);
        println!(r#"{{"record_type":"cursor","count":0,"cursor":"63c4f00185b7063e84c4fd1866fc913cbc4675c2ae35599132e5df29ba114f80.0"}}"#);
    }
}
'@ | Set-Content -LiteralPath $fixture
rustc $fixture -o $env:RECALL_BIN
if ($LASTEXITCODE) { throw 'Fixture build failed' }
$hold = Join-Path $root 'hold'
$child = Join-Path $root 'child'
Set-Content -LiteralPath $hold -Value 'hold'
Set-Content -LiteralPath (Join-Path $root 'team.token') -Value ([guid]::NewGuid())
@{
    server_url = 'http://127.0.0.1:9'
    user_id = 'fixture'
    email = 'fixture@example.test'
    tenant_name = 'fixture'
    enabled_projects = @{ repo = @{ project_id = 'test'; canonical_remote = 'github.com/acme/repo' } }
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'team.json')

function Wait-Until($condition, $seconds = 15) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(& $condition)) {
        if ($timer.Elapsed.TotalSeconds -gt $seconds) {
            $status = & $client daemon status
            $status | Out-Host
            if ($status[0] -match 'unit=(Recall-Team-[\w-]+)') {
                $task = Get-ScheduledTask -TaskName $Matches[1]
                $task | Get-ScheduledTaskInfo | Format-List LastRunTime,LastTaskResult | Out-Host
                $task.Actions.Arguments -replace '--scheduled .*','' | Out-Host
            }
            throw "Timeout: $condition"
        }
        Start-Sleep -Milliseconds 250
    }
}
function Get-TeamProcesses {
    Get-Process -Name recall-team -ErrorAction SilentlyContinue | Where-Object Path -eq $client
}
function Get-Worker {
    $workers = @(Get-CimInstance Win32_Process -Filter "Name='recall-team.exe'" |
        Where-Object { $_.ExecutablePath -eq $client -and $_.CommandLine -notmatch '--supervise' })
    if ($workers.Count -ne 1) { throw "Expected one sync process, found $($workers.Count)" }
    return $workers[0].ProcessId
}
function Get-Core {
    $process = Get-Process -Id (Get-Content -LiteralPath $child)
    if ($process.Path -ne $env:RECALL_BIN) { throw 'Wrong Core path' }
    return $process.Id
}
function Assert-Status($expected) {
    $status = & $client daemon status
    $status | Out-Host
    if ($LASTEXITCODE -or ($status -join ' ') -notmatch $expected) { throw "Expected $expected" }
}
$cleaned = $false
try {
    Assert-Status 'running=false installed=false enabled=false'
    & $client daemon install --interval-secs 15
    if ($LASTEXITCODE) { throw 'Installation failed' }
    Wait-Until { Test-Path -LiteralPath $child }
    Assert-Status 'running=true installed=true enabled=true .*last_synced_at_ms=never'
    $worker = Get-Worker
    $core = Get-Core
    "Worker $client PID $worker, child $env:RECALL_BIN PID $core"
    & $client daemon run --once
    if (!$LASTEXITCODE) { throw 'The second daemon started' }
    Remove-Item -LiteralPath $child
    "Stopping worker PID $worker during sync with child PID $core"
    $restart = [Diagnostics.Stopwatch]::StartNew()
    Stop-Process -Id $worker -Force
    Wait-Until { !(Get-Process -Id $worker -ErrorAction SilentlyContinue) }
    Wait-Until { !(Get-Process -Id $core -ErrorAction SilentlyContinue) }
    Assert-Status 'running=false installed=true enabled=true'
    Wait-Until { Test-Path -LiteralPath $child } 100
    if ($restart.Elapsed.TotalSeconds -lt 59) { throw 'Worker restarted too soon' }
    $worker = Get-Worker
    $core = Get-Core
    "Restarted worker PID $worker, child PID $core"
    Assert-Status 'running=true installed=true enabled=true'
    Remove-Item -LiteralPath $hold
    Wait-Until { !(Get-Process -Id $core -ErrorAction SilentlyContinue) }
    Wait-Until { (Get-Content -Raw (Join-Path $root 'team.json') | ConvertFrom-Json).enabled_projects.repo.last_synced_at_ms -gt 0 }
    $delay = [Diagnostics.Stopwatch]::StartNew()
    $waitChild = Join-Path $root 'wait-child'
    Wait-Until { Test-Path -LiteralPath $waitChild }
    $firstWait = Get-Content -LiteralPath $waitChild
    Remove-Item -LiteralPath $waitChild
    Remove-Item -LiteralPath $child
    Assert-Status 'last_synced_at_ms=\d+'
    Wait-Until { Test-Path -LiteralPath $child } 25
    if ($delay.Elapsed.TotalSeconds -lt 14 -or $worker -ne (Get-Worker)) { throw 'Wrong interval or worker' }
    "Next pass after $($delay.Elapsed.TotalSeconds) seconds, child PID $(Get-Content -LiteralPath $child)"
    if (Get-Process -Id $firstWait -ErrorAction SilentlyContinue) { throw 'Wait survived the scan deadline' }
    Wait-Until { Test-Path -LiteralPath $waitChild }
    $waiting = Get-Process -Id (Get-Content -LiteralPath $waitChild)
    if ($waiting.Path -ne $env:RECALL_BIN) { throw 'Wrong wait executable' }
    "Stopping worker PID $worker during export wait with child PID $($waiting.Id)"
    & $client daemon uninstall
    if ($LASTEXITCODE -or (Get-TeamProcesses)) { throw 'The task did not stop' }
    Assert-Status 'running=false installed=false enabled=false'
    Wait-Until { !(Get-Process -Id $waiting.Id -ErrorAction SilentlyContinue) } 5
    $cleaned = $true
    $removed = & $client daemon uninstall
    if ($LASTEXITCODE -or $removed -ne 'removed=false') { throw 'Repeated uninstall failed' }
    $removed
    & $client daemon run --once
    if ($LASTEXITCODE) { throw 'Lock recovery failed' }
} finally {
    Remove-Item -LiteralPath $hold -ErrorAction SilentlyContinue
    if (!$cleaned) {
        & $client daemon uninstall
        if ($LASTEXITCODE) { Write-Warning 'Cleanup failed' }
    }
    Remove-Item -LiteralPath $root -Force -Recurse
}
