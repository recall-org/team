$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$name = "Recall-Team-$sid-$env:TEAM_TASK_KEY"
$active = Join-Path $env:TEAM_DIRECTORY 'team-daemon.active'
$ready = Join-Path $env:TEAM_DIRECTORY 'team-daemon.ready'
$operation = $env:TEAM_OPERATION
$source = 'io.recall.team.daemon'
$task = $null
try {
    $task = $folder.GetTask($name)
} catch {
    if ($_.Exception.GetBaseException().HResult -ne -2147024894) { throw }
}
if ($task -and $task.Definition.RegistrationInfo.Source -ne $source) {
    throw "Another application owns task $name."
}
if ($operation -eq 'legacy') {
    if ($task) {
        if ($task.Definition.Actions.Item(1).Arguments -notmatch '--interval-secs (\d+) --scheduled [a-f0-9]+:([a-f0-9]+)$') {
            throw "Cannot read the sync interval from $name."
        }
        "$($Matches[1]) $($Matches[2])"
    }
    return
}
if ($operation -eq 'status') {
    $installed = [bool]$task
    $enabled = $installed -and $task.Enabled -and $task.Definition.Triggers.Item(1).Enabled
    "installed=$($installed.ToString().ToLowerInvariant()) enabled=$($enabled.ToString().ToLowerInvariant()) unit=$name"
    return
}
if ($operation -ne 'uninstall') {
    if ($env:TEAM_BINARY.Contains('%')) { throw 'Task Scheduler expands percent signs in the executable path.' }
    $generation = [Guid]::NewGuid().ToString('N')
    $definition = $scheduler.NewTask(0)
    $definition.RegistrationInfo.Source = $source
    $definition.Principal.UserId = $sid
    $definition.Principal.LogonType = 3
    $definition.Principal.RunLevel = 0
    $trigger = $definition.Triggers.Create(9)
    $trigger.UserId = $sid
    $settings = $definition.Settings
    $settings.MultipleInstances = 2
    $settings.DisallowStartIfOnBatteries = $false
    $settings.StopIfGoingOnBatteries = $false
    $settings.ExecutionTimeLimit = 'PT0S'
    $action = $definition.Actions.Create(0)
    $action.Path = $env:TEAM_BINARY
    $action.Arguments = 'daemon run --supervise --interval-secs {0} --scheduled {1}:{2}' -f $env:TEAM_INTERVAL, $generation, $env:TEAM_SETTINGS
    if ($operation -eq 'preview') {
        $definition.XmlText
        return
    }
}
function Stop-TeamTask {
    $task.Enabled = $false
    [IO.File]::Delete($active)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($task.GetInstances(0).Count -gt 0) {
        if ($timer.Elapsed.TotalSeconds -ge 30) {
            throw "Task $name is disabled but still running. Wait for sync to finish and retry."
        }
        Start-Sleep -Milliseconds 200
    }
    [IO.File]::Delete($ready)
}
if ($task) { Stop-TeamTask }
if ($operation -eq 'uninstall') {
    if ($task) {
        $folder.DeleteTask($name, 0)
        'removed'
    }
    exit 0
}
$task = $folder.RegisterTaskDefinition($name, $definition, 6, $sid, $null, 3, $null)
try {
    [IO.File]::WriteAllText($active, $generation)
    $null = $task.Run($null)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $ready) -or [IO.File]::ReadAllText($ready) -ne $generation -or $task.GetInstances(0).Count -eq 0) {
        if ($timer.Elapsed.TotalSeconds -ge 15) {
            throw "Task $name did not start. Check Task Scheduler and stop any manual daemon before retrying."
        }
        Start-Sleep -Milliseconds 200
    }
    $name
} catch {
    Stop-TeamTask
    throw
}
