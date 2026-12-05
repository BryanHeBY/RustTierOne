# Exercise SCM lifecycle, CLI discovery overrides, and persisted memberships.
$ErrorActionPreference = 'Stop'
$name = 'RustTierOneService'
$daemon = (Resolve-Path './target/debug/rusttier-one.exe').Path
$cli = (Resolve-Path './target/debug/rusttier-cli.exe').Path
$root = Join-Path $env:RUNNER_TEMP ('rusttier service ' + [Guid]::NewGuid().ToString('N'))
$state = Join-Path $root 'node state'
$unused = Join-Path $root 'unused'
$networks = @('123456789a000001', '123456789a000002')
$created = $false

function Invoke-RustTier([string[]] $arguments) {
    $reply = & $cli @arguments
    if ($LASTEXITCODE -ne 0) { throw "rusttier-cli failed with exit code $LASTEXITCODE" }
    return $reply | ConvertFrom-Json
}

function Wait-RustTierService([System.ServiceProcess.ServiceControllerStatus] $status) {
    (Get-Service -Name $name).WaitForStatus($status, [TimeSpan]::FromSeconds(30))
}

try {
    New-Item -ItemType Directory -Path $state -Force | Out-Null
    $command = '"{0}" --service --headless --port 0 --state-dir "{1}"' -f $daemon, $state
    New-Service -Name $name -BinaryPathName $command -StartupType Manual | Out-Null
    $created = $true
    $initialService = Invoke-RustTier @('service', 'status', '--json')
    if ($initialService.status -ne 'stopped' -or $initialService.startup -ne 'manual') {
        throw 'The installed service should initially be stopped and set to manual startup'
    }
    $automatic = Invoke-RustTier @('service', 'enable', '--json')
    if ($automatic.status -ne 'stopped' -or $automatic.startup -ne 'automatic') {
        throw 'Enabling boot startup must keep the stopped service stopped'
    }
    if ((Invoke-RustTier @('service', 'start', '--json')).status -ne 'running') {
        throw 'CLI did not start the installed service'
    }
    $manual = Invoke-RustTier @('service', 'disable', '--json')
    if ($manual.status -ne 'running' -or $manual.startup -ne 'manual') {
        throw 'Selecting manual startup must keep the running service running'
    }

    $env:ZEROTIER_HOME = $unused
    $env:RUSTTIER_HOME = $state
    $initial = Invoke-RustTier @('-j', 'info')
    if ($initial.address -notmatch '^[0-9a-f]{10}$') { throw 'CLI did not return the service node address' }
    if ((Get-Content -LiteralPath (Join-Path $state 'rusttier-one.pid') -Raw) -notmatch '^[1-9][0-9]*$') {
        throw 'The running service did not publish its PID'
    }
    if ((Test-Path (Join-Path $state 'zerotier-one.pid')) -or (Test-Path (Join-Path $state 'zerotier-one.port'))) {
        throw 'The running service published the original daemon discovery names'
    }
    foreach ($id in $networks) {
        $joined = Invoke-RustTier @('-j', 'join', $id)
        if ($joined.id -ne $id) { throw "CLI did not join $id" }
    }

    if ((Invoke-RustTier @('service', 'stop', '--json')).status -ne 'stopped') {
        throw 'CLI did not stop the installed service'
    }
    if ((Test-Path (Join-Path $state 'rusttier-one.port')) -or (Test-Path (Join-Path $state 'rusttier-one.pid'))) {
        throw 'A stopped service left its discovery files on disk'
    }
    if ((Invoke-RustTier @('service', 'restart', '--json')).status -ne 'running') {
        throw 'CLI did not restart the installed service'
    }
    $env:RUSTTIER_HOME = $unused
    $resumed = Invoke-RustTier @('-D', $state, '-j', 'info')
    if ($resumed.address -ne $initial.address) { throw 'The service changed node identity after restart' }
    $listed = @(Invoke-RustTier @('-D', $state, '-j', 'listnetworks'))
    foreach ($id in $networks) {
        if ($id -notin $listed.id) { throw "The service forgot $id after restart" }
        Invoke-RustTier @('-D', $state, '-j', 'leave', $id) | Out-Null
    }
    if (@(Invoke-RustTier @('-D', $state, '-j', 'listnetworks')).Count -ne 0) {
        throw 'The service still reports joined networks after leave'
    }
} finally {
    if ($created) {
        Stop-Service -Name $name -ErrorAction SilentlyContinue
        Wait-RustTierService 'Stopped'
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not remove Windows service $name" }
    }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
