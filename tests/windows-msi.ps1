# Exercise a fresh headless install, a desktop upgrade, and removal on a clean runner.
param(
    [Parameter(Mandatory = $true)] [string] $OriginalMsi,
    [Parameter(Mandatory = $true)] [string] $UpgradeMsi
)
$ErrorActionPreference = 'Stop'
$service = 'RustTierOneService'
$state = Join-Path $env:ProgramData 'RustTierOne'
$install = Join-Path $env:ProgramFiles 'RustTierOne'
$cli = Join-Path $install 'rusttier-cli.exe'
$desktop = Join-Path $install 'rusttier-desktop-ui.exe'
$shortcuts = @(
    (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'RustTierOne\RustTierOne.lnk')
    (Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'RustTierOne.lnk')
)
$desktopPaths = @($desktop) + $shortcuts
$original = (Resolve-Path -LiteralPath $OriginalMsi).Path
$upgrade = (Resolve-Path -LiteralPath $UpgradeMsi).Path
$active = $null

function Invoke-Installer([string] $operation, [string] $package, [string] $properties = '') {
    $log = Join-Path $env:RUNNER_TEMP "rusttier-msi-$([Guid]::NewGuid().ToString('N')).log"
    $arguments = '{0} "{1}" /qn /norestart {2} /L*v "{3}"' -f $operation, $package, $properties, $log
    $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -PassThru -Wait
    if ($process.ExitCode -notin @(0, 3010)) {
        Get-Content -LiteralPath $log -Tail 120
        throw "MSI command $operation exited with $($process.ExitCode)"
    }
}

function Get-RustTierNodeId {
    (Get-Service -Name $service).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    $reply = & $cli -D $state -j info
    if ($LASTEXITCODE -ne 0) { throw 'The installed CLI could not reach its service' }
    $address = ($reply | ConvertFrom-Json).address
    if ($address -notmatch '^[0-9a-f]{10}$') { throw 'The installed service did not return a node address' }
    return $address
}

if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or (Test-Path $state) -or (Test-Path $install)) {
    throw 'The installer regression requires a clean runner with no RustTierOne installation or state'
}

try {
    Invoke-Installer '/i' $original 'ZTHEADLESS=Yes RUSTTIERADAPTER=tap'
    $active = $original
    $node = Get-RustTierNodeId
    if ((Test-Path -LiteralPath $desktopPaths) -contains $true) {
        throw 'ZTHEADLESS=Yes installed the desktop UI or a desktop shortcut'
    }
    if (!(Test-Path (Join-Path $install 'wintun.dll'))) { throw 'The installer did not deploy Wintun' }
    if ((Get-Service -Name $service).StartType -ne 'Automatic') { throw 'The Windows service did not register for automatic start' }

    Invoke-Installer '/i' $upgrade 'ADDLOCAL=Client,DesktopFeature'
    $active = $upgrade
    if ((Get-RustTierNodeId) -ne $node) { throw 'The MSI upgrade changed node identity' }
    if (!(Test-Path $desktop)) { throw 'The MSI upgrade did not install the requested desktop UI' }
    foreach ($shortcut in $shortcuts) {
        if (!(Test-Path -LiteralPath $shortcut)) { throw "Missing desktop shortcut: $shortcut" }
    }
    $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
    if ((Get-ItemPropertyValue $serviceKey -Name ImagePath) -notmatch '--adapter tap$') {
        throw 'The upgrade changed the previously selected TAP backend'
    }

    Invoke-Installer '/x' $upgrade
    $active = $null
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) { throw 'Uninstall left behind the Windows service' }
    if ((Test-Path -LiteralPath $desktopPaths) -contains $true) {
        throw 'Uninstall left behind the desktop UI or a desktop shortcut'
    }
    if (!(Test-Path (Join-Path $state 'identity.secret'))) { throw 'Uninstall lost the saved node identity' }
} finally {
    if ($active) { Invoke-Installer '/x' $active }
    Remove-Item -LiteralPath $state -Recurse -Force -ErrorAction SilentlyContinue
}
