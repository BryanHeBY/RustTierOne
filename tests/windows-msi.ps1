# Exercise fresh headless and default desktop installs, upgrades, and removal on a clean runner.
param(
    [Parameter(Mandatory = $true)] [string] $OriginalMsi,
    [Parameter(Mandatory = $true)] [string] $ChineseMsi,
    [Parameter(Mandatory = $true)] [string] $UpgradeMsi
)
$ErrorActionPreference = 'Stop'
$service = 'RustTierOneService'
$state = Join-Path $env:ProgramData 'RustTierOne'
$install = Join-Path $env:ProgramFiles 'RustTierOne'
$cli = Join-Path $install 'rusttier-cli.exe'
$idtool = Join-Path $install 'rusttier-idtool.exe'
$desktop = Join-Path $install 'rusttier-desktop-ui.exe'
$shortcuts = @(
    (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'RustTierOne\RustTierOne.lnk')
    (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'RustTierOne.lnk')
)
$commonStartup = Join-Path ([Environment]::GetFolderPath('CommonStartup')) 'RustTierOne.lnk'
$desktopPaths = @($desktop, $commonStartup) + $shortcuts
$original = (Resolve-Path -LiteralPath $OriginalMsi).Path
$upgrade = (Resolve-Path -LiteralPath $UpgradeMsi).Path
$active = $null
$installerTimedOut = $false
$defaultTcp = $null
$defaultUdp = $null
$preservedState = $null
$legacy = Join-Path $env:RUNNER_TEMP ('zerotier-import-' + [Guid]::NewGuid().ToString('N'))
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class RustTierMsiRegistry {
    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    public static extern uint MsiEnumRelatedProducts(string upgrade, uint reserved, uint index, StringBuilder product);
}

public static class RustTierShell {
    [StructLayout(LayoutKind.Sequential)]
    struct Size { public int Width, Height; }

    [ComImport, Guid("BCC18B79-BA16-442F-80C4-8A59C30C463B"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItemImageFactory {
        void GetImage(Size size, uint flags, out IntPtr bitmap);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = false)]
    static extern void SHCreateItemFromParsingName(string path, IntPtr context, ref Guid iid,
        out IShellItemImageFactory factory);
    [DllImport("gdi32.dll")]
    public static extern bool DeleteObject(IntPtr handle);

    public static IntPtr GetIcon(string path) {
        var iid = typeof(IShellItemImageFactory).GUID;
        SHCreateItemFromParsingName(path, IntPtr.Zero, ref iid, out var factory);
        try {
            const uint SIIGBF_ICONONLY = 4;
            factory.GetImage(new Size { Width = 32, Height = 32 }, SIIGBF_ICONONLY, out var bitmap);
            return bitmap;
        } finally {
            Marshal.ReleaseComObject(factory);
        }
    }
}
'@

function Assert-DesktopShortcut([string] $path) {
    if (!(Test-Path -LiteralPath $path)) { throw "Missing shortcut: $path" }
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
    if ($link.TargetPath -ne $desktop -or $link.WorkingDirectory.TrimEnd('\') -ne $install) {
        throw "Unexpected shortcut target or working directory: $path"
    }
    # A working link can still render as a blank document. Ask the shell for
    # the installed link's image. Sample the opaque upper center to avoid the
    # shortcut arrow and rounded edges. Allow some variation from scaling.
    $ico = Join-Path $PSScriptRoot '../crates/rusttier-desktop-ui/assets/rusttier.ico'
    $icon = [Drawing.Icon]::new($ico, 32, 32)
    $expected = $actual = $null
    $handle = [IntPtr]::Zero
    try {
        $expected = $icon.ToBitmap()
        $handle = [RustTierShell]::GetIcon($path)
        $actual = [Drawing.Image]::FromHbitmap($handle)
        $matchingPixels = 0
        for ($y = 4; $y -lt 16; $y++) {
            for ($x = 4; $x -lt 28; $x++) {
                if ($expected.GetPixel($x, $y).ToArgb() -eq $actual.GetPixel($x, $y).ToArgb()) { $matchingPixels++ }
            }
        }
        if ($matchingPixels -lt 240) { throw "Shell did not render the RustTierOne icon for $path ($matchingPixels/288 pixels matched)" }
        Write-Host "Verified shell icon for $path ($matchingPixels/288 pixels matched)"
    } finally {
        if ($actual) { $actual.Dispose() }
        if ($handle -ne [IntPtr]::Zero) { $null = [RustTierShell]::DeleteObject($handle) }
        if ($expected) { $expected.Dispose() }
        $icon.Dispose()
    }
}

function Get-MsiStrings([string] $path, [string] $sql) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($path, 0))
    $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @($sql))
    $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
    while ($record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)) {
        $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @(1))
    }
    $null = $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
}

function Assert-RegisteredProduct([string] $package) {
    $product = Get-MsiStrings $package 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode'''
    $upgradeCode = '{694B6420-5AB4-4D7B-94A3-504F27115DA6}'
    $registered = [Text.StringBuilder]::new(39)
    if ([RustTierMsiRegistry]::MsiEnumRelatedProducts($upgradeCode, 0, 0, $registered) -ne 0 -or
        $registered.ToString() -ne $product -or
        [RustTierMsiRegistry]::MsiEnumRelatedProducts($upgradeCode, 0, 1, $registered) -ne 259) {
        throw "Expected exactly one registered RustTierOne product $product"
    }
}

$languageQuery = 'SELECT `Value` FROM `Property` WHERE `Property` = ''ProductLanguage'''
if ((Get-MsiStrings $original $languageQuery) -ne '1033') { throw 'The English MSI has an incorrect language' }
$chinese = (Resolve-Path -LiteralPath $ChineseMsi).Path
foreach ($package in @($chinese, $upgrade)) {
    if ((Get-MsiStrings $package $languageQuery) -ne '2052') { throw 'The Chinese MSI has an incorrect language' }
    $controls = Get-MsiStrings $package 'SELECT `Text` FROM `Control`'
    if (!($controls -match '安装|下一步')) { throw 'The Chinese MSI wizard was not localized' }
}

function Invoke-Installer([string] $scenario, [string] $operation, [string] $package, [string] $properties = '') {
    $log = Join-Path $env:RUNNER_TEMP "rusttier-msi-$scenario-$([Guid]::NewGuid().ToString('N')).log"
    $arguments = '{0} "{1}" /qn /norestart {2} /L*v "{3}"' -f $operation, $package, $properties, $log
    $timeoutMs = 120000
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    Write-Host ("{0:o} MSI {1}: starting {2}" -f [DateTime]::UtcNow, $scenario, (Split-Path -Leaf $package))
    $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
    try {
        if (!$process.WaitForExit($timeoutMs)) {
            $script:installerTimedOut = $true
            # Stop only this client. The installer service may still be rolling back.
            Stop-Process -InputObject $process -ErrorAction SilentlyContinue
            throw "MSI $scenario timed out after $($elapsed.Elapsed.TotalSeconds.ToString('F1')) s (log: $log)"
        }
        Write-Host ("{0:o} MSI {1}: exit {2} after {3:F1} s" -f [DateTime]::UtcNow, $scenario, $process.ExitCode, $elapsed.Elapsed.TotalSeconds)
        if ($process.ExitCode -notin @(0, 3010)) {
            if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 120 }
            throw "MSI $scenario exited with $($process.ExitCode)"
        }
    } finally {
        $process.Dispose()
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
    Invoke-Installer 'headless-install' '/i' $original 'ZTHEADLESS=Yes RUSTTIERADAPTER=tap RUSTTIERSERVICEAUTO=0'
    $active = $original
    $node = Get-RustTierNodeId
    Assert-RegisteredProduct $original
    if ((Test-Path -LiteralPath $desktopPaths) -contains $true) {
        throw 'ZTHEADLESS=Yes installed the desktop UI or a desktop shortcut'
    }
    if (!(Test-Path (Join-Path $install 'wintun.dll'))) { throw 'The installer did not deploy Wintun' }
    if ((Get-Service -Name $service).StartType -ne 'Manual') { throw 'The installer ignored manual boot policy' }
    & $cli service enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable automatic boot for the service' }

    New-Item -ItemType Directory -Force -Path (Join-Path $legacy 'networks.d') | Out-Null
    $secret = Join-Path $legacy 'identity.secret'
    $public = Join-Path $legacy 'identity.public'
    & $idtool generate $secret $public | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate the ZeroTier identity fixture' }
    $expected = ((Get-Content -Raw $public) -split ':')[0]
    $network = '123456789a000001'
    New-Item -ItemType File -Path (Join-Path $legacy "networks.d/$network.conf") | Out-Null
    Set-Content -Encoding ascii -Path (Join-Path $legacy "networks.d/$network.local.conf") -Value 'allowDNS=1'
    Set-Content -Encoding ascii -Path (Join-Path $legacy 'local.conf') -Value '{"settings":{"allowTcpFallbackRelay":false}}'
    $tokenPath = Join-Path $state 'authtoken.secret'
    $token = Get-Content -Raw $tokenPath
    $env:ZEROTIER_HOME = $legacy
    # Model interruption after committing the imported files and stopping the service.
    # The next invocation must recover the prior identity and SCM settings.
    & $cli service stop | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop the service for the recovery fixture' }
    Set-Service -Name $service -StartupType Disabled
    $recoveryName = 'zerotier-backup-ci-recovery'
    $recovery = Join-Path $state "$recoveryName/state"
    $originalFiles = Join-Path $recovery 'original'
    New-Item -ItemType Directory -Path $originalFiles -Force | Out-Null
    $journal = Join-Path $state '.zerotier-service-import'
    Set-Content -Encoding ascii $journal ('{"source":null,"destination":{"startup":2,"running":true},"backup":"' + $recoveryName + '"}')
    Set-Content -Encoding ascii (Join-Path $recovery 'journal.json') '[{"entry":"Secret","original":true},{"entry":"Public","original":true}]'
    foreach ($filename in @('identity.secret', 'identity.public')) {
        Move-Item -LiteralPath (Join-Path $state $filename) -Destination $originalFiles
        Copy-Item -LiteralPath (Join-Path $legacy $filename) -Destination $state
    }
    $recovered = & $cli migrate zerotier --json 2>&1
    if ($LASTEXITCODE -eq 0 -or "$recovered" -notmatch 'interrupted import was restored' -or (Test-Path $journal)) {
        throw "Interrupted import did not recover: $recovered"
    }
    if ((Get-RustTierNodeId) -ne $node -or (Get-Service $service).StartType -ne 'Automatic') {
        throw 'Recovery failed to restore the previous identity and SCM policy'
    }

    $reply = & $cli migrate zerotier --dry-run --json
    if ($LASTEXITCODE -ne 0) { throw 'Could not preview the default-path import' }
    $preview = $reply | ConvertFrom-Json
    if ($preview.address -ne $expected -or $preview.previous_address -ne $node -or $preview.applied) {
        throw 'The import preview did not report both node identities'
    }
    if ($preview.networks -notcontains $network -or $preview.settings -notcontains 'allowTcpFallbackRelay') {
        throw 'The import preview omitted the network or compatible global setting'
    }
    $reply = & $cli migrate zerotier --replace-identity --activate --json
    if ($LASTEXITCODE -ne 0) { throw 'Could not activate the imported identity' }
    $result = $reply | ConvertFrom-Json
    if (!$result.activated -or (Get-RustTierNodeId) -ne $expected) { throw 'RustTier started with the wrong identity' }
    # The importer reports a canonical Windows path, which can start with \\?\.
    # Query it literally so PowerShell cannot interpret the question mark as a wildcard.
    $backedUpPublic = [IO.Path]::Combine($result.backup, 'identity.public')
    $backupEntries = [IO.Directory]::GetFiles($result.backup) | ForEach-Object { [IO.Path]::GetFileName($_) }
    if ('identity.secret' -notin $backupEntries -or
        [IO.File]::ReadAllText($backedUpPublic) -notlike "${node}:*") {
        throw "Import did not preserve the prior identity in $($result.backup)"
    }
    if ((Get-Content -Raw $tokenPath) -ne $token) { throw 'Import changed the existing management token' }
    if ((Get-Content -Raw (Join-Path $state "networks.d/$network.local.conf")) -notmatch 'allowDNS=1') {
        throw 'Import lost the saved network policy'
    }
    if ((Get-Content -Raw $public) -notmatch "^$expected" -or !(Test-Path $secret)) { throw 'The source identity was disturbed' }
    $node = $expected

    & $cli service disable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not select manual startup before upgrading' }
    & $cli service stop | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop the service before replacing the installer language' }
    Invoke-Installer 'chinese-maintenance' '/i' $chinese 'ADDLOCAL=Client,DesktopFeature'
    $active = $chinese
    Assert-RegisteredProduct $chinese
    Assert-DesktopShortcut $shortcuts[0]
    if ((Get-Service $service).Status -ne 'Stopped' -or (Get-Service $service).StartType -ne 'Manual') {
        throw 'English to Chinese same-version upgrade disturbed the stopped manual service'
    }
    & $cli service enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not select automatic startup while the service was stopped' }
    Invoke-Installer 'english-maintenance' '/i' $original 'ADDLOCAL=Client,DesktopFeature'
    $active = $original
    Assert-RegisteredProduct $original
    Assert-DesktopShortcut $shortcuts[0]
    if ((Get-Service $service).Status -ne 'Stopped' -or (Get-Service $service).StartType -ne 'Automatic') {
        throw 'Chinese to English same-version upgrade disturbed the stopped automatic service'
    }
    & $cli service start | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the service before the version upgrade' }
    & $cli service disable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not select manual startup before the version upgrade' }
    Invoke-Installer 'major-upgrade' '/i' $upgrade 'ADDLOCAL=Client,DesktopFeature,DesktopShortcutFeature'
    $active = $upgrade
    Assert-RegisteredProduct $upgrade
    if ((Get-RustTierNodeId) -ne $node) { throw 'The MSI upgrade changed node identity' }
    if ((Get-Service -Name $service).StartType -ne 'Manual') { throw 'The upgrade reset the administrator startup policy' }
    if (!(Test-Path $desktop)) { throw 'The MSI upgrade did not install the requested desktop UI' }
    if (Test-Path -LiteralPath $commonStartup) { throw 'The MSI created a shared desktop login item' }
    foreach ($shortcut in $shortcuts) { Assert-DesktopShortcut $shortcut }
    $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
    if ((Get-ItemPropertyValue $serviceKey -Name ImagePath) -notmatch '--adapter tap$') {
        throw 'The upgrade changed the previously selected TAP backend'
    }

    Invoke-Installer 'upgraded-uninstall' '/x' $upgrade
    $active = $null
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) { throw 'Uninstall left behind the Windows service' }
    if ((Test-Path -LiteralPath $desktopPaths) -contains $true) {
        throw 'Uninstall left behind the desktop UI or a desktop shortcut'
    }
    if (!(Test-Path (Join-Path $state 'identity.secret'))) { throw 'Uninstall lost the saved node identity' }

    # Start with a blank state directory so no persisted TAP/backend or port choice
    # can mask a default desktop installation. Hold both ports, as a stock
    # ZeroTier service would, without installing or controlling ZeroTier.
    $preservedState = Join-Path $env:ProgramData ('RustTierOne-msi-test-' + [Guid]::NewGuid().ToString('N'))
    Move-Item -LiteralPath $state -Destination $preservedState
    $defaultTcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 9993)
    $defaultTcp.ExclusiveAddressUse = $true
    $defaultTcp.Start()
    $defaultUdp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    $defaultUdp.ExclusiveAddressUse = $true
    $defaultUdp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Any, 9993))

    # Do not pass RUSTTIERADAPTER, ZTHEADLESS or startup-policy overrides.
    Invoke-Installer 'default-install' '/i' $original
    $active = $original
    Assert-RegisteredProduct $original
    Assert-DesktopShortcut $shortcuts[0]
    if (Test-Path -LiteralPath $shortcuts[1]) { throw 'Default install added an unrequested desktop shortcut' }
    $null = Get-RustTierNodeId
    $port = [int](Get-Content -Raw -LiteralPath (Join-Path $state 'rusttier-one.port'))
    if ($port -le 0 -or $port -eq 9993) {
        throw "Default desktop service did not choose a port other than 9993 (selected $port)"
    }
    if ((Get-ItemPropertyValue $serviceKey -Name ImagePath) -notmatch '--adapter wintun$') {
        throw 'Fresh default installation did not select Wintun'
    }
    if (!(Test-Path -LiteralPath $desktop) -or !(Test-Path -LiteralPath (Join-Path $install 'wintun.dll'))) {
        throw 'Fresh default installation omitted the desktop UI or Wintun'
    }

    Invoke-Installer 'default-uninstall' '/x' $original
    $active = $null
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) { throw 'Default install uninstall left behind the service' }
} finally {
    try {
        if ($active -and !$installerTimedOut) { Invoke-Installer 'cleanup-uninstall' '/x' $active }
    } finally {
        if ($defaultUdp) { $defaultUdp.Dispose() }
        if ($defaultTcp) { $defaultTcp.Stop() }
        Remove-Item Env:ZEROTIER_HOME -ErrorAction SilentlyContinue
        $fixtures = @($state, $legacy)
        if ($preservedState) { $fixtures += $preservedState }
        # On timeout, let the disposable runner finish rollback; do not race it.
        if (!$installerTimedOut) {
            Remove-Item -LiteralPath $fixtures -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
