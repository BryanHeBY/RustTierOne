# Build a Windows x64 MSI from the Rust binaries and the official signed Wintun DLL.
param(
    [Parameter(Mandatory = $true)] [string] $WintunDll,
    [Parameter(Mandatory = $true)] [string] $WintunLicense,
    [string] $Binaries,
    [string] $ProductVersion,
    [string] $OutputDirectory
)
$ErrorActionPreference = 'Stop'
$repository = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$toolVersion = '5.0.2'
if (!$Binaries) {
    $Binaries = Join-Path $repository 'target/release'
    Push-Location $repository
    try {
        cargo build --locked --release -p rusttier-daemon -p rusttier-cli -p rusttier-idtool -p rusttier-desktop-ui
        if ($LASTEXITCODE -ne 0) { throw 'Windows release binaries failed to build' }
    } finally {
        Pop-Location
    }
}
if (!$ProductVersion) {
    $ProductVersion = (Select-String -Path (Join-Path $repository 'Cargo.toml') -Pattern '^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"$').Matches[0].Groups[1].Value
}
if (!$OutputDirectory) { $OutputDirectory = Join-Path $repository 'target/windows-package' }
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$tools = Join-Path $OutputDirectory 'tools'
$wix = Join-Path $tools 'wix.exe'
if (!(Test-Path -LiteralPath $wix)) {
    dotnet tool install wix --version $toolVersion --tool-path $tools
    if ($LASTEXITCODE -ne 0) { throw 'Could not install WiX' }
}
foreach ($extension in @('WixToolset.Firewall.wixext', 'WixToolset.UI.wixext')) {
    & $wix extension add -g "$extension/$toolVersion"
    if ($LASTEXITCODE -ne 0) { throw "Could not install $extension" }
}

$license = Join-Path $OutputDirectory 'license.rtf'
$text = (Get-Content -LiteralPath (Join-Path $repository 'LICENSE') -Raw).Replace('\', '\\').Replace('{', '\{').Replace('}', '\}')
$text = $text -replace '\r?\n', '\par '
[IO.File]::WriteAllText($license, "{\rtf1\ansi $text}")
$wintun = (Resolve-Path -LiteralPath $WintunDll).Path
$driverLicense = (Resolve-Path -LiteralPath $WintunLicense).Path
$assets = Join-Path $repository 'crates/rusttier-desktop-ui/assets'
$msi = Join-Path $OutputDirectory "RustTierOne-$ProductVersion-x64.msi"
& $wix build (Join-Path $PSScriptRoot 'RustTierOne.wxs') -arch x64 `
    -ext "WixToolset.Firewall.wixext/$toolVersion" -ext "WixToolset.UI.wixext/$toolVersion" `
    -d "ProductVersion=$ProductVersion" -d "Repository=$repository" `
    -d "Binaries=$((Resolve-Path -LiteralPath $Binaries).Path)" -d "Icon=$(Join-Path $assets 'rusttier.ico')" `
    -d "WintunDll=$wintun" -d "WintunLicense=$driverLicense" -d "LicenseRtf=$license" -o $msi
if ($LASTEXITCODE -ne 0) { throw 'WiX could not build the RustTierOne MSI' }
Write-Output $msi
