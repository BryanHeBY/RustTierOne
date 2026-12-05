# Compile and run the C consumer against a staged Windows MSVC SDK.
param([Parameter(Mandatory = $true)][string] $Sdk)

$ErrorActionPreference = 'Stop'
$sdkRoot = (Resolve-Path $Sdk).Path
$include = Join-Path $sdkRoot 'include'
$library = Join-Path $sdkRoot 'lib/rusttierone.lib'
$source = Join-Path $PSScriptRoot 'c-abi.c'
$env:PATH = "$(Join-Path $sdkRoot 'bin');$env:PATH"

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'MSVC x64 tools were not found' }
Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'

$work = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ("rusttier-c-abi-" + [Guid]::NewGuid()))
Push-Location $work.FullName
try {
    & cl.exe /nologo /W4 /WX /std:c17 "/I$include" $source $library /Fec-abi.exe /link /WX /STACK:8388608
    if ($LASTEXITCODE -ne 0) { throw "Could not link the RustTier C SDK test ($LASTEXITCODE)" }
    & ./c-abi.exe
    if ($LASTEXITCODE -ne 0) { throw "RustTier C SDK test failed ($LASTEXITCODE)" }
} finally {
    Pop-Location
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
