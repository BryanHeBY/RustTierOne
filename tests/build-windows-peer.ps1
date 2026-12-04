# Build the interop fixture against a pristine, pinned ZeroTier One archive.
param(
    [Parameter(Mandatory = $true)]
    [string] $Output
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$Output = [IO.Path]::GetFullPath($Output)
$commit = 'fc5c3ec22090b5b2a0f274e863651fe9ca489bf4'
$sha256 = '5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4'
$work = Join-Path ([IO.Path]::GetTempPath()) ("rusttier-peer-" + [Guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $work
try {
    $archive = Join-Path $work 'upstream.tar.gz'
    Invoke-WebRequest -Uri "https://codeload.github.com/zerotier/ZeroTierOne/tar.gz/$commit" -OutFile $archive
    if ((Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant() -ne $sha256) {
        throw 'ZeroTier One archive digest mismatch'
    }
    tar.exe -xzf $archive -C $work
    if ($LASTEXITCODE -ne 0) { throw 'Failed to extract the ZeroTier One archive' }
    $source = Join-Path $work "ZeroTierOne-$commit"

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (!$vs) { throw 'MSVC x64 tools were not found' }
    Import-Module (Join-Path $vs 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'

    $objects = (Get-Content (Join-Path $source 'objects.mk') -Raw) -split '\r?\n\r?\n', 2
    $sources = [regex]::Matches($objects[0], '[\w/]+\.o\b') | Where-Object { $_.Value -ne 'node/Node.o' } | ForEach-Object {
        Join-Path $source ($_.Value -replace '\.o$', '.cpp')
    }
    $prometheus = Join-Path $source 'ext/prometheus-cpp-lite-1.0'
    $headers = @($source, (Join-Path $source 'ext'), (Join-Path $prometheus 'core/include'),
        (Join-Path $prometheus 'simpleapi/include'), (Join-Path $prometheus '3rdparty/http-client-lite/include'))
    $includes = $headers | ForEach-Object { "/I$_" }
    $fixture = Join-Path $root 'tests/sso-controller.cpp'
    Push-Location $work
    try {
        $flags = @('/nologo', '/EHsc', '/std:c++17', '/W1', '/WX', '/DNOMINMAX', '/DZT_EXPORT', '/DZT_BUILD_PLATFORM=2', '/DZT_BUILD_ARCHITECTURE=2')
        # Keep the upstream source intact and avoid the MSVC optimization of its nested timer expression.
        & cl.exe @flags /Od /c @includes (Join-Path $source 'node/Node.cpp') /FoNode.obj
        if ($LASTEXITCODE -ne 0) { throw "Failed to build the pristine ZeroTier node ($LASTEXITCODE)" }
        # The controller and core can keep more than 1 MiB of configuration data on the stack.
        & cl.exe @flags /O2 /MP @includes @sources $fixture Node.obj "/Fe$Output" /link /WX /STACK:8388608 ws2_32.lib advapi32.lib iphlpapi.lib shell32.lib
        if ($LASTEXITCODE -ne 0) { throw "Failed to build the pristine ZeroTier peer ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
