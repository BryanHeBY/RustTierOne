# Windows x64 client and SDK

The MSI can configure automatic service startup and add a desktop shortcut. A normal installation keeps the Start menu entry. First launch offers current-user login startup for the tray and can detect an existing ZeroTier identity. To select manual service startup in an unattended fresh install, pass `RUSTTIERSERVICEAUTO=0`. To add the desktop shortcut, pass `RUSTTIERDESKTOPSHORTCUT=1`.

## Install from a release

Download the x64 MSI from [GitHub Releases](https://github.com/BryanHeBY/RustTierOne/releases). The `en-US` suffix selects English and `zh-CN` selects Simplified Chinese. Verify the file against `SHA256SUMS`, then run the MSI. For a service-only or unattended setup, see [Windows installer options](#windows-installer).

## Build from source

Build on Windows with Rust's `x86_64-pc-windows-msvc` toolchain, the Visual Studio C++ build tools, and LLVM's `libclang.dll`. Set `LIBCLANG_PATH` to its directory if bindgen cannot locate it. Extract the `amd64` DLL from the official [Wintun download](https://www.wintun.net/).

## Run the client

Build the daemon, CLI, and identity tool from the repository root. Run the daemon and CLI from elevated PowerShell sessions.

```powershell
cargo build --locked --release -p rusttier-daemon -p rusttier-cli -p rusttier-idtool
.\target\release\rusttier-one.exe --wintun-dll C:\path\to\wintun.dll
```

Use `rusttier-cli.exe info`, `join <network-id>`, `listnetworks`, and `leave <network-id>` to manage the running node. Wintun creates one adapter for each authorized network with an address admitted by the local scope policy. Choose TAP for an authorized network that uses only manually configured addresses. If `wintun.dll` is beside the executable, omit `--wintun-dll`. Use `--headless` to run the same management service without virtual interfaces. The Windows Service Control Manager uses the service name `RustTierOneService` and the `rusttier-one.exe --service` entry point.

To expose raw Ethernet frames to Windows, install the signed x64 TAP-Windows6 driver and launch `rusttier-one.exe --adapter tap`. This mode uses TAP-Windows6's `tap0901` driver and reports the virtual Ethernet interface in `listnetworks`. [TAP-Windows6 driver](https://github.com/OpenVPN/tap-windows6)

## Embed a single network

From the repository root, build the client and start it from an elevated PowerShell. Replace the DLL path and network ID with your values.

```powershell
cargo build --locked --release -p rusttier-windows --example wintun-client
$state = Join-Path $env:LOCALAPPDATA 'RustTierOne\wintun'
.\target\release\examples\wintun-client.exe --state-dir $state --wintun-dll C:\path\to\wintun.dll your-16-hex-network-id
```

Authorize the printed node address in the controller for a private network. The client creates a Wintun interface when it receives an authorized configuration and updates assigned addresses, the MTU, and managed routes on that interface. Neighbor discovery uses the addresses installed on Wintun. Use `--allow-global` to accept globally scoped assignments and routes. The client accepts a physical UDP endpoint through `--bind` and defaults to `0.0.0.0:9993`. A wildcard bind advertises addresses from active underlay interfaces and refreshes them as the interfaces change. Press **Ctrl+C** to close the adapter and withdraw the routes the client installed.

The SDK example forwards IPv4 and IPv6 packets through a single network. Wintun exposes a layer-three interface. Applications that already manage their own TUN can use `rusttier::IpPort` directly. [Embedding guide](embedding.md)

## Local management

The daemon, CLI, and tray resolve their state directory in this order.

1. An explicit path. Pass `-D <directory>` to the daemon, CLI, or tray.
2. `RUSTTIER_HOME`.
3. The Windows common application data directory, typically `C:\ProgramData\RustTierOne`.

An environment variable set in your PowerShell session affects programs launched from that shell. For an installed service, set the override in the service's environment. In the selected directory the CLI reads `rusttier-one.port` and `authtoken.secret`. It also accepts an explicit port and token via `-p` and `-T`.

Use `rusttier-cli.exe set <network-id> allowDefault=1` to accept the controller's default routes. The daemon installs two more-specific routes for each enabled default and pins its physical sockets to their interfaces. Use `allowDNS=1` to install the controller's DNS suffix and nameservers in Windows Name Resolution Policy Table. The daemon removes its routes and DNS rule when you disable the corresponding policy or leave the network.

Build the optional native tray with `cargo build --locked --release -p rusttier-desktop-ui`. Run `rusttier-desktop-ui.exe` in your Windows desktop session. If the window reports that desktop access is required, select **Authorize desktop access** and approve UAC with the same administrator account. The tray stores the authorized credential in Windows Credential Manager for that account. It provides join, leave, DNS and route settings, and opens SSO in the default browser.

The tray follows the Windows display language for English and Simplified Chinese. Pass `--language en` or `--language zh-CN` to select a language explicitly. RustTier's local sign-in result page follows the browser language.

## Service startup diagnostics

The Windows service tries TCP and UDP port 9993 by default. If a port conflict prevents binding, as when ZeroTier is running, the service selects an available port and records it in `rusttier-one.port` for CLI and tray discovery. An explicit `settings.primaryPort` in `local.conf` or `--port` keeps its configured behavior. Use a fixed nonconflicting port when other nodes need a stable public endpoint.

If initialization fails, SCM reports service-specific code 1. Read the detailed reason from Application log event 1001. The first event property contains the original message and remains available after an MSI rollback.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1001; StartTime=(Get-Date).AddHours(-1)} |
    Where-Object ProviderName -eq RustTierOneService |
    Select-Object TimeCreated, @{Name='Reason'; Expression={$_.Properties[0].Value}}
```

## Import from ZeroTier

Choose **Settings → Migration → Import from ZeroTier**. The source defaults to `C:\ProgramData\ZeroTier\One` or the path in `ZEROTIER_HOME`. Settings offers an import when it finds a different ZeroTier identity and RustTierOne has no saved networks. You can also open the importer manually. The summary shows the source node address, saved networks, and whether a source service is running. A different target identity is backed up before replacement.

From an elevated PowerShell, use the same importer through the CLI.

```powershell
rusttier-cli.exe migrate zerotier --dry-run
rusttier-cli.exe migrate zerotier --activate --replace-identity
```

`--activate` stops the installed services, copies the state, and checks the node address after starting RustTierOne. The old service stays disabled after a successful switch. Omitting `--activate` applies the import with both services stopped. Set `--from` or `-D` for custom source and destination paths.

## Windows installer

On Windows, run the packaging script with the .NET 10 SDK and the DLL and license from the official Wintun archive.

```powershell
.\packaging\windows\build.ps1 -WintunDll C:\wintun\bin\amd64\wintun.dll -WintunLicense C:\wintun\LICENSE.txt
```

The script builds the English installer by default. Pass `-Culture zh-CN` for the Simplified Chinese MSI. The language suffix identifies the installer language.

The MSI in `target/windows-package` installs the service, CLI, identity tool, Wintun, and native desktop app. It starts the service and adds a Start menu shortcut. Both this shortcut and the optional desktop shortcut use the icon embedded in the desktop executable. Each user can enable tray startup at login in the app. For a silent service-only install, replace `0.1.0` with the version of the MSI you built or downloaded.

```powershell
msiexec /i "RustTierOne-0.1.0-x64-en-US.msi" ZTHEADLESS=Yes /qn
```

`ZTHEADLESS=Yes` omits the tray and keeps Windows virtual interfaces enabled. Set `RUSTTIERADAPTER=tap` when the signed TAP-Windows6 driver is already installed. An upgrade preserves the selected backend unless you pass a new value. It also preserves the installed desktop feature selection. To add the tray during a silent upgrade, pass `ADDLOCAL=Client,DesktopFeature`. Upgrades and uninstallation preserve the node identity in the service state directory.

The Windows installer job builds both languages, imports a ZeroTier identity into the installed service, upgrades from the English service-only installation to the Chinese desktop installation, and checks that uninstall retains the state. Both unsigned installers are available in the workflow artifacts.

The Windows CI job tests the SDK and joins isolated fixture networks with signed configurations from a pristine ZeroTier One 1.16.2 core. The Wintun and TAP scenarios check dual-stack traffic and confirm that leaving removes managed interface state. The service test checks CLI discovery, stop and restart, identity retention, and multiple saved networks. The fixture source and commands are in [the test workflow](../.github/workflows/ci.yml).
