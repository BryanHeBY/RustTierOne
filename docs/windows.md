# Windows x64 SDK and Wintun client

Build on Windows with Rust's `x86_64-pc-windows-msvc` toolchain, the Visual Studio C++ build tools, and LLVM's `libclang.dll`. Set `LIBCLANG_PATH` to its directory if bindgen cannot locate it. Extract the `amd64` DLL from the official [Wintun download](https://www.wintun.net/).

From the repository root, build the client and start it from an elevated PowerShell. Replace the DLL path and network ID with your values.

```powershell
cargo build --locked --release -p rusttier-windows --example wintun-client
$state = Join-Path $env:LOCALAPPDATA 'RustTierOne\wintun'
.\target\release\examples\wintun-client.exe --state-dir $state --wintun-dll C:\path\to\wintun.dll your-16-hex-network-id
```

Authorize the printed node address in the controller for a private network. The client creates a Wintun interface when it receives an authorized configuration and updates assigned addresses, the MTU, and managed routes on that interface. Neighbor discovery uses the addresses installed on Wintun. Use `--allow-global` to accept globally scoped assignments and routes. The client accepts a physical UDP endpoint through `--bind` and defaults to `0.0.0.0:9993`. A wildcard bind advertises addresses from active underlay interfaces and refreshes them as the interfaces change. Press **Ctrl+C** to close the adapter and withdraw the routes the client installed.

The foreground client forwards IPv4 and IPv6 packets through a single network. Wintun exposes a layer-three interface. The system service, desktop UI, full-tunnel default routes, and host DNS configuration are outside this client. Applications that already manage their own TUN can use `rusttier::IpPort` directly. [Embedding guide](embedding.md)

The Windows CI job tests the SDK and joins an isolated fixture network with signed configurations from a pristine ZeroTier One 1.16.2 core. The Wintun scenario checks direct and managed-route UDP traffic for both address families and confirms that leave removes the interface and its routes. The fixture source and commands are in [the test workflow](../.github/workflows/ci.yml).
