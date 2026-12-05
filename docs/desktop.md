# Desktop app

The same RustTierOne interface is available on Windows x64, Linux x64 and ARM64, and macOS ARM64. Open a network to see its assigned addresses, local policies, and sign-in state. Multiple networks can stay joined while you view a single network. Leaving a network removes that membership and its saved policies.

Peers lists discovered node IDs and display names. Names may be shared by several nodes. A row without a preferred direct path does not establish that the peer is currently reachable by relay.

The Diagnostics tab shows the local service and overlay state, saves or copies a JSON report, and runs a single connectivity test through a selected overlay interface. A report omits authentication links. Without a TCP port, the test sends one ICMP echo. With a TCP port, it attempts one connection.

The service controls are available when the daemon is stopped. On Linux and Windows, **Start service at boot** changes the system service's startup policy while leaving its current running state alone. macOS displays the policy and offers manual service controls. Starting the system service at boot is independent of opening the tray when a user signs in.

```sh
rusttier-cli probe 8056c2e21c000001 192.168.50.20
rusttier-cli --json probe 8056c2e21c000001 192.168.50.20 --tcp-port 443
```

## Install and authorize

- **Windows.** Run the English or Simplified Chinese MSI. If the app cannot read service credentials, open Diagnostics and select **Authorize Desktop Access**. Windows stores the token in Credential Manager. [Windows installation](windows.md)
- **Linux.** Install `rusttier-desktop` and its matching `rusttier-one` dependency from the same release. With downloaded package files, give both files to `apt install`, `dnf install`, or `pacman -U` in one transaction. An administrator can add a desktop user to the `rusttier` group with `sudo usermod -aG rusttier USERNAME`. Sign out and back in to activate group membership.
- **macOS.** The Apple Silicon development package installs RustTierOne in Applications, along with its LaunchDaemon and CLI. Local administrators can access the management socket. The development installer uses ad hoc app signing. [macOS development package](daemon.md#macos-development-package)

Linux tray visibility depends on the desktop session's support for StatusNotifierItem. The application can also be launched from the app menu. On every platform, `--language en` and `--language zh-CN` override the system language.

## Import ZeroTier settings

Use **Import from ZeroTier** in Diagnostics to preview the source address, networks, and settings. A different target identity must be backed up before replacement. Windows can switch between services during the import. On Linux and macOS, stop both daemons before applying the preview.
