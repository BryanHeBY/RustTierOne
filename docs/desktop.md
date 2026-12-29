# Desktop app

The same RustTierOne interface is available on Windows x64, Linux x64 and ARM64, and macOS ARM64. Open a network to see its assigned addresses, local policies, and sign-in state. Use **Enable this network** to pause or resume a saved membership while keeping its local policies. **Enable all** and **Disable all** appear when at least two networks are saved. Leaving a network removes that membership and its saved policies.

Peers lists discovered node IDs and display names. Names may be shared by several nodes. Drag a header divider to change its column width, or double-click it to fit the content. A row without a preferred direct path does not establish that the peer is currently reachable by relay.

A peer or Moon capability check sends only a handshake. The desktop app remembers a positive reply for up to one minute and other results for up to ten seconds. Changing network authorization invalidates affected results on refresh. Expiry alone sends no probes. Use **Check support** to retry.

Use **Speed test** on a supported peer or on a specific Moon endpoint to measure latency, jitter, and throughput. A Moon endpoint test keeps the selected TCP or UDP endpoint for the measurement. Use **Settings → Respond to speed tests** to control whether your node accepts requests from eligible peers.

Set the name your node reports from **Settings → Node display name**. Select a peer and choose **Set local alias** for a label visible only on this device. Clear an alias to use the peer's reported name again.

**Network IP** shows the first known controller-certified address. An ellipsis indicates additional addresses. Select the address chip to see the full addresses and their network IDs. A blank entry means the client has no currently valid address credential for that peer.

The Diagnostics tab shows the local service and overlay state, saves or copies a JSON report, and runs a single connectivity test through a selected overlay interface. A report omits authentication links. Without a TCP port, the test sends one ICMP echo. With a TCP port, it attempts one connection.

The Peers tab shows Moon endpoint badges alongside each orbit. Select a badge to inspect its configured URL, resolved addresses, and most recent result. A green badge requires an authenticated reply from the expected root. A yellow badge indicates either a running test or a TCP connection whose Moon identity was not verified. Gray indicates that no result is available. **Refresh** updates both lists and tests the endpoints of loaded Moon definitions. The endpoint dialog can test a single Moon. Android offers the same controls while its VPN service is running. Ordinary peer latency reflects the latest measured path round trip.

Use the running switch and **Restart service** in Diagnostics for immediate service operations. Settings → System service controls the machine’s boot policy. Settings → Desktop app controls whether RustTierOne starts in the tray when the current account signs in. You can choose this at first launch. Linux writes an XDG Autostart file, Windows adds a current-user Startup shortcut, and macOS uses a Login Item that may need approval in System Settings.

Settings also contains appearance and desktop authorization. Choose the system, light or dark theme without changing network state. Moon orbits sit above the discovered peer table, with a shortcut from Settings. To orbit a Moon, enter its seed node ID first. Leave the optional Moon ID empty to use the same numeric ID as the seed, or enter the full custom Moon ID. You can import a trusted signed `.moon` file instead. Pending orbit requests survive daemon restarts.

```sh
rusttier-cli probe 8056c2e21c000001 192.168.50.20
rusttier-cli --json probe 8056c2e21c000001 192.168.50.20 --tcp-port 443
```

## Install and authorize

- **Windows.** Run the English or Simplified Chinese MSI. When prompted, select **Authorize desktop access** and approve UAC with the same administrator account that runs the app. The resulting token belongs to that account in Credential Manager. [Windows installation](windows.md)
- **Linux.** Install `rusttier-desktop` and its matching `rusttier-one` package. With downloaded files, pass both to `apt install`, `dnf install`, or `pacman -U` together. Select **Authorize desktop access** in the app and approve the administrator prompt, or run `sudo usermod -aG rusttier USERNAME`. Membership grants management of all local RustTier networks. Sign out of the desktop session and sign back in. To use the group immediately in a terminal, quit the tray completely, run `newgrp rusttier`, and launch `rusttier-desktop-ui` from that shell.
- **macOS.** The Apple Silicon development package installs RustTierOne in Applications, along with its LaunchDaemon and CLI. Accounts in the local `admin` group can access the management socket. Sign out and back in if your group membership changed. The development installer uses ad hoc app signing. [macOS development package](daemon.md#macos-development-package)

Linux tray visibility depends on the desktop session's support for StatusNotifierItem. The application can also be launched from the app menu. On every platform, `--language en` and `--language zh-CN` override the system language.

## Import ZeroTier settings

Settings shows the automatic **Import from ZeroTier…** offer if local ZeroTier data has a different node identity and RustTierOne has no saved networks. To review and start an import at any time, open **Settings → Migration**. The review lists the source identity, networks, and settings. The importer backs up a different target identity before replacing it. Windows can switch between services during the import. On Linux and macOS, stop both daemons before applying it.
