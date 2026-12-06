RustTierOne static Linux service

This archive contains one statically linked musl executable for the CPU
architecture in the archive name. It includes the management CLI and identity
tool. Install it alongside the Linux TUN/TAP driver for your device.

Run the daemon with an explicit state directory on a persistent filesystem:

    sudo ./bin/rusttier-one --state-dir /path/to/rusttier-state

In a separate terminal, use the same directory with the built-in CLI:

    sudo ./bin/rusttier-one -q -D /path/to/rusttier-state status
    sudo ./bin/rusttier-one -q -D /path/to/rusttier-state join NETWORK_ID
    ./bin/rusttier-one -i --help

On OpenWrt, the TUN/TAP driver is provided by kmod-tun. Use a persistent
directory such as /etc/rusttier-one for the node identity and network state.

Documentation: https://github.com/BryanHeBY/RustTierOne/blob/main/docs/daemon.md
