RustTierOne for Linux

This archive contains the daemon, management CLI and identity tool built for
GNU/Linux. The release binaries are built on Ubuntu 24.04 and require a
compatible glibc and system libraries.

Run the daemon from the extracted directory:

    sudo ./bin/rusttier-one --state-dir /path/to/rusttier-state

In a separate terminal, use the same state directory:

    sudo ./bin/rusttier-cli -D /path/to/rusttier-state info

Use your distribution's RustTierOne packages for systemd service registration,
desktop integration and the desktop access group.

Documentation: https://github.com/BryanHeBY/RustTierOne/blob/main/docs/daemon.md
