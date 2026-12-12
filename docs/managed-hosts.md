# Managed Linux support

The table applies to `xferry setup --backend native`. Use a host with systemd
and root or sudo access. Run the CLI as the operator who manages the service.
It requests elevation for privileged operations.

A [foreground run](quick-start.md#run-once) requires neither systemd nor root.
[Docker setup](quick-start.md#container-through-setup) requires access to
Docker Engine and the Compose plugin.

<!-- BEGIN GENERATED: xferry-contracts/managed-hosts -->
| Distribution | Architecture | Init system |
| --- | --- | --- |
| `ubuntu 22.04` | `x86_64` | `systemd` |
| `ubuntu 22.04` | `aarch64` | `systemd` |
| `ubuntu 24.04` | `x86_64` | `systemd` |
| `ubuntu 24.04` | `aarch64` | `systemd` |
| `ubuntu 26.04` | `x86_64` | `systemd` |
| `ubuntu 26.04` | `aarch64` | `systemd` |
| `debian 12` | `x86_64` | `systemd` |
| `debian 12` | `aarch64` | `systemd` |
| `debian 13` | `x86_64` | `systemd` |
| `debian 13` | `aarch64` | `systemd` |
<!-- END GENERATED: xferry-contracts/managed-hosts -->


## Setup diagnostics

- If the installer reports `xferry bounded release download failed`, check
  available disk space and HTTPS access to GitHub release assets. Each curl
  attempt allows 15 seconds to connect and 60 seconds overall, with up to
  three retries for transient failures. Check the exact release and network
  path before retrying. Keep signature and size verification enabled.
- If a fresh host reports ambiguous installation state, check for an existing
  installation and inspect ownership and permissions on system directories
  such as `/opt` and `/usr/local/bin`. A world-writable parent directory can
  make the installation unsafe. Have the host administrator correct the
  specific issue. Preserve any existing files and deployment records.
- After an interrupted setup, check `xferry status` and the
  [deployment state](operations.md#managed-linux-lifecycle) before starting
  another installation.
