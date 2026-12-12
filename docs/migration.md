# Upgrade notes

## Choose the upgrade path

The current controller accepts `config_version = 1` in the INI file's
`[server]` section and schema 2 deployment manifests. The manifest records
the backend and installation ID. An INI file alone cannot identify a
persistent deployment. Unsupported formats require a separate migration.

| Existing installation | Recommended action |
| --- | --- |
| Native or Docker with a valid schema 2 manifest | Keep the installation and update it in place. |
| Retained installation after ordinary uninstall | [Resume the original deployment](operations.md#managed-linux-lifecycle) before changing releases. |
| Pre-0.5.0 managed installation or incompatible schema | Follow the fresh setup procedure below using a separate backup. |
| Foreground server with a current profile | Keep the profile and its data paths. Upgrade the CLI separately and restart the process. |

The first compatible managed release is 0.5.0. The 0.5.1 tag did not reach
public distribution. Skip it when choosing an update or rollback target.
Use only an exact version published for your channel and platform. A version
in source or CLI help does not establish availability.

## Update a compatible deployment

1. Record the controller version with `xferry --version` and the deployment
   identity with `xferry status --instance ID --json`. Take a
   [cold backup](backup-restore.md). For a running deployment, establish
   a healthy baseline with `xferry doctor --instance ID --deep --json`.
2. Install the intended controller separately. For a pipx-managed stable CLI,
   `pipx upgrade xferry` updates the CLI without switching the installed
   service or container. Check its version again.
3. Run `xferry update --instance ID --to VERSION --dry-run` with the deployment
   ID and published target. On native Linux this verifies signed metadata.
   A Docker dry run on the stable channel checks the image reference. Applying
   the update pulls the image and pins its digest.
4. During the maintenance window, repeat the update without `--dry-run`.
   Check the new status, authenticated health and a file round trip. For a
   deliberately stopped deployment, verify health at its next planned start.
   See [update and rollback](operations.md#update-or-roll-back) for activation
   behavior and recovery.

These instructions assume a stable installation. For an opt-in preview, use
the [testing channel procedure](testing-channel.md) and a matching controller.
Updates follow the recorded channel unless explicitly changed. A fresh testing
installation has no saved stable snapshot.

## Replace an incompatible installation

1. Keep the matching old controller and runtime available for recovery. Record
   the active version, paths, owners, permissions and mounts.
2. Stop the old service with its original controller and stop external writers.
   Back up and verify the old configuration, protected authentication file,
   shared folder, notes, encrypted sidecars and certificate state together.
3. Before a fresh native setup, use the old controller's removal procedure to
   remove its managed runtime, configuration and private state **after backing
   them up**. Keep the backup outside `/etc/xferry`, `/opt/xferry` and
   `/var/lib/xferry`. Stopping alone leaves old state that the new native setup
   correctly refuses. If the old removal also deletes its shared folder, restore
   the files into a dedicated external folder before continuing. A fresh Docker
   deployment can instead use a separate bundle and volumes while the old
   deployment stays stopped.
4. Install the current controller and create a fresh deployment using
   `xferry setup --backend native` or `xferry setup --backend docker`. Select an
   explicit shared folder and review the plan.
5. Re-enter the needed settings using the current reference. Verify TLS, Basic
   Auth and a complete upload/download/delete cycle before switching clients.
6. To recover the old deployment, stop the new one and restore the original
   controller, matching runtime and cold backup together. Keep the new
   installation offline until the old deployment is isolated.

## Foreground and legacy commands

For a legacy foreground profile, create a new file with
`xferry config --config /path/to/new-xferry.ini`, then use
`xferry run --config /path/to/new-xferry.ini`. Do not copy old INI keys wholesale.
Encrypted private storage may have its own compatibility requirements; consult
[encrypted transfers](encrypted-transfers.md) before reusing private state.

| Previous interface | Current interface |
| --- | --- |
| `setup --docker` | `setup --backend docker` |
| Persistent operation `--config FILE` | `--instance ID` |
| `uninstall --purge-data` | `uninstall --purge` |
| Backend guessed from a path or filename | Backend recorded in the versioned manifest |
| Old runtime INI inside a Docker deployment | Host-facing operator INI plus generated runtime mapping |
| Implicit conversion of old profiles | Explicit fresh setup and data review |

`--config FILE` selects a foreground profile for `run`, `config` or credentials.
It never selects a container or service. CLI aliases for the previous modes are
removed. [Historical v0.2.0 instructions](archive/0.2.0-installation.md) describe
only that old version.
