# Operations

## Portable lifecycle

`xferry run` reads the saved foreground profile. Explicit launch options override
it. Stop with `Ctrl+C`. After changing the profile, restart the process.
Use `xferry config --config FILE` to edit another foreground profile.

For a pipx installation, upgrade the CLI with `pipx upgrade xferry`.
To remove the CLI, use `pipx uninstall xferry`. The files and private-state
directories survive removal.

## Managed Linux lifecycle

Native services on [supported hosts](managed-hosts.md) and generated Docker
deployments share the commands below. Run them as the operator who created
the deployment. The CLI requests sudo for privileged native operations.
Use the deployment ID from setup in place of `ID`. If only one deployment
is registered, `xferry status` shows its ID. For multiple deployments, select
one interactively or supply `--instance ID` explicitly in scripts.

```console
xferry status --instance ID --json
xferry doctor --instance ID --skip-network --json
xferry logs --instance ID --lines 100
```

Read `state.state` in the status result before making a change.

| State | Next step |
| --- | --- |
| `running` | Check authenticated readiness with `xferry doctor --instance ID --deep --json`. |
| `stopped` | Use `xferry start --instance ID` when ready to serve. A stopped deployment can pass local diagnostics. |
| `retained` | Check the saved configuration and credentials. Use `xferry setup --backend native --instance ID --dry-run` or `xferry setup --backend docker --instance ID --dry-run` on the original channel, then repeat without `--dry-run` to resume. |
| `incomplete` or `broken` | Inspect the reported detail and logs. Check the unit or Compose bundle and restore missing files from a consistent backup before retrying. |
| `absent` | `xferry status` found no deployment. Check the operator account and manifest location before creating another deployment. |

For a retained testing build, use its matching preview controller and include
`--channel testing` during setup. See [testing recovery](testing-channel.md).
Use `xferry stop --instance ID` to take a service offline without removing it.
After `xferry restart --instance ID`, check readiness again.

### Configure a deployment

`xferry config --instance ID` opens the settings wizard. Scripted changes
validate the entire result and apply automatically if the server is running.

```console
xferry config set max_size_mb=200 --instance ID --dry-run
```

Review the preview before applying the change.

```console
xferry config set max_size_mb=200 --instance ID
xferry config check --instance ID
```

If activation fails, xferry attempts to restore the previous configuration.
Check the result and run diagnostics if restoration is incomplete. A stopped
server stays stopped. A native folder change leaves existing files in place
and is refused when encrypted upload journals exist. Docker requires an
explicit storage migration. Keep encrypted payloads and sidecars together.

### Update or roll back

Check the [upgrade notes](migration.md) and take a [cold backup](backup-restore.md).
Replace `VERSION` with an exact published version. These examples assume a
single deployment. Add `--instance ID` when selecting one of several.

```console
xferry update --to VERSION --dry-run
```

Confirm the preview matches the intended deployment and version before applying.

```console
xferry update --to VERSION
xferry status --json
xferry doctor --deep --json
```

Native activation restarts the service to verify authenticated, exact-version
health, even when it was initially stopped. On success it restores the prior
running or stopped state. Account for that brief startup during maintenance.
Docker keeps a stopped deployment offline. Verify it after the next start.

If recovery requires a previous runtime, check the retained target first with
`xferry rollback --instance ID --dry-run --json`. For a versioned target,
run `xferry rollback --instance ID --to VERSION` with that verified version.
A custom Docker image can have a null `details.target`. Verify the retained
digest in `details.image` and run `xferry rollback --instance ID` without
`--to` in that case. Repeat the health checks. A fresh installation may
have no rollback target. Rollback cannot restore deleted files, notes or
credentials.

### Remove a deployment

`xferry uninstall --instance ID` removes the runtime or Compose project and
keeps the profile, credentials, files, notes and certificates for reuse.
The retained deployment still has an ID and can be purged separately.

**Purge can destroy private data.** Back up first. Even when ciphertext
survives in the shared folder, losing the private encrypted upload journals
can make it unusable. Review `xferry uninstall --instance ID --purge --dry-run`
before using `--purge --yes`. Interactive purge asks for confirmation unless
`--yes` is present. Noninteractive and JSON purge require `--yes` to apply.

Successful purge removes the manifest and registry entry. It keeps the
shared folder, including the native default `/var/lib/xferry/files`. Review
`details.retained` for cleanup exceptions. A modified unit or Compose file
can block removal. Changed tracked files can remain, and the native service
account can remain when retained files need its identity.
If you installed the controller separately, keep it until you have finished
managing all deployments. You can then remove it with pipx or its package manager.

### Reading results from scripts

The following result fields describe the 0.5.2 controller. Check
`xferry --version` before relying on them. For example, 0.5.0 accepts
`--dry-run` for uninstall but does not return an itemized removal plan.

Use `xferry uninstall --instance ID --purge --dry-run --json` to review the
selected deployment. Compare `plan.removes`, `plan.retains` and `plan.uncertain`.
The last group includes resources whose disposition depends on later checks,
such as a service account still needed by retained files. A preview neither
grants approval nor reserves resources. If `details.code` is
`removal_plan_changed`, review the new inventory. For `uninstall_blocked`,
check ownership and run the suggested diagnostics before trying again.

When a managed change is interrupted during application, exit code `130` and
`details.code` of `operation_interrupted` mean that some effects may already
have occurred. Follow `details.next_actions`. Inspect `xferry status --instance
ID --json` and `xferry doctor --instance ID --json` before retrying. For a
portable profile run `xferry config check --config FILE`. Canceling at a
prompt before applying leaves the operation unstarted.

For a release switch, compare the reported `before`, `target`, `active` and
`rollback` fields in `details`. Restoration can be `not_needed`, `restored` or
`incomplete`. Treat an unknown active version or incomplete restoration as
requiring inspection. Progress messages alone never prove activation.

## Container lifecycle

For a deployment created by `xferry setup --backend docker`, use the same
lifecycle and configuration commands. The bundle directory and its manifest
must belong to the operator and disallow group and other writes. Avoid symlinks
in bundle paths. Keep the protected host auth file and persistent volumes.
Configuration edits preserve the pinned image. Ordinary rollback selects a
retained image digest. Returning from a preview to the saved stable snapshot
also restores that snapshot's configuration.

For a reviewed image built outside the public release registry, select its
immutable digest explicitly with `xferry setup --backend docker --image
REPOSITORY@sha256:DIGEST`. This is an operator option for matching source or
candidate builds; it cannot be combined with `--to`. Setup verifies the image's
actual repository digest before creating the deployment.

Use `xferry setup --backend docker --output /absolute/path/to/bundle` when creating
another deployment for the same user. The output directory is an explicit
creation destination; later operations select the recorded `--instance ID`.

### Advanced Compose access

`xferry setup --backend docker` prepares the protected authentication file,
operator profile, runtime mapping and Compose bundle together. Its image is
pinned as `ghcr.io/kgmnotes/xferry@sha256:DIGEST`. The generated bundle is the
single deployment definition and contains the same project name used by the
management CLI. Use that file directly so manual commands manage the existing
containers and volumes.

For direct Compose access, replace `/srv/xferry/deployment` below with the
bundle location printed by setup. Start the project with the generated file.

```console
docker compose -f /srv/xferry/deployment/compose.yaml up -d
```

To remove its containers and keep the named volumes, use the same file.

```console
docker compose -f /srv/xferry/deployment/compose.yaml down
```

The file belongs to the existing setup bundle. Health checks use the generated
TLS hostname and read
the mounted authentication secret. Keep using `xferry config --instance ID` to
change settings so the operator profile, compiled runtime and ownership receipt
stay consistent. Independent edits are detected and preserved for review.

`down` keeps named volumes. Adding `--volumes` deletes them and is destructive.
The Compose files under `examples/docker/` build a source checkout for development.

## Data layout

Use a dedicated shared folder for each persistent instance. Two deployments
cannot share the same folder, overlapping trees or another path to the same
directory. A retained installation keeps its folder claim for reinstall.
For ordinary files, a successful purge releases that claim and keeps the
external shared files. For encrypted files, preserve the private journals
and storage binding with the ciphertext. Rehearse [backup and restore](backup-restore.md)
before removing anything. A fresh deployment cannot use the ciphertext alone.

`files_dir` is the exact folder exposed through `/uploads/`. Existing files and
new uploads share that folder. Hidden `.xferry-encrypted/` payloads are managed
through the encrypted-transfer API, not ordinary file listing or clear-all.

Private state holds `notes/`, `.xferry/encrypted-uploads/` sidecars,
`.xferry/artifacts/` ownership receipts and TLS state.
It is selected automatically outside the public folder. Native installation
keeps configuration in `/etc/xferry`, releases in `/opt/xferry`, and durable state
in `/var/lib/xferry`. Docker keeps notes, encrypted sidecars and ACME state in
one named data volume mounted at `/data`, plus a separate derived secrets volume.
The operator INI does not invent a host `state_dir`. `xferry status --instance ID
--json` reports the actual backup volume in `details.state_storage.name`; config
inspection displays `Docker volume NAME` and runtime root `/data`. See
[Settings](settings.md#files-and-private-state) for platform defaults.

On Linux, setup can grant the runtime access to an existing folder through
POSIX ACLs. It does not recursively change existing files. Check access as the
native service user or Docker UID 10001 if older files cannot be read. Purge
restores a recorded ACL only when the directory identity and ACLs still match
the original grant.

At startup xferry 0.5.2 removes leftover generated pages only when a private receipt
matches the files directory, filename and file identity. Files from older
versions, restored copies and replacements can lack a matching receipt. A
warning gives the count without disclosing names. Review files named
`smuggle_<16 lowercase hex digits>.<extension>` in the shared folder. Keep any
file you cannot identify. Unverified files remain ordinary shared content,
count toward general upload limits and do not consume the temporary quota.
Explicit file deletion and clearing the shared folder still apply to them.
Keep private state separate from the share and avoid concurrent external
changes during cleanup.

Back up configuration, protected auth files, files, private state and ACME
material together. Restore these consistently before starting the server.
Notepad ciphertext does not include the browser's recovery key.
Follow the [cold backup and restore procedure](backup-restore.md), including
offline validation before starting encrypted storage on a replacement disk.

Encrypted uploads are disabled by default. Enable them with `xferry config set
encrypted_uploads=true` or the wizard. See [Encrypted transfer operations](encrypted-transfers.md)
for retention, browser recovery, consistent backups and the optional resource smoke.

## Capacity

`max_size_mb` bounds one request. `body_memory_budget_mb` is a separate admission
budget for buffered request bodies. Its automatic value is one eighth of the
available RAM/cgroup memory limit, bounded to **32–128 MiB**. It is not an RSS
ceiling. Large encrypted transfers stream chunks; their plaintext limit is
configured separately.

Runtime capacities are independent. The defaults admit **32 TCP connections**,
**2 TLS handshakes**, **4 short computations** (`workers`), **4 transfers** and
**8 WebSocket connections**. Authentication admits **16 total checks**, including **2 active verifications**;
the others wait for an active slot. Increasing `workers` changes short-computation
capacity; it does not increase all connection or authentication limits. Idle
keep-alive connections expire after **5 seconds**.

The upload byte quota, file-count quota and free-space reserve apply to the
selected files folder. Temporary SMUGGLE artifacts and notes have separate
limits. Public mode requires finite upload capacity or an explicit declaration
that external quotas enforce it. Read [the setting descriptions](settings.md)
for units, zero/automatic behavior and dependencies.

## Health and diagnostics

`xferry status` reports observed service state. `xferry doctor --deep` adds
an authenticated local check for a running deployment. Require
`state.health` to be `healthy` in the JSON result. `not_checked` can mean
the server was stopped or network checks were skipped. An authenticated
`PING /` must return HTTP 200 and `"health":"ready"`. Check the public URL
from a client as well. Exercise a small upload/download/delete
cycle after an update or restore. `xferry config show --all` reports resolved
settings and their sources; it does not print passwords.

Use `xferry credentials reset --instance ID` to rotate a managed password.
A successful reset without `--json` displays the generated password once.
For a stopped server, verify the new credentials after its next start.
JSON output omits the password. Automation with appropriate permissions can
read the protected auth file, normally `/etc/xferry/auth` for native setup
or `secrets/xferry_auth` in the Docker bundle. Keep its contents out of logs.

## Public services

Use `access=public`, file-backed Basic Auth and browser-trusted HTTPS. Setup
prepares these together. See [Public deployment](public-direct.md) for ports,
Host admission, proxy behavior and external controls.

Built-in ACME certificates renew in the running process without interrupting
active transfers. Keep inbound HTTP-01 port 80 reachable. Failed renewals retain
the active certificate and retry with backoff. For externally managed PEM
certificates, restart after replacing their files.
