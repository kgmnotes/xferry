# Quick start

For a first transfer, install the CLI on your computer, [run it once](#run-once)
and [send a file](#send-a-first-file). No VPS, domain or administrator access
is needed to run the foreground server.

For a persistent service, run setup on the host that will serve your files.
Read the [upgrade notes](migration.md) before replacing an existing installation.

## Install the CLI

xferry supports Python 3.10–3.14. Install pipx once if needed.

| System | Commands |
| --- | --- |
| Debian / Ubuntu | `sudo apt install --no-install-recommends pipx`, then `pipx ensurepath` |
| macOS with Homebrew | `brew install pipx`, then `pipx ensurepath` |
| Windows PowerShell | `py -m pip install --user pipx`, then `py -m pipx ensurepath` |

Open a new terminal after `ensurepath`, then install and check the CLI version.

```console
pipx install xferry
xferry --version
```

pipx installs the [published package](https://pypi.org/project/xferry/).
The [CLI reference](cli-reference.md) follows the source tree, which may be
newer. Check `xferry --help` for available commands. For source builds,
see [Contributing](contributing.md).

### Interactive terminal

Run `xferry` to open the menu. The following controls apply to the 0.5.2 wizard.
Use the arrow keys to choose an action and Enter to continue. Esc goes back
without losing previous answers. Ctrl+C exits the wizard. Numbered shortcuts
select an action. Press Enter to open it. Home/End
and Page Up/Page Down navigate longer lists. In a field, Enter keeps the displayed
value. Typing a new value replaces it. Setup asks for the installation method,
shared folder and access mode, then shows a plan before applying it.
Explicit command-line choices are kept.

Installation and configuration show the current operation and elapsed time,
including the wait for HTTPS readiness. Completed steps remain visible.
After setup, save the displayed URL, username, password and deployment ID.

Use `xferry --plain` for numbered text menus, or `xferry --plain config` for the
plain settings wizard. This also disables animation. `NO_COLOR` disables colors
while keeping keyboard navigation. Unsupported terminals use plain output
automatically. JSON and redirected output do not contain terminal controls.

## Run once

```console
xferry run --open
```

On a fresh installation, open <http://127.0.0.1:8080> if the browser does
not open automatically. The default foreground server listens on loopback
without a password. Keep it running while you [send a file](#send-a-first-file).
If you have a saved profile, check the printed address and access settings.

Press `Ctrl+C` to stop. Files remain in the [per-user folder](settings.md#files-and-private-state).
To share a different folder, choose **one** of these commands. Existing files
will be downloadable and can be deleted through the UI. Use `.` only from a
directory dedicated to sharing.

```console
xferry run --files-dir ~/Shared --open
xferry run --files-dir .
```

Save a foreground profile with
`xferry config --config ~/xferry.ini`; run it again with
`xferry run --config ~/xferry.ini`. Explicit launch options override that profile.
Notes, credentials and certificates stay outside the public folder.

## Persistent Linux service

Use a [supported Linux host](managed-hosts.md) with systemd. Choose **one**
of the private or public setup examples for a new installation. For an
existing service, use [deployment settings](operations.md#configure-a-deployment).
For private access from the host itself, choose a dedicated folder in place
of `/srv/share`.

```console
xferry setup --backend native --access private --files-dir /srv/share
```

Review the plan. The CLI requests sudo when needed, verifies the signed
runtime and starts the service. Setup grants access to an existing folder
without changing its owner. The default native folder is `/var/lib/xferry/files`.
**Save the URL, credentials and deployment ID.** Both native and Docker setup
configure authentication even for private access.

For public access, first check the [HTTPS requirements](public-direct.md).
Allow inbound TCP **80 and 443**, including port 80 for certificate renewal.
Use an automatic address with public IPv4 or point your own domain at the
host. For the latter, replace the example domain and folder below.

```console
xferry setup --backend native --access public --domain files.example.com --files-dir /srv/share
```

If installation fails, check [native setup diagnostics](managed-hosts.md#setup-diagnostics)
before retrying.

## Container through setup

Docker Engine and the Compose plugin must already work for your user.
Choose a dedicated folder that your user can create or manage. This private
example is accessible from the Docker host itself.

```console
xferry setup --backend docker --access private --files-dir ~/xferry-share
```

The wizard starts the deployment and pins the image by digest. Your INI
describes host paths and ports. A separate runtime profile maps these into
the container. [Public setup](public-direct.md) exposes HTTPS on host **443**.

### Check either deployment

Keep the generated manifest, operator INI and secret files. Use a separate
folder per deployment. Replace `ID` with the deployment ID printed by setup.

```console
xferry status --instance ID
xferry doctor --instance ID --deep
```

Ordinary configuration keeps the pinned image. Updates use
`xferry update --to VERSION --instance ID`. [Operations](operations.md) covers
advanced installation, manual Compose and recovery.

## Send a first file

1. Open the local page or the URL printed by setup. For a managed deployment,
   enter the printed username and password.
2. In **Upload**, choose a small test file and press **Send**. Protocol controls
   are available under **Advanced options**.
3. Open **Download**, find the saved name and verify the contents. If a transfer
   was interrupted, [check the folder before retrying](scenarios.md#transfer-files).

For a fresh local foreground server, use a second terminal with Bash and curl.
Check for HTTP 200 and `"health":"ready"`. The `server` field identifies the
running version, which can differ from the CLI version on a managed host.

```bash
curl --fail-with-body --request PING http://127.0.0.1:8080/
```

Send a small text file without creating a local copy.

```bash
printf 'authorized test\n' | curl --fail-with-body \
  -H 'X-File-Name: sample.txt' -H 'Content-Type: text/plain' \
  --data-binary @- http://127.0.0.1:8080/upload
```

Read `file.path` in the JSON response. Replace `/uploads/sample.txt` below
with that exact path. A repeat upload can receive a different name. The
download should print `authorized test`.

```bash
curl --fail-with-body http://127.0.0.1:8080/uploads/sample.txt
```

For either managed backend, use the printed URL and add `--user USER` with
the actual username. curl prompts for the password. For a private service,
run curl on that host. For public HTTPS, keep certificate verification enabled.

## Stop, reinstall and remove

Use `Ctrl+C` for a foreground run. For a service or container, choose the
action you want. Uninstall takes effect immediately.

| Action | Command |
| --- | --- |
| Stop temporarily | `xferry stop --instance ID` |
| Start again | `xferry start --instance ID` |
| Remove the runtime and retain data | `xferry uninstall --instance ID` |

Uninstall retains configuration, credentials, files, notes and certificate
state. Reinstall with `xferry setup --backend native --instance ID` or use
`docker` for the corresponding deployment.

Purge can permanently remove private data needed to decrypt retained files.
Take a [backup](backup-restore.md) first. Preview the operation separately.

```console
xferry uninstall --instance ID --purge --dry-run
```

Check the [removal details](operations.md#remove-a-deployment). Older controllers
may only validate the request. To proceed interactively, run
`xferry uninstall --instance ID --purge` and confirm. Scripts must pass `--yes`.

Successful purge removes the manifest and registry entry. It preserves
the shared folder, including the native default `/var/lib/xferry/files`.
Private state directories or volumes can be deleted in full, including
files you added yourself. Review any reported exceptions.

Removing the CLI alone leaves running deployments in place. When you no longer
need the controller, remove a pipx installation with `pipx uninstall xferry`.
If you used a virtual environment, use its package manager instead.

## Try an unreleased build

Use the opt-in [testing channel](testing-channel.md) for a hash-pinned TestPyPI
wheel, signed native runtime or Docker preview. The guide covers local trials,
clean installation, updates and rollback before a stable release.
