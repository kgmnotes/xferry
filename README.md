# xferry

[![CI](https://github.com/kgmnotes/xferry/actions/workflows/ci.yml/badge.svg)](https://github.com/kgmnotes/xferry/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10--3.14-blue.svg)](https://www.python.org/)
![Source version](https://img.shields.io/badge/version-0.5.2-orange.svg)
[![Published package](https://img.shields.io/pypi/v/xferry.svg)](https://pypi.org/project/xferry/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

xferry is an HTTP toolkit for testing Secure Web Gateways on systems you are
authorized to test. Use the web UI to transfer files, try custom HTTP methods,
export request reports and write encrypted notes.

## Try it on your computer

Start locally with Python 3.10–3.14 and [pipx](docs/quick-start.md#install-the-cli).
You can try the UI without a VPS, a domain or a public listener.

```console
pipx install xferry
xferry --version
xferry run --open
```

With the default settings the browser opens <http://127.0.0.1:8080>.
Keep the terminal open while you [send your first file](#send-your-first-file).
Press `Ctrl+C` to stop. Files remain in your [per-user folder](docs/settings.md#files-and-private-state).

The source badge tracks this checkout. pipx installs the published PyPI package,
which can be an earlier version. Check `xferry --help` for installed commands.
For a signed preview, use the [testing channel](docs/testing-channel.md).

## Run on a VPS

To test a gateway, reach xferry from a client whose traffic passes through
that gateway. A loopback transfer only tests your local setup.

Connect to your VPS over SSH. You need a [supported Linux host](docs/managed-hosts.md)
with systemd, Python 3.10–3.14, sudo or root access, and a public IPv4 address.
Review the [public deployment requirements](docs/public-direct.md). Both
TCP ports **80 and 443** must be available to xferry and reachable from outside.
Port 80 is also needed later for certificate renewal.

On Ubuntu or Debian, install pipx if needed.

```console
sudo apt install --no-install-recommends pipx
pipx ensurepath
```

Reconnect your SSH session so the updated PATH takes effect, then install xferry.

```console
pipx install xferry
```

Choose a dedicated folder for uploads and downloads, replacing `/srv/share` below
with your path. Existing files in that folder will be available for download.
New uploads will be saved there. Deleting files in the web UI affects this folder.

```console
xferry setup --backend native --access public --files-dir /srv/share
```

Review the installation plan and confirm it. Setup requests sudo when needed.
It installs a persistent service, obtains a browser-trusted TLS certificate for
an automatic sslip.io address, enables Basic Auth, and starts HTTPS on port **443**.
No domain of your own is required. Setup prints the URL, username, generated
password, and deployment ID. Save those details. The service keeps running after
you disconnect from SSH.

## Send your first file

1. Open the local page or the HTTPS URL printed by setup. For a managed
   service, sign in with the credentials printed during setup.
2. In **Upload**, choose a small test file and press **Send**.
3. Open **Download** and check the saved file's contents. Use the returned
   filename if a file of the same name already existed.

See [Common scenarios](docs/scenarios.md) for request tests, reports,
encrypted notes and recovery after an interrupted transfer.

## Other ways to run

- [Run a private Linux service](docs/quick-start.md#persistent-linux-service)
- [Run a container through setup](docs/quick-start.md#container-through-setup)
- [Develop from source](CONTRIBUTING.md)

## Documentation

- [Quick start and curl examples](docs/quick-start.md)
- [Operations, updates and removal](docs/operations.md)
- [Settings](docs/settings.md) and [CLI reference](docs/cli-reference.md)
- [HTTP and WebSocket API](API.md)
- [Browser automation](docs/frontend-contract.md#workflow-status-for-automation) and [workflow recovery](docs/state-machines.md)
- [Upgrade notes for existing deployments](docs/migration.md)
- [Security policy](SECURITY.md)

[Published documentation](https://xferry.kgmnotes.ru/) · [MIT license](LICENSE)
