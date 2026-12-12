# xferry

xferry lets you transfer files, inspect HTTP requests and export results when
testing a Secure Web Gateway. Start on your computer to learn the interface.
To test a gateway, use a client whose route to the server crosses that gateway.

!!! warning "Authorized testing only"
    Use systems and data you own or are authorized to test. Before exposing a
    service, review the [security policy](security.md#external-exposure-baseline).

## Start here

- [Install with pipx](quick-start.md#install-the-cli) and [run locally](quick-start.md#run-once)
  without a VPS or domain. [Send a file](quick-start.md#send-a-first-file) in the browser or with curl.
- [Run a Linux service](quick-start.md#persistent-linux-service) on a
  [supported host](managed-hosts.md) or [start a container](quick-start.md#container-through-setup).
- [Set up public HTTPS](public-direct.md) or [use a temporary SSH tunnel](disposable-ssh-tunnel.md).

Check the installed CLI with `xferry --version` and the running server with
[`PING`](api.md#ping). The source tree can be ahead of the
[package on PyPI](https://pypi.org/project/xferry/). The
[testing channel](testing-channel.md) offers opt-in previews.

## Use and maintain xferry

| Goal | Guide |
| --- | --- |
| Run method checks and transport experiments, export results or work with notes | [Common scenarios](scenarios.md) |
| Resume an encrypted upload or recover a download | [Encrypted transfers](encrypted-transfers.md) |
| Choose a shared directory or find private data | [Settings and files](settings.md#files-and-private-state) |
| Check a deployment, update it or roll back | [Operations](operations.md) and [upgrade notes](migration.md) |
| Protect data or recover a deployment | [Backups](backup-restore.md) and [incident response](incident-response.md) |

## Automate and develop

- Use the [CLI reference](cli-reference.md) and [HTTP and WebSocket API](api.md)
  to script checks.
- Read [browser workflow status](frontend-contract.md#workflow-status-for-automation)
  before invoking an action. The [state machine map](state-machines.md) describes
  transitions, recovery and tests.
- Start with the [developer guide](developer-guide.md) for source navigation.
  See the [architecture](architecture.md) and [decision records](ADR/README.md)
  for design constraints.
