# Public deployment

For a local trial, follow [Run once](quick-start.md#run-once). Before opening
a public listener, review the [external exposure baseline](security.md#external-exposure-baseline)
and, for an existing service, the [upgrade notes](migration.md).
Use a dedicated folder. People with access to the service can download or
delete existing files there.

## HTTPS requirements

Native and Docker setup offer an automatic address or your domain on host
port **443**. The table describes the corresponding `https_mode` settings and
the separate option for operator-managed certificates. Configure `files` in
the profile. The setup wizard only offers the two automated choices.

| Mode | What you provide |
| --- | --- |
| `auto` | A public IPv4 address; setup uses an sslip.io hostname. Auto-detection can be overridden with `public_ip`. |
| `domain` | A DNS hostname pointing to this host. Set `domain`; `email` is optional. |
| `files` | A PEM certificate and matching key, plus admitted hostnames in `allowed_hosts`. Renew them with your certificate manager. |

For `auto` and `domain`, inbound TCP 80 must reach the ACME challenge listener for
issuance and renewal. The chosen HTTPS port must also be reachable. An occupied
port or NAT mapping needs to be resolved before setup can complete. The
`acme_http_port` setting changes the internal listener; ACME still connects to
public port 80. `acme_server=staging` is for tests and produces certificates that
browsers do not trust. `self-signed` is suitable for lab/private use.

## Install on the server

Install the [CLI](quick-start.md#install-the-cli) on the server. Run
`xferry setup --backend native` for a systemd service or
`xferry setup --backend docker` for a container and select Public.
For your own domain, replace both the hostname and the folder in this example.

```console
xferry setup --backend native --access public --domain files.example.com --files-dir /srv/share
```

Review the setup plan and save the printed URL, username, password and
deployment ID securely. Use that ID in place of `ID` below.

## Review configuration

```console
xferry config check --instance ID
xferry config show --all --instance ID
xferry config explain allowed_hosts --instance ID
xferry doctor --instance ID --deep
```

Public mode requires trusted HTTPS, protected file-backed authentication,
working request-authority admission, finite upload capacity and enabled body and
stream timeouts. It rejects wildcard browser CORS. Use the generated defaults,
then adjust only limits needed for the workload. All settings and examples are
listed in [the reference](settings.md). Change the deployment with
`xferry config --instance ID`.

`allowed_hosts` admits HTTP Host names/IPs, independently of CORS origins.
INI/environment values use whitespace; CLI `--allowed-host` can be repeated.
Each source replaces the lower-precedence list. Empty means automatic admission
from listener/certificate names. Explicit lists must include the ACME hostname.
With supplied certificates on a wildcard listener, set the list explicitly.
URLs, ports, CIDRs and wildcards are not host entries.

## Network and verification

Limit access with a firewall or reverse proxy. Set connection/time limits and
hard disk/process quotas appropriate to the host; monitor free space and health.
The application uses the direct TCP peer for authentication throttling and
loopback checks. `Forwarded`, `X-Forwarded-For`, and `X-Real-IP` do not grant a
trusted client identity.

For manually managed containers, pin a release version or
`ghcr.io/kgmnotes/xferry@sha256:${XFERRY_DIGEST}` and retain configuration and
volumes. The generated deployment already pins its image.

Probe from another network with normal certificate verification. Replace
`USER` and the example URL with the setup values. curl prompts for the password.

```console
curl --fail-with-body --user USER --request PING https://files.example.com/
```

Require HTTP 200 and `"health":"ready"`, then [send and retrieve a small file](quick-start.md#send-a-first-file).
To rotate the password, use `xferry credentials reset --instance ID`, save the
new credentials and repeat the health check.

For recovery, preserve data and use [managed rollback](operations.md#update-or-roll-back) or the previous tested
manual image digest/configuration. Restore traffic after authenticated health
and file operations pass. See [Operations](operations.md).
