# Disposable SSH tunnel

This procedure publishes a loopback xferry process through a temporary reverse
SSH tunnel. Use it only for an authorized, short-lived test. The tunnel
provider terminates public TLS and may observe credentials and transferred
content.

!!! warning "Use test data"
    Create unique file-backed credentials, set finite quotas, and stop both
    processes after the test. A tunnel does not provide the complete
    [external exposure baseline](security.md#external-exposure-baseline).

## Prepare the local process

Use a fresh local account or a disposable VM with [xferry installed](quick-start.md#install-the-cli).
Check that port 8080 is free and no existing `XFERRY_*` settings override
the test profile. The following commands use Bash, Python 3 and a new
private directory. Stop if any preparation step fails.

```bash
umask 077
XFERRY_TUNNEL_DIR=$(mktemp -d /tmp/xferry-tunnel.XXXXXXXX) &&
  mkdir "$XFERRY_TUNNEL_DIR/data" &&
  printf '[server]\nconfig_version = 1\naccess = private\n' > "$XFERRY_TUNNEL_DIR/xferry.ini" &&
  python3 -c 'import secrets; print("xferry:" + secrets.token_urlsafe(24))' \
    > "$XFERRY_TUNNEL_DIR/auth" &&
  printf 'Test directory: %s\n' "$XFERRY_TUNNEL_DIR"
```

Keep the printed path for the second terminal. The credentials are in
`auth` outside the shared `data` folder. Inspect them only in a private
terminal. Use the same profile for every launch in this test.

```bash
xferry run \
  --config "${XFERRY_TUNNEL_DIR:?}/xferry.ini" \
  --host 127.0.0.1 \
  --port 8080 \
  --files-dir "$XFERRY_TUNNEL_DIR/data" \
  --auth-file "$XFERRY_TUNNEL_DIR/auth" \
  --max-size 32 \
  --upload-storage-limit 256 \
  --upload-file-limit 128 \
  --upload-reserve-free 512 \
  --note-storage-limit 64 \
  --note-count-limit 256 \
  --workers 4 \
  --max-websocket-connections 2 \
  --body-memory-budget 64
```

Leave the terminal open.

## Start the tunnel

In a second terminal, set `XFERRY_TUNNEL_DIR` to the exact path printed
during preparation. Use a provider approved for the engagement. This example
uses Optimistix Tunnel.

```bash
ssh -F /dev/null -tt -p 1122 \
  -R 80:127.0.0.1:8080 \
  -o ExitOnForwardFailure=yes \
  -o ConnectTimeout=10 \
  -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 \
  -o UserKnownHostsFile="${XFERRY_TUNNEL_DIR:?}/known_hosts" \
  -o GlobalKnownHostsFile=/dev/null \
  -o StrictHostKeyChecking=accept-new \
  user@ssh.optimistixtunnel.com
```

Check the assigned HTTPS URL against the provider's expected domain. Stop
only xferry and append the following options to the original launch command.
Replace the example hostname in both places with your assigned hostname.

```bash
--allowed-host 127.0.0.1 --allowed-host localhost \
  --allowed-host assigned-name.otnl.link \
  --cors-origin 'https://assigned-name.otnl.link'
```

The host list admits the forwarded HTTP `Host` and retains local access.
It replaces automatic host admission. Browser mutations also require the
exact HTTPS origin. See [host validation](public-direct.md#review-configuration).

Do not use a wildcard origin. It permits read-only CORS but does not authorize
uploads, deletion, NOTE, SMUGGLE, Advanced requests, or WebSocket notes.

## Stop and remove

Stop SSH first, then the foreground server with `Ctrl+C`. In the original
terminal, check which paths belong to this test before removing anything.

```bash
xferry config show --all --config "${XFERRY_TUNNEL_DIR:?}/xferry.ini"
```

Private state is tied to the absolute profile path. Selecting a new files
folder alone does not isolate notes or transfer journals. Review the private
state location separately from the printed test directory. After saving any
required evidence, remove only the verified test files and credentials or
discard the isolated VM. Never delete a shared parent directory.
