# Settings and files folder

## Choose what to configure

Run the commands as the user who owns the profile or created the deployment.
Choose one target explicitly, especially in scripts.

| Target | Open the wizard | Apply changes |
| --- | --- | --- |
| Foreground profile | `xferry config --config ~/xferry.ini` | Start or restart with `xferry run --config ~/xferry.ini`. |
| Native service or Docker deployment | `xferry config --instance ID` | Use the ID printed by setup. xferry applies changes to a running instance and leaves a stopped instance stopped. |

`--config FILE` always selects a foreground profile, even if the path points
inside a deployment. Use `--instance ID` for installed servers so xferry can
validate the manifest and update backend resources. See [Operations](operations.md#configure-a-deployment)
for an example.

### Check a foreground profile

For a ready-to-use example with a separate port and files folder, see the
[local preview profile](testing-channel.md#try-a-preview-locally). The stable
CLI uses the same INI format. Replace `xferry-preview` with `xferry`.

`xferry config explain files_dir` works before you create a profile.
For the example below, use the wizard to save `~/xferry.ini` first.
Inspect the effective values, preview the change and review it before applying.

```console
xferry config show --all --config ~/xferry.ini
xferry config explain files_dir --config ~/xferry.ini
xferry config set max_size_mb=200 --config ~/xferry.ini --dry-run
```

If the preview matches your intent, save and validate the file.

```console
xferry config set max_size_mb=200 --config ~/xferry.ini
xferry config check --config ~/xferry.ini
```

The interactive editor in 0.5.2 groups settings by topic and supports search
and path completion. Esc returns without discarding other draft changes.
Review the pending changes before saving. Use `xferry --plain config` for
numbered menus. See [Interactive terminal](quick-start.md#interactive-terminal)
for keyboard controls and terminal compatibility.

## Files and private state

`files_dir` is the exact directory for existing downloadable files and new
uploads. With `/srv/share`, a new `example.txt` lands at `/srv/share/example.txt`.
If that name is taken, use the saved path returned in `file.path`. Upload,
download and deletion use this same folder, including manually placed files.
The HTTP prefix stays `/uploads/`, regardless of the folder's name.

```console
xferry run --files-dir /srv/share
xferry run --files-dir .
```

The second command explicitly shares the current directory. Use it only if
all its files may be downloaded, changed or removed. Defaults are
stable and independent of the launch directory:

| Installation | Default files folder |
| --- | --- |
| Linux foreground | `$XDG_DATA_HOME/xferry/files`, otherwise `~/.local/share/xferry/files` |
| macOS foreground | `~/Library/Application Support/xferry/files` |
| Windows foreground | `%LOCALAPPDATA%\xferry\files` |
| New native Linux service | `/var/lib/xferry/files` |
| Docker setup | The host folder shown and saved by its wizard, mounted directly into the container |

The wizard saves absolute paths and checks access without changing ownership
of an existing shared folder. Selecting another folder does not copy old files.
Private notes, encrypted-transfer sidecars and TLS material live separately in
automatically selected state. `config show --all` includes effective automatic
paths and limits. Preserve this state with its file payloads when backing up or
migrating encrypted transfers. Hidden encrypted payloads inside the files folder
are handled by their own API and excluded from ordinary file actions.

Before replacing an older installation, check the [upgrade path](migration.md).
Upgrading the CLI alone leaves the stored files in place.

## Choose a mode

- `access=private` defaults to loopback. Foreground authentication is optional. Native and Docker setup generate credentials.
- `access=public` requires HTTPS, file-backed authentication and bounded resources.
- `access=lab` allows intentional HTTP experiments. Review the listener before using it.

`https_mode` selects `off`, `auto`, `domain`, `files`, or `self-signed`.
`log_level` selects `warning`, `info`, or `debug`; `log_format` selects `text` or
`json`. Passwords belong in a protected auth file. The credentials action creates
or resets them; `--open` is a launch-only option.

## Value sources

Precedence is built-in defaults, access-mode defaults, explicit INI, environment,
then explicit launch options. A plain `xferry run` loads the saved foreground
profile. Use `xferry run --config FILE` for another one. `config show` identifies
sources and redacts secrets. Service configuration inspection does not inherit
your interactive shell's environment; external service/container overrides must
be managed by their owner.

All runtime changes take effect in a new process. The wizard and `config set`
handle installed-server restarts and health checks automatically. Preview
scripted changes with `xferry config set KEY=VALUE --dry-run`. Setup owns
instance paths, secrets and container mounts. Changing an application
setting does not update the CLI package or image.

## Complete reference

The following entries are generated from the CLI's setting metadata. A blank or
`null` default means automatic/unset as described in that entry. Installation
profiles write their own explicit paths, HTTPS and resource defaults. MiB is
1,048,576 bytes; KiB is 1,024 bytes.

<!-- BEGIN GENERATED: xferry-contracts/settings-reference -->
### server

#### `config_version`

Explicit configuration format version

Default: `1`. Exactly 1

Older formats are refused without changes

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
```

Environment: `XFERRY_CONFIG_VERSION`.

#### `state_dir`

Private state root containing notes, transfer state and ACME

Default: `"not set"`. Separate from files_dir

Empty uses a stable profile-specific directory. Docker uses its owned private volume.

Applies to: foreground/native; Docker state volume is reported by status and doctor. Change: restart.

```ini
[server]
config_version = 1
state_dir = /var/lib/xferry
```

Environment: `XFERRY_STATE_DIR`; launch: `--state-dir`.

#### `access`

Who can reach the server. Public mode always enforces verified HTTPS, file-backed access and finite limits.

Default: `"private"`. private, public, lab

Public mode defaults to automatic HTTPS; private binds loopback.

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
access = public
```

Environment: `XFERRY_ACCESS`; launch: `--access`.

#### `log_level`

How much diagnostic information the server records.

Default: `"info"`. warning, info, debug

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
log_level = info
```

Environment: `XFERRY_LOG_LEVEL`; launch: `--log-level`.

#### `log_format`

Whether logs are readable text or structured JSON.

Default: `"text"`. text, json

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
log_format = text
```

Environment: `XFERRY_LOG_FORMAT`; launch: `--log-format`.

#### `host`

Address the server listens on. Private mode accepts only loopback; public defaults to all interfaces.

Default: `"127.0.0.1"`. An IP address or hostname; private requires localhost or a loopback IP

Default: 127.0.0.1 for private/lab, 0.0.0.0 for public.

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
host = 127.0.0.1
```

Environment: `XFERRY_HOST`; launch: `-H`, `--host`.

#### `port`

Listen port

Default: `8080`. Minimum 1; maximum 65535

Default: 8080 for private/lab, 443 for public. Open this port in the host firewall when sharing.

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
port = 8080
```

Environment: `XFERRY_PORT`; launch: `-p`, `--port`.

#### `files_dir`

Exact folder for downloadable files and new uploads. Existing files in this folder are available too.

Default: platform user data folder (see the table above). A readable and writable directory

If omitted, uses the stable per-user xferry/files folder. Relative paths resolve from the launch directory. Private state and configuration must be outside it.

Applies to: all; installation-owned mappings use the files-folder action. Change: files-folder workflow; updates the service or container mapping.

```ini
[server]
config_version = 1
files_dir = /srv/share
```

Environment: `XFERRY_FILES_DIR`; launch: `--files-dir`.

#### `encrypted_uploads`

Enable resumable browser-encrypted large-file transfers

Default: `false`. true or false

Encrypted transfers require a body budget for two encrypted chunks.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
encrypted_uploads = true
```

Environment: `XFERRY_ENCRYPTED_UPLOADS`; launch: `--encrypted-uploads`.

#### `workers`

Maximum concurrently executing short application operations

Default: `4`. Minimum 1

Independent of TCP connections, TLS, authentication, transfers and idle WebSocket sessions. The permit is released before writing a response.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
workers = 4
```

Environment: `XFERRY_WORKERS`; launch: `-w`, `--workers`.

### limits

#### `max_connections`

Maximum admitted TCP connections, including TLS and WebSocket sessions

Default: `32`. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
max_connections = 32
```

Environment: `XFERRY_MAX_CONNECTIONS`; launch: `--max-connections`.

#### `max_tls_handshakes`

Maximum simultaneous TLS handshakes

Default: `2`. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
max_tls_handshakes = 2
```

Environment: `XFERRY_MAX_TLS_HANDSHAKES`; launch: `--max-tls-handshakes`.

#### `max_transfers`

Maximum simultaneous bulk transfers

Default: `4`. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
max_transfers = 4
```

Environment: `XFERRY_MAX_TRANSFERS`; launch: `--max-transfers`.

#### `auth_max_active`

Maximum simultaneous password verifications

Default: `2`. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
auth_max_active = 2
```

Environment: `XFERRY_AUTH_MAX_ACTIVE`; launch: `--auth-max-active`.

#### `auth_max_pending`

Maximum admitted authentication work, including active checks

Default: `16`. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
auth_max_pending = 16
```

Environment: `XFERRY_AUTH_MAX_PENDING`; launch: `--auth-max-pending`.

#### `auth_wait_timeout`

Total authentication queue deadline in seconds

Default: `5.0`; unit: seconds. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
auth_wait_timeout = 5
```

Environment: `XFERRY_AUTH_WAIT_TIMEOUT`; launch: `--auth-wait-timeout`.

#### `tls_handshake_timeout`

TLS queue and handshake deadline in seconds

Default: `5.0`; unit: seconds. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
tls_handshake_timeout = 5
```

Environment: `XFERRY_TLS_HANDSHAKE_TIMEOUT`; launch: `--tls-handshake-timeout`.

#### `admission_wait_timeout`

Request or transfer admission deadline in seconds

Default: `2.0`; unit: seconds. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
admission_wait_timeout = 2
```

Environment: `XFERRY_ADMISSION_WAIT_TIMEOUT`; launch: `--admission-wait-timeout`.

#### `keep_alive_timeout`

Idle HTTP keep-alive timeout in seconds

Default: `5.0`; unit: seconds. Positive finite value

Independent of workers and body memory

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
keep_alive_timeout = 5
```

Environment: `XFERRY_KEEP_ALIVE_TIMEOUT`; launch: `--keep-alive-timeout`.

#### `max_size_mb`

Maximum HTTP request body in MiB, including multipart overhead; this is not a per-file size guarantee.

Default: `100`; unit: MiB. Integer at least 1 MiB

Applies to: all. Change: restart.

```ini
[server]
config_version = 1
[limits]
max_size_mb = 100
```

Environment: `XFERRY_MAX_SIZE_MB`; launch: `-m`, `--max-size`.

#### `encrypted_upload_max_size_mb`

Max encrypted-upload plaintext size in MiB; 0 = automatic

Default: `0`; unit: MiB. Integer from 0 to 32768 MiB; 0 selects the available quota/free-space limit

Used only when encrypted_uploads is true; max_size_mb still limits each encrypted chunk request.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
encrypted_upload_max_size_mb = 0
```

Environment: `XFERRY_ENCRYPTED_UPLOAD_MAX_SIZE_MB`; launch: `--encrypted-upload-max-size`.

#### `encrypted_upload_incomplete_ttl_seconds`

Expiry for inactive encrypted uploads in seconds

Default: `86400`; unit: seconds. Minimum 1

Used only when encrypted_uploads is true; inactive partial uploads are cleaned up after this time.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
encrypted_upload_incomplete_ttl_seconds = 604800
```

Environment: `XFERRY_ENCRYPTED_UPLOAD_INCOMPLETE_TTL_SECONDS`; launch: `--encrypted-upload-incomplete-ttl`.

#### `upload_storage_limit_mb`

Aggregate files folder storage quota in MiB; 0 disables

Default: `0`; unit: MiB. Minimum 0

Public defaults to 4096 MiB. At least one disk control must remain enabled unless upload_quota_externally_managed is true.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
upload_storage_limit_mb = 4096
```

Environment: `XFERRY_UPLOAD_STORAGE_LIMIT_MB`; launch: `--upload-storage-limit`.

#### `upload_file_limit`

Aggregate files folder file count quota; 0 disables

Default: `0`. Minimum 0

Public defaults to 4096 files. Existing files in files_dir count toward the limit.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
upload_file_limit = 4096
```

Environment: `XFERRY_UPLOAD_FILE_LIMIT`; launch: `--upload-file-limit`.

#### `upload_reserve_free_mb`

Free disk space to preserve when committing uploads, in MiB; 0 disables this reserve.

Default: `0`; unit: MiB. Minimum 0

Public defaults to 1024 MiB. Applies to the filesystem containing files_dir.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
upload_reserve_free_mb = 1024
```

Environment: `XFERRY_UPLOAD_RESERVE_FREE_MB`; launch: `--upload-reserve-free`.

#### `upload_quota_externally_managed`

Confirm that storage is limited outside xferry, for example by a filesystem quota.

Default: `false`. true or false

Public access permits all three upload disk controls to be zero only when this is true.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
upload_quota_externally_managed = false
```

Environment: `XFERRY_UPLOAD_QUOTA_EXTERNALLY_MANAGED`; launch: `--upload-quota-externally-managed`.

#### `note_storage_limit_mb`

Total encrypted-note storage quota in MiB; 0 disables the quota.

Default: `256`; unit: MiB. Minimum 0

Notes are stored in private state, outside files_dir.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
note_storage_limit_mb = 256
```

Environment: `XFERRY_NOTE_STORAGE_LIMIT_MB`; launch: `--note-storage-limit`.

#### `note_count_limit`

Aggregate encrypted note count quota; 0 disables

Default: `1000`. Minimum 0

Limits encrypted notes in private state, independently of upload_file_limit.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
note_count_limit = 1000
```

Environment: `XFERRY_NOTE_COUNT_LIMIT`; launch: `--note-count-limit`.

#### `smuggle_temp_age`

Max age for retained SMUGGLE temp pages in seconds; 0 disables

Default: `3600`; unit: seconds. Minimum 0

Applies only to retained SMUGGLE pages in the files folder; 0 disables age-based cleanup.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
smuggle_temp_age = 3600
```

Environment: `XFERRY_SMUGGLE_TEMP_AGE`; launch: `--smuggle-temp-age`.

#### `smuggle_temp_file_limit`

Max retained SMUGGLE temp page count; 0 disables

Default: `32`. Minimum 0

Applies only to retained SMUGGLE pages; 0 disables the count limit.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
smuggle_temp_file_limit = 32
```

Environment: `XFERRY_SMUGGLE_TEMP_FILE_LIMIT`; launch: `--smuggle-temp-file-limit`.

#### `smuggle_temp_storage_limit_mb`

Max retained SMUGGLE temp page bytes in MiB; 0 disables

Default: `128`; unit: MiB. Minimum 0

Applies only to retained SMUGGLE pages; 0 disables the storage limit.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
smuggle_temp_storage_limit_mb = 128
```

Environment: `XFERRY_SMUGGLE_TEMP_STORAGE_LIMIT_MB`; launch: `--smuggle-temp-storage-limit`.

#### `max_header_size_kb`

Max HTTP request header size in KiB

Default: `64`; unit: KiB. Minimum 1

Rejects oversized HTTP headers before request bodies are read.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
max_header_size_kb = 64
```

Environment: `XFERRY_MAX_HEADER_SIZE_KB`; launch: `--max-header-size`.

#### `body_memory_budget_mb`

Admission budget for aggregate in-flight request bodies in MiB, not an RSS ceiling

Default: `"automatic from available RAM/cgroup memory: 32–128 MiB"`; unit: MiB. Empty means automatic; otherwise an integer at least 1 MiB

Automatic is one eighth of effective host/container RAM, bounded to 32–128 MiB. Independent of TCP and processing limits.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
body_memory_budget_mb = 256
```

Environment: `XFERRY_BODY_MEMORY_BUDGET_MB`; launch: `--body-memory-budget`.

#### `body_idle_timeout`

Max idle seconds between request body chunks; 0 disables

Default: `5.0`; unit: seconds. Minimum 0

Public access requires a positive value.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
body_idle_timeout = 5
```

Environment: `XFERRY_BODY_IDLE_TIMEOUT`; launch: `--body-idle-timeout`.

#### `body_timeout`

Max seconds to receive a request body after headers; 0 disables

Default: `300.0`; unit: seconds. Minimum 0

Public access requires a positive value.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
body_timeout = 300
```

Environment: `XFERRY_BODY_TIMEOUT`; launch: `--body-timeout`.

#### `body_min_rate`

Minimum average request body read rate in bytes/s; 0 disables

Default: `0.0`; unit: bytes/s. Minimum 0

Measured across body reads; 0 disables the minimum rate without disabling timeouts.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
body_min_rate = 1024
```

Environment: `XFERRY_BODY_MIN_RATE`; launch: `--body-min-rate`.

#### `stream_send_idle_timeout`

Max seconds a streamed response send may block per chunk

Default: `5.0`; unit: seconds. Minimum 0.001

Must stay positive in every access mode.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
stream_send_idle_timeout = 5
```

Environment: `XFERRY_STREAM_SEND_IDLE_TIMEOUT`; launch: `--stream-send-idle-timeout`.

#### `stream_send_timeout`

Max total seconds for a streamed response transfer; 0 disables

Default: `300.0`; unit: seconds. Minimum 0

Public access requires a positive value.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
stream_send_timeout = 300
```

Environment: `XFERRY_STREAM_SEND_TIMEOUT`; launch: `--stream-send-timeout`.

#### `max_websocket_connections`

Maximum WebSocket sessions; idle sessions reserve no processing worker

Default: `"default: 8 connections, independent of worker count"`. Empty means automatic; otherwise an integer at least 0

Default is 8, independently of workers. Sessions also count toward max_connections; 0 rejects all WebSocket upgrades.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
max_websocket_connections = 5
```

Environment: `XFERRY_MAX_WEBSOCKET_CONNECTIONS`; launch: `--max-websocket-connections`.

#### `websocket_frame_idle_timeout`

Max idle seconds while waiting for the rest of an incomplete WebSocket frame

Default: `5.0`; unit: seconds. Minimum 0.001

Applies while reading an incomplete WebSocket frame; it does not close an otherwise idle connection.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[limits]
websocket_frame_idle_timeout = 5
```

Environment: `XFERRY_WEBSOCKET_FRAME_IDLE_TIMEOUT`; launch: `--websocket-frame-idle-timeout`.

### tls

#### `https_mode`

How the server obtains HTTPS certificates. Automatic uses a public IPv4 hostname; domain uses your DNS name.

Default: `"off for private/lab; auto for public"`. off, auto, domain, files, self-signed

domain requires domain; files requires cert_file and key_file; self-signed is private/lab only.

Applies to: all; file certificates in Docker require explicit mounts. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
https_mode = auto
```

Environment: `XFERRY_HTTPS_MODE`; launch: `--https`.

#### `cert_file`

Path to certificate file (PEM)

Default: `"not set"`. A readable PEM certificate or certificate-chain file

Requires https_mode = files and key_file. Public wildcard binds also require allowed_hosts.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
cert_file = /etc/xferry/server.pem
```

Environment: `XFERRY_CERT_FILE`; launch: `--cert`.

#### `key_file`

Path to private key file (PEM)

Default: `"not set"`. A readable PEM private-key file matching cert_file

Requires https_mode = files and cert_file. Protect this file from other users.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
key_file = /etc/xferry/server.key
```

Environment: `XFERRY_KEY_FILE`; launch: `--key`.

#### `domain`

DNS hostname used for an automatically issued domain certificate.

Default: `"not set"`. A DNS hostname without URL or port

Requires https_mode = domain, DNS pointing to this host, and public HTTP port 80 reaching the challenge listener.

Applies to: all. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
domain = files.example.com
```

Environment: `XFERRY_DOMAIN`; launch: `--domain`.

#### `email`

Email for Let's Encrypt notifications (optional)

Default: `"not set"`. An email address, or empty to omit contact details

Used only with https_mode = auto or domain for certificate-account contact details.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
email = admin@example.com
```

Environment: `XFERRY_EMAIL`; launch: `--email`.

#### `public_ip`

Public IPv4 address used to form an automatic sslip.io certificate hostname.

Default: `"not set"`. A public IPv4 address; empty means automatic detection

Requires https_mode = auto. Use when automatic public-IP detection selects the wrong address.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
public_ip = 203.0.113.10
```

Environment: `XFERRY_PUBLIC_IP`; launch: `--public-ip`.

#### `acme_server`

ACME directory URL or staging for test certificates.

Default: `"not set"`. HTTPS directory URL or staging

Requires https_mode = auto or domain. Empty selects the production service; staging issues certificates browsers will not trust.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
acme_server = staging
```

Environment: `XFERRY_ACME_SERVER`; launch: `--acme-server`.

#### `acme_http_address`

Bind address for HTTP-01 challenge server

Default: `""`. An IP address; empty listens on all interfaces

Requires https_mode = auto or domain. Public HTTP port 80 must reach this HTTP-01 listener.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
acme_http_address = 0.0.0.0
```

Environment: `XFERRY_ACME_HTTP_ADDRESS`; launch: `--acme-http-address`.

#### `acme_http_port`

Bind port for HTTP-01 challenge server

Default: `80`. Minimum 1; maximum 65535

Requires https_mode = auto or domain. Default 80; use another internal port only when public port 80 is forwarded to it.

Applies to: advanced. Change: HTTPS workflow; validates certificates and verifies the restarted server.

```ini
[server]
config_version = 1
[tls]
acme_http_port = 80
```

Environment: `XFERRY_ACME_HTTP_PORT`; launch: `--acme-http-port`.

### security

#### `auth_file`

Protected file containing one username:password line. Generate or change it through the credentials action.

Default: `"not set"`. A readable protected file with one nonempty username:password line

Required for public access; optional for private/lab. Use xferry credentials to generate or reset it.

Applies to: all; installation-owned paths are managed automatically. Change: credentials workflow; use Password or credentials reset.

```ini
[server]
config_version = 1
[security]
auth_file = /etc/xferry/auth
```

Environment: `XFERRY_AUTH_FILE`; launch: `--auth-file`.

#### `allowed_hosts`

HTTP Host names/IP addresses admitted by the server. Empty means automatic listener/certificate names.

Default: `[]`. Whitespace-separated names/IPs without URLs, ports, CIDRs or wildcards

Empty derives allowed hosts from the listener/certificate. Public wildcard binds with file certificates require an explicit list containing the certificate hostname.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[security]
allowed_hosts = files.example.com localhost
```

Environment: `XFERRY_ALLOWED_HOSTS`; launch: `--allowed-host`.

### cors

#### `cors_origin`

Browser origin allowed to read responses from a separate web application. Empty disables cross-origin access.

Default: `""`. An exact origin; empty disables

Public access rejects *. Set an exact origin only when using a separate browser application.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[cors]
cors_origin = https://portal.example.com
```

Environment: `XFERRY_CORS_ORIGIN`; launch: `--cors-origin`.

### plugins

#### `plugin_allowlist`

Explicit extension modules allowed to load.

Default: `[]`. Comma-separated module entry points

Installed plugins only; public access also requires plugins_allow_public_direct = true.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[plugins]
plugin_allowlist = example.module:plugin
```

Environment: `XFERRY_PLUGIN_ALLOWLIST`.

#### `plugins_allow_public_direct`

Permit allowlisted extensions in public mode.

Default: `false`. true or false

Only matters with access = public and a nonempty plugin_allowlist.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[plugins]
plugins_allow_public_direct = false
```

Environment: `XFERRY_PLUGINS_ALLOW_PUBLIC_DIRECT`.

#### `plugins_override_core`

Permit extensions to replace built-in HTTP method handlers.

Default: `false`. true or false

Only matters with plugin_allowlist; allows a plugin to replace a built-in HTTP method.

Applies to: advanced. Change: restart.

```ini
[server]
config_version = 1
[plugins]
plugins_override_core = false
```

Environment: `XFERRY_PLUGINS_OVERRIDE_CORE`.
<!-- END GENERATED: xferry-contracts/settings-reference -->
