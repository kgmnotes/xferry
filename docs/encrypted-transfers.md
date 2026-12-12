# Encrypted transfer operations

Large client-encrypted transfers are disabled by default. Merge the following
settings into a private deployment with enough disk space for the shared files.

```ini
[server]
encrypted_uploads = true

[limits]
encrypted_upload_max_size_mb = 0
upload_storage_limit_mb = 24576
upload_reserve_free_mb = 4096
upload_file_limit = 4096
encrypted_upload_incomplete_ttl_seconds = 604800
```

This excerpt from `examples/large-files.ini` sets a 24 GiB shared quota, a
4 GiB free-space reserve, a total of 4096 files and seven days of incomplete
retention. Existing files, generated pages and encrypted partials all count.
Keep the existing TLS, authentication, files folder and private state settings.
Private foreground launches leave these aggregate limits disabled by default.

The equivalent feature flag is `--encrypted-uploads`. A zero
`encrypted_upload_max_size_mb` (the default) means automatic capacity admission.
An explicit positive value sets a lower operator ceiling. The v1 recovery
implementation supports at most 4096 chunks / 32 GiB plaintext per file so even
the worst-case journal fits the 1 MiB sidecar limit. This is a recovery safety
boundary. The project has not verified a 32 GiB real-browser round trip.
The advertised maximum is recalculated from remaining quota and disk headroom,
subtracting one 16-byte AES-GCM tag per 8 MiB chunk. Each partial reserves
one file slot and the full declared ciphertext length. On filesystems without
preallocation, free-space checks account for bytes still needed to fill
sparse partials. Leave room for completed ciphertext, backups and temporary files.

The browser checks the entire selected queue before deriving keys or
uploading data. The server rechecks capacity when reserving each file. A
competing upload can cause a later file to be refused without deleting
already completed files.

`GET /_xferry/encrypted-uploads` includes a non-secret `storage` snapshot with
`available_bytes`, `remaining_files` and `max_plaintext_size`. Limits apply
to the entire shared folder across Basic Auth accounts. Reducing
the new-upload ceiling does not hide or invalidate existing encrypted files.

The browser can send two chunks concurrently. The server admits transfers
separately from short operations, so one processing worker is sufficient.
The body budget must hold two maximum ciphertext chunks (`16 MiB + 32 bytes`).
XFerry applies this minimum automatically. If you configure the budget in
whole MiB, use at least `17`. Encrypted routes have their own caps independent
of the ordinary `--max-size` limit.

## Server storage and recovery

Ciphertext lives under `<files_dir>/.xferry-encrypted/`. Private journals
live under `<state_dir>/.xferry/encrypted-uploads/`. Preserve both together.
The private `.xferry/encrypted-storage-root` binding also records the files
directory's path, device and inode. A copied directory on another disk cannot
simply be started with that old binding. Follow [cold backup and restore](backup-restore.md)
to validate the isolated copy and explicitly rebind it in the final runtime
mount namespace before starting the server. Rebinding does not recover client
keys, replace the browser nonce journal or extend incomplete-upload retention.

State advances `partial -> committing -> complete`. The server acknowledges
a chunk only after both the ciphertext and journal are durable. A lookup
or listing can finish an interrupted commit without a restart. Startup also
reconciles the store and can remove orphaned ciphertext or corrupt records.
Validate a restored copy offline before starting XFerry.

The project default for incomplete retention remains 86400 seconds (24 hours).
For seven days without durable upload activity, configure
`encrypted_upload_incomplete_ttl_seconds = 604800`. The partial-list API reports
the actual policy as `incomplete_ttl_seconds` beside `encrypted_uploads`, so the
client can display the configured retention. Server cleanup does not require
the user's browser to be open. Startup, lookup of the partial, listing,
creation and capacity checks can trigger expiry. Replaying an already
acknowledged chunk does not extend retention. Completed files have no TTL.

### Migrating existing encrypted state

Automatic conversion of legacy encrypted-transfer journals requires safe POSIX
filesystem operations, including no-follow and directory-descriptor support.
Windows and other unsupported platforms refuse this conversion before writing.
Keep the existing ciphertext and private journals together. This restriction
applies only to legacy encrypted state. See the
[configuration migration guide](migration.md) for the upgrade commands.

## Browser recovery

Use the same browser profile and origin to recover a transfer. The bundled UI
checks for IndexedDB, Web Locks, Web Crypto, the Origin Private File System
(OPFS) and a File System Access save picker. Clearing site data can remove
both the upload journal and the download cache.

### Resuming or canceling an upload

After reloading, select the original file and enter its password. Before
encrypting each chunk for the first time, the browser records its plaintext
HMAC in IndexedDB. Resume checks these values even for chunks the server
never acknowledged. This prevents reuse of a key and nonce for changed bytes.
If the journal is missing or incompatible, start a new session with a new
ID and keys. The browser leaves the old partial in place.

When canceling an upload, the browser records `pending-delete` before
requesting removal of the partial. If the server returns `404`, the browser
checks the completed-file record. A matching completed file is kept. If
both endpoints return `404`, the browser clears the pending cancellation.
A failed check or mismatched manifest leaves the journal pending. Opening
the app, reconnecting or refreshing can retry the cancellation in the
background while another file transfers.

### Resuming a download

The browser stores authenticated ciphertext chunks in OPFS and the manifest
and progress in IndexedDB. Allow roughly one extra file's size of browser
storage. After reloading, enter the password and choose the destination
again. The browser verifies cached chunks and fetches missing or corrupt
chunks with `GET /_xferry/encrypted-files/{id}/chunks/{index}`. It writes
plaintext to the destination. The cache excludes passwords, keys, plaintext
names and plaintext file bytes.

If closing the output fails, the client keeps verified chunks for retry.
After a successful close, the client tries to delete that download's cache.
A cleanup warning leaves the saved file intact. Clear the cache manually
if needed. The next application launch cleans up inactive entries older
than seven days. Browser storage eviction can remove cached ciphertext
earlier. These client cache rules do not delete files on the server.

The server cannot recover a forgotten browser password and does not store
plaintext, `K_content`, or `K_resume`. Browser-side download is the default
trust boundary. The optional server-decrypt action sends `K_content` after a
separate confirmation and is available only over TLS or direct loopback.
It streams one response and does not create a plaintext artifact.

## Resource checks

Run the 64 MiB round trip to inspect its JSON memory record.

```bash
python tools/encrypted_transfer_resource_smoke.py --size-mib 64 --json
```

The output includes `peak_rss_bytes`, `peak_rss_delta_bytes`, byte counts, and
source/round-trip SHA-256 values. The 2 GiB smoke is deliberately opt-in
because it reserves and writes roughly 2 GiB of local storage:

```bash
XFERRY_RUN_2GIB_SMOKE=1 \
  pytest -q -s tests/test_encrypted_resource_smoke.py::test_2_gib_encrypted_streaming_resource_smoke_records_peak_memory
```

Run it on the same filesystem and under the same memory limits intended for
production. A passing smoke demonstrates bounded application buffers for this
path; it is not a substitute for host disk quotas or process-level limits.

For authenticated transfers over real HTTP/TLS, concurrent workloads, restart
recovery and CI comparison receipts, see [performance measurements](performance.md).
