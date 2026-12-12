# Architecture

xferry is a synchronous Python HTTP server with a bundled no-build web UI. The
`xferry` package is the runtime and public import namespace.

See the [developer guide](developer-guide.md) for the repository map, startup
entry points and source locations behind the request path below.

The [state machine map](state-machines.md) describes the browser, server,
storage and deployment owners. [ADR-014](ADR/ADR-014-workflow-state.md)
explains how they expose safe observations and handle late events.

## Request path

1. The accept loop admits a TCP connection. Its owner thread performs the
   TLS handshake when configured.
2. The receive layer parses bounded headers. The server checks the request
   authority, Basic Auth and route permissions, then acquires a transfer
   permit for bulk requests before reserving the body.
3. The request pipeline applies browser-origin policy, payload limits and
   WebSocket upgrade checks. The handler registry dispatches ordinary methods.
   Reserved routes such as encrypted transfers use their own handlers.
4. Handlers use scoped storage and metrics services.
5. For file responses, the server opens and verifies the file before writing
   headers. The first attempted socket write commits the response. An error
   after that point closes the connection without sending a second status.
   File and iterator streams close the connection and release their resources
   on both success and failure.

HTTP keep-alive processes pipelined requests in order. Each connection retains
at most one read chunk of bytes beyond the current request. Each subsequent
request passes its own framing, admission and authentication checks. A successful
WebSocket upgrade hands those bytes to the frame reader. Closing or rejecting
a connection discards them. `Content-Length` accepts ASCII decimal digits with
optional HTTP whitespace. The receiver rejects ambiguous field syntax and
conflicting lengths before body reservation.

Each admitted connection has one owner thread, bounded by the TCP limit. TLS,
authentication, short application operations, transfers and WebSocket sessions
use independent bounded gates. A short operation releases its permit before
writing the response. A transfer holds its permit until the request finishes.
Idle keep-alive and WebSocket sockets hold no processing worker. Shutdown closes
registered sockets, wakes waiters and releases leases exactly once. See
[ADR-013](ADR/ADR-013-unified-deployment-and-capacity.md).

## Method policy

`xferry.features.CoreMethodSpec` owns the name, handler binding, mutation flag,
CORS eligibility, UI group, and exposure note for each built-in method.
Handler registration, browser mutation checks, CORS, `PING`, and UI grouping
derive from that registry.

`PING.supported_methods` is the availability contract. `method_groups` is
presentation metadata. Access modes select exposure defaults and validation
posture; they do not enable or disable methods.

## Storage boundaries

User-visible file operations use the configured `files_dir` directly. The HTTP
prefix remains `/uploads/`; it does not add an `uploads/` subdirectory to that
folder. When a server is constructed without `files_dir`, it falls back to
`<root>/uploads/`. Normal CLI launches resolve an explicit files directory from
the settings and platform defaults.

The runtime separates private state from shared files, even when the shared
folder is a child of `state_dir`, as in a default native installation.
`StateLayout` places Secure Notepad records in `<state_dir>/notes/`, ACME
state in `<state_dir>/acme/` and private transfer records in `<state_dir>/.xferry/`.
See [files and private state](settings.md#files-and-private-state) for defaults
and backup boundaries. The shared descendant resolver rejects paths outside
the configured file boundary, including symlink escapes.

`UploadStorageService` reserves bytes and a file slot, stages ordinary uploads
under a hidden name and publishes each with a hard link to a unique destination.
The link is the publication point. A failed cleanup or lost response can leave
a successfully published file.

`EncryptedStorageService` accounts for partial and completed ciphertext under
`<files_dir>/.xferry-encrypted/` against the same quota. Ordinary file handlers
exclude that directory. The service takes its own lock before the shared storage
lock. A private journal records each commit so startup, lookup or listing can
finish publication. See [encrypted transfer recovery](encrypted-transfers.md).

Generated SMUGGLE pages share the files folder. The coordinator binds each
one-shot claim to a file identity and stores a receipt in `.xferry/artifacts/`
under private state. Startup removes verified leftovers and warns about
unverified matches. A filename alone cannot establish ownership.

## Advanced Sessions

Advanced routing is selected only by `X-XFerry-Advanced-Session`. A session is
immutable and stored in a per-server in-memory store. It binds a prefix,
decoder, diagnostics flag, and owner. Sessions have a 60-minute absolute
lifetime, 15-minute idle timeout, and server capacity of 64.

Authentication, direct-peer, browser-origin, token, prefix, and method checks
run before Advanced parsing. The canonical carriers are body, header, query,
cookie, and path. A matching session accepts the four upload methods and a
syntactically valid unregistered method; a registered non-upload method
returns a conflict.

## Cryptography

`cryptography` provides AES-GCM, ECDH, X.509 parsing, and self-signed
certificate generation. `acme` and `josepy` provide built-in HTTP-01 issuance.
These are runtime dependencies. Unsupported crypto operations fail closed.

Secure Notepad stores encrypted blobs and plaintext metadata. HTTP and
WebSocket operations share the note service lock and separate note quotas.
The service stores no durable client recovery key.

## Configuration and extensions

`ServerSettings` resolves defaults, version 1 INI profiles, `XFERRY_*`
environment variables and explicit foreground flags. `RuntimePosture` describes
the redacted effective exposure and resource limits. A shared management
application selects a checked schema 2 deployment manifest. Native and Compose
adapters compile host-facing paths and ports into isolated runtime settings.
The process supervisor reports whether the service is running. Docker maps
the private state root to a deployment-owned data volume. Both `status` and
`doctor` report its actual name. The controller refuses unsupported schemas.
See the [upgrade notes](migration.md) for older deployments.

Plugins are loaded only when explicitly configured. Core methods are reserved
unless the operator enables core override, and public-direct rejects plugins
unless they are explicitly allowed. Advanced Session creation also rejects a
plugin conflict with `POST`, `PUT`, `PATCH`, or `NONE`.

The plugin handler boundary is the frozen, slotted
`PluginServices(upload_dir, upload_storage)` inside
`HandlerContext(services, plugin_name)`. A handler receives only its plugin
name, the upload directory path, and the quota-aware upload publication
service. Published `file_path` values must be direct children of that upload
directory. There is no `context.server` compatibility path; authentication,
request-pipeline, TLS, lifecycle, metrics, Notepad, Advanced Session, and
SMUGGLE coordinator state are not part of the supported plugin API. Admission
and authentication run before plugin dispatch.

Files published by a plugin remain ordinary-upload provenance. In particular,
ordinary XHTML is sent as an attachment even when its name resembles a
generated artifact; only core artifacts registered with the SMUGGLE
coordinator retain runnable, one-shot handling.

## Browser UI

The bundled UI uses classic same-origin JavaScript without a build step.
`window.XferryApp` is its only intentional application global. The UI consumes
the same HTTP and WebSocket API as curl and other clients. See the
[frontend contract](frontend-contract.md).
