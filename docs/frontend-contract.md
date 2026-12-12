# Frontend contract

The bundled UI is a no-build vanilla JavaScript application. Its only
intentional application global is `window.XferryApp`, created by
`static/ui/bootstrap.js`. Workflow files use private closures and register
commands, workflow snapshots and redacted status through that namespace.

## Load order

In `xferry/data/index.html`, `theme.js` runs in the document head before the
stylesheets to restore the saved theme. The bundled `/static/crypto-js.min.js`
library is also declared in the head with `defer`.

At the end of the body, the remaining modules from `static/ui/` run in this order:

1. `bootstrap.js` creates the namespace, event bus, DOM contract, and
   registries.
2. `core.js`, `notifications.js`, `dialogs.js`, `inspector.js`, and
   `http-errors.js` register shared services and error presentation.
3. `advanced-routing.js` registers Advanced Session management, followed by
   `advanced-compiler.js` for constructing Advanced payloads.
4. `upload.js` and `requests.js` register the ordinary request workflows.
5. `encrypted-transfer-crypto.js` registers EUF v1 primitives,
   `encrypted-transfer-persistence.js` and `encrypted-transfer-network.js`
   register recovery storage and bounded retry transport, and
   `encrypted-transfer.js` registers the capability-gated large-file workflow.
6. `smuggle.js`, `files.js`, `opsec.js`, and `notepad.js` register the remaining
   workflows.
7. `app.js` initializes discovery and shortcuts, then emits `app.ready`.

No Node.js runtime, package manager, bundler, or generated frontend artifact
is required to run the application. Browser and Node-based tests are described
in the [developer guide](developer-guide.md#testing-and-documentation-conventions).

## Public surface

`XferryApp.describe()` lists registered services, workflow commands, events
and semantic DOM keys. Modules use `registerService` and `registerWorkflow`
at startup. Callers use `service`, `hasWorkflow`, `invoke`, `getState`,
`getWorkflowStatus`, `on`, `emit`, `element`, `describe` and `unexpectedGlobals`.
`app.ready` signals registration and initialization. Server discovery can
still be `pending`. Read `XferryApp.service("core").getState().serverDiscoveryStatus`
after `server.methods.changed` to distinguish `ready` from `unavailable`.

Workflow groups are `upload`, `requests`, `encrypted-transfer`, `files`,
`advanced`, `smuggle`, and `notepad`.
Ordinary production workflows use the shared `http.request` service. Its
test-only adapter controls allow deterministic browser regression tests without
adding writable globals. Encrypted transfers use their own bounded, cancellable
retry transport to report byte progress and recover from interrupted requests.

Pass the workflow and command as separate arguments. This browser-console
example compiles a local request without adding a file to the queue or sending it.

```js
const sample = new File(["example"], "sample.txt", { type: "text/plain" });
const { method, bodyKind } = window.XferryApp.invoke(
    "upload", "compile-request", { method: "POST", profile: "multipart" }, sample
);
```

`XferryApp.invoke("upload", "send")` sends the pending queue. Only invoke
mutating commands when authorized.

The Advanced workflow uses the public session endpoints and the
`X-XFerry-Advanced-Session` header. The token remains in closure memory and
transient request headers. There is no UI-only Advanced API.

## Workflow status for automation

Read status after registration. The call is synchronous and returns a new
frozen object with frozen sections and action records. It performs no network,
DOM or storage writes. It contains only phase tokens, registered action names,
boolean availability, stable disabled reasons and nonnegative integer counts.
`getState` remains available to existing callers. Its detailed fields may
include user input, paths and error messages. Keep those out of diagnostics.

```js
const app = window.XferryApp;
const commands = app.describe().workflows.requests;
const { phases, actions, counts } = app.getWorkflowStatus("requests");
const progress = [phases.execution, counts.completed, counts.total];
const canRequestStop = commands.includes("stop") && actions.stop.enabled;
```

An enabled action has `{ enabled: true }`. A disabled one also explains why,
for example `{ enabled: false, reason: "no_batch" }`. Check again when invoking.
Availability covers workflow state. Argument validation, user confirmations,
capability discovery and server admission still apply. A command missing from
`actions` has no advertised availability. Discover it through `describe()`.
A workflow without a status provider returns three empty sections.

| Workflow | Phase keys | Count keys | Actions with availability |
| --- | --- | --- | --- |
| `upload` | batch, result | files, pending, failed | send |
| `files` | browse, details, mutation | generation, items, selected | browse |
| `requests` | request, execution, matrix, preview, response | completed, total, results, downloads | send, run-all, stop |
| `advanced` | dispatch, session, preview | None | send |
| `notepad` | session, connection, list, editor, save, mutation | notes, selected, pending | save, refresh, delete-note, delete-selected, clear-notes |
| `smuggle` | capability | None | show-dialog |
| `encrypted-transfer` | capability, transfer, lists, deletion | queued, unlocked, cached, pendingDeletes, partials, files | start, enqueue, queue-remove, pause, resume, cancel, cancel-remote, refresh, unlock, download-client, download-server, clear-download-cache, show-cached-download |

- In Files, `phases.browse === "complete"` with `counts.items === 0` means no
  children were returned. This also happens when inspecting an individual file.
  A `stale` listing shows the last successful items.
- In Notepad, `counts.pending` counts outstanding WebSocket operations. Check
  `phases.save` and `phases.editor` for a write in progress or unsaved edits,
  including during HTTP fallback.
- In Large files, `phases.deletion` can be `deleting` or `pending` while another
  transfer is active. Read `counts.pendingDeletes` alongside `phases.transfer`.

See [state machines and recovery](state-machines.md) for the underlying transitions.

## Requests batch execution

**Stop after current check** (`XferryApp.invoke("requests", "stop")`) applies to both **Run all** and **Rerun issues**.
The current logical check finishes, including its demo-file preparation and
primary request; the next check does not start. Completed server operations are
not rolled back. While stopping, another single request or batch cannot start
through either the UI or the workflow commands.

The execution state advances through `running`, `stopping`, then `stopped` or
`complete`. A stop during the final check still produces `complete`. Results,
attempt history and the selected HTTP exchange survive a stop; export, clearing
and another run become available after the current check settles. A fresh full
run replaces the old matrix. There is no resume operation.

The JSON export retains the existing matrix `phase`, `completed`, `total` and
`results`. A partial full run has `phase: "stopped"` and only executed results;
unstarted checks are not failures. The additive `execution` object contains
`kind` (`all` or `issues`), `phase`, `completed` and `total` for the last batch
operation. Its counters are separate from matrix counters, so rerunning one
issue does not turn a thirteen-method matrix into a one-method matrix.
`unrunMethods` lists methods in the original full plan with no result yet.
These additions expose no request bodies or secrets. Filtering to issues still
identifies incomplete runs instead of claiming that every method passed.

## Browser support and acceptance

| Workflow | Browser acceptance |
| --- | --- |
| Ordinary Upload and Download | Chromium, Firefox and WebKit |
| Requests, including batch stop and JSON export | Chromium, Firefox and WebKit |
| Notepad over HTTP and WebSocket | Chromium, Firefox and WebKit |
| Large files (client-encrypted upload and download) | Desktop Chrome/Edge with the required file APIs |

The required base matrix uses the bundled engines installed by the pinned
Playwright CLI on Ubuntu 24.04. A passing WebKit check is not a claim that every
Safari or iOS version has been tested. The existing full Chromium, installed-wheel
and Docker acceptance checks remain separate gates.

The Large files UI requires IndexedDB, Web Locks, OPFS, File System Access and
Web Crypto. Its `phases.capability` reports the server advertisement. The upload
button also checks browser APIs and the selected files against capacity. When
APIs are missing the UI disables the button and explains compatibility in
English or Russian. The `encrypted-compatibility` journey
observes the actual browser APIs without a file-picker replacement. The positive
Chromium encrypted-transfer journey separately exercises its file-writing flow
with a controlled picker adapter.

## Encrypted transfer workflow

The Large files tab remains hidden until `PING.encrypted_uploads` has the exact
supported v1 capability shape. Missing, disabled, unavailable, or additive
unknown capability data fails closed. Uploads read only 8 MiB `File.slice()`
regions and run at most two chunks concurrently; a whole-file `arrayBuffer()`
is outside the contract.

The partial-list response may add `storage` capacity metadata without changing
the strict PING capability shape. Render available ciphertext storage, remaining
file slots and the effective plaintext file limit. Before queue key derivation,
refresh capacity and check aggregate ciphertext bytes (16 tag bytes per chunk)
and file count. Older servers without `storage` retain their advertised per-file
limit and server-side admission. Snapshots are advisory; atomic server admission
is authoritative and quota errors have localized explanations.
Collection responses are bounded at 32 MiB to accommodate 4096 records with
maximum-size encrypted metadata under the private-service 24 GiB quota;
individual JSON responses retain the 16 MiB bound. Much larger operator quotas
or record counts need a paginated API rather than removing response bounds.

The Web Crypto module derives `K_content` and `K_resume` in its private
closure. Workflow state exposes only phase, IDs, counts, progress, and
decrypted presentation metadata after an explicit unlock. IndexedDB may retain
the original encrypted manifest, public EUF values (including salts, nonce
prefixes, encrypted metadata and MACs), chunk indexes, non-secret status and
timestamps. It never stores passwords, keys, plaintext filenames or plaintext
file bytes. Before first encrypting a chunk it commits that chunk's plaintext
HMAC to a durable nonce journal and waits for transaction completion. A reload
requires the original file and password again; the workflow authenticates
metadata and every journaled and acknowledged resume MAC before reusing a
nonce. If a journal is missing, including a legacy incomplete upload, it offers
a new ID and keys and retains the old partial until deletion or expiry.

Each upload/download has its own phase and progress. Uploads read at most
two chunks concurrently and the queue runs files sequentially. Transient
network/408/429/5xx failures use capped, jittered exponential retry with
`Retry-After`; 30 seconds without network progress triggers recovery. Pause and
cancel wait for pending requests to settle. A cancellation that cannot reach
the server remains visibly pending deletion. A per-session cross-tab lock
prevents simultaneous transfer writes.

Client download fetches the ciphertext chunk API and authenticates one chunk at a
time, retains only verified ciphertext in Origin Private File System (OPFS)
storage, and writes plaintext through the File System Access API. Recovery after
reload re-enters the password and chooses an output location, verifies cached
chunks and fetches missing chunks. Network or filesystem failure aborts the
writable stream while retaining verified ciphertext for retry. A tag failure
does not publish an output file or retain the rejected chunk. `K_content` stays
in memory and does not enter inspector state, URLs, headers, browser storage,
or the server.

The interface shows transfer phase, percentage, bytes, speed and estimated time,
with separate network, verification, writing and final saving states. Success
requires the output stream to close. Download cache requires roughly one
additional file's size of local storage; quota failure is a recoverable pause.
Delete the cache after successful output closure or explicit manual clearing.
Remove inactive entries older than seven days on next application open; cleanup
while the site is closed is not guaranteed. Cache cleanup never deletes the
server's completed file. Desktop Chrome/Edge with the necessary file APIs is
the supported browser environment; unavailable APIs receive an actionable
compatibility explanation.

The separately confirmed server-decrypt action is the only exception: after
the user selects an output file it POSTs exactly one `content_key` JSON field,
then streams the plaintext response to that writable. The inspector treats
`content_key` as a secret. Refreshing the encrypted-file list clears unlocked
keys from the workflow closure.

## File action disclosures

Activating an action from a file row's More menu closes that disclosure before
dispatching the action. Dialogs retain the row summary as their focus-return
origin, so canceling or closing a dialog does not leave an open menu obscuring
other rows. Disabled list actions do not dispatch or change disclosure state.

An open More panel participates in its own row's layout on desktop and mobile.
It reserves space instead of overlaying neighboring rows, so their More,
Download, selection and details controls remain available to ordinary pointer
interaction. Narrow layouts expand the menu within the row's available width
without horizontal page overflow. Native disclosure, single-open-menu, Escape
and focus-return behavior remains unchanged.

## Events and DOM

The closed event set is `locale.changed`, `server.methods.changed`,
`workspace.changed`, and `app.ready`. Unknown events, duplicate registrations,
and unknown commands fail explicitly.

Cross-module code resolves elements with `XferryApp.element("panel.notepad")`
and other semantic keys listed in `XferryApp.describe().dom`.
Workflow-local selectors may stay private. A new cross-workflow selector needs
a semantic key and a static contract test.

## Upload feedback

The Upload tab keeps **Technical details** at the bottom of the main content
flow. It remains discoverable before a file is selected and updates the raw
request preview as the method, request profile, declared MIME, or file changes.
Bounded body samples do not replace the file's full size in `Content-Length`
or omitted-byte reporting, and Multipart previews use the effective MIME that
the browser serializes for the file part.
On desktop it may open once for the first ready request without moving focus or
scroll position; mobile starts collapsed, and a user's explicit open/closed
choice wins over later live updates.

The visible file queue is the selection summary; the duplicate selected-file
count remains screen-reader-only. On desktop the Send button is placed beside
the file drop zone at the same height, while narrow screens stack a compact
button below it. Selecting a profile or method updates the preview. A pending
row removed during a batch is skipped even if another file has the same name.

After one successful upload, the existing inline status shows the HTTP status,
canonical saved server path, and response-reported size. A multi-file result
shows aggregate success/error counts and clears the single-file metadata. The
status stays beside the Technical details entry point; there is no standalone
result card or corner notification.

## Rendering and privacy

- Build user-controlled file and note lists with DOM APIs and `textContent`.
- Pass technical request and response output through inspector redaction before
  storing, copying, or downloading it.
- Keep workflow status limited to phases, actions and counts. Upload status
  metadata may be rendered locally. Exclude filenames and saved paths from the
  Upload `getState()` snapshot too.
- Keep session IDs, derived keys, note bodies, filenames, and note titles out
  of diagnostic state.
- Never place Advanced tokens, payload keys, plaintext, or ciphertext in logs,
  DOM attributes, cookies, or URLs. Encrypted-transfer journals and ciphertext
  caches use only the explicitly permitted browser storage described above;
  they never retain passwords, keys, plaintext names or plaintext bytes.
- Keep sequence guards on asynchronous list and load operations so stale
  responses cannot replace newer state.
