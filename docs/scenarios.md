# Scenarios

## Transfer files

Use **Upload** to send a small file. In **Download**, find its saved name
and check its contents. If that name already existed, look for the new path
in the upload result (`file.path` in the API).

If a connection drops before you receive the result, refresh the listing
and check for a matching file before sending again. The server may already
have saved it. A stale listing can show old contents after a failed refresh.
Wait for a successful refresh before deciding what to retry.

Delete only the items you intend to remove. **Clear files folder** removes
visible top-level files and entire visible directories, including content
added outside xferry. Hidden top-level entries are preserved. A clear can
[partially succeed](api.md#delete). Refresh and inspect what remains before
retrying. A service rollback cannot restore a deleted file.

### Choose a transfer method

Upload supports Multipart, Raw URL, Raw Header, and No filename profiles,
with selectable method, path and MIME. No filename sends raw bytes to the
selected path and lets the server generate a name. Each send can create a file and trigger gateway
inspection. See the [API](api.md) for exact request shapes.

For resumable client-encrypted uploads, enable [Large files](encrypted-transfers.md)
on a private server. Keep the original file, password and browser profile.
After a reload, use the same origin and select the original file again.
If cancellation is pending, refresh when connectivity returns. A file that
finished before cancellation remains available. See [browser recovery](encrypted-transfers.md#browser-recovery)
for incomplete uploads, pending deletions and cached downloads.

## Exercise HTTP methods

**Requests** runs prepared method scenarios and displays the status, headers and
body. It lists methods advertised by `PING.supported_methods`.

- `GET`, `HEAD`, and `INFO` use the path field.
- `POST`, `PUT`, `PATCH`, and `NONE` send a small generated text file with a unique name.
- `DELETE` first creates a demo file, then deletes that new file.
- `FETCH` and `SMUGGLE` prepare a new demo file for their scenario.
- `PING` and `OPTIONS` target `/`; `NOTE` targets `/notes/key`.

The path field is not an arbitrary request-body editor. For custom bodies,
headers and automation, use curl or another HTTP client with the [API reference](api.md).
Demo preparation does not delete pre-existing files. Successful upload responses
provide the actual saved path, including any server-side collision rename.

### Complete a gateway check and share the result

For example, check how your gateway handles a small text file and the HTTP
methods exposed by xferry:

1. Use a dedicated test files folder. In **Upload**, send a small, non-sensitive
   text file, note the returned path, and download it once to verify its contents.
2. Open xferry from the client and network path that passes through the gateway
   under test. In **Requests**, enter the saved file path and run `GET` or `HEAD`
   to inspect that resource.
3. Open **Technical requests** and select **Run all**. This uses prepared paths
   for the method matrix, rather than applying the path field to every method.
   Some checks create unique demonstration files; `DELETE` deletes only its
   newly prepared demo file.
4. Inspect the expected and actual status and the response body. A matching
   status confirms the HTTP scenario's expectation, not compliance with your
   gateway policy. A network failure alone does not prove the gateway blocked
   the request. Record your intended policy outcome separately.
5. To shorten a run, select **Stop after current check**. The current scenario,
   including any preparation and primary request, finishes before the run stops.
   A slow request may still wait for its timeout. Completed actions are not
   undone; unstarted methods are listed as not run, not as failures.
6. Select **Only issues** to inspect completed failures. **Rerun issues** retries
   those rows and retains their attempt history; it can also be stopped after
   the current check. Unretried rows keep their previous results. A new **Run
   all** starts a fresh matrix.
7. Select **Export JSON** after completion or stopping. A partial report retains
   completed results, identifies unrun methods, and records the progress of the
   last full run or issue rerun. Copy or download the relevant HTTP details from
   the request/response inspector when supporting evidence is useful. Review
   paths and response content before sharing them.
8. Download reports before reloading the page: the matrix and attempt history
   are held in this page's memory. In **Download**, remove only the demo files
   you no longer need; **Clear files folder** also removes unrelated shared files.

To compare direct access with access through the gateway, repeat the check from
each network path and give the two exported reports descriptive filenames. The
interface does not automatically compare separate runs or save reusable scenarios.

## Test Advanced routing

**Advanced** creates an Advanced Session with an immutable path prefix, decoder,
and optional diagnostics. Its bearer token can route a documented carrier or
an unregistered method such as `SYNCDATA` to an upload. Payload protection is
explicit: `none`, XOR, or AES-256-GCM. See [Advanced Sessions](api.md#advanced-sessions-upload).

## Write a session-bound note

Use **Notepad** for temporary text in the current session. The browser
encrypts the body. The server can read titles and other [metadata](api.md#note),
so keep sensitive information out of the title.

Keep an independent copy of anything you need later. Reloading the page or
losing the session can make a saved note unreadable. A server backup contains
ciphertext without the key needed to recover it. Another device cannot use
the note list to recover the body.

Wait for the latest edit to finish saving before switching notes. If you type
during a save, its acknowledgment covers only the earlier text. After a
failed save, keep the page open, preserve the text and retry from the editor.
If a delete fails, refresh the list and check which notes remain selected.

## Generate a transport artifact

`SMUGGLE` wraps an uploaded file in a temporary same-origin HTML, SVG, or XML
artifact. Its URL is one-shot and can be consumed by a scanner, preloader, or
`HEAD` request before the intended user opens it.

## Provide temporary access

Use a loopback server behind a [disposable SSH tunnel](disposable-ssh-tunnel.md)
for a short demonstration, or follow [Public deployment](public-direct.md) for
a persistent server on an untrusted network.
