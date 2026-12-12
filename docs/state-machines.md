# State machines and recovery

Use this map to find who can change a workflow, when an action becomes irreversible,
and which test to run. A state machine here is a sequence where the next event
depends on earlier events. Some have a named phase. Others are encoded in a
lease, a timer, a promise, a pair of files or a supervisor observation. The
arrows below describe behavior. Only the field names documented in the
[frontend contract](frontend-contract.md), [API](api.md) and
[operations guide](operations.md) are interface contracts.

## How to follow an operation

1. Identify the owner and the operation identity. A pathname, row index or
   visible tab alone cannot distinguish two consecutive operations.
2. Check availability at dispatch. A status read, quota estimate or removal
   preview can become stale while the user reviews it.
3. Keep the acknowledgment separate from the effect. If the connection fails
   after publication, check the destination before retrying a write.
4. Deliver a late result only to its original owner. Release resources on
   success, cancellation, timeout and failure. Test a second completion.

For browser automation, read `XferryApp.getWorkflowStatus(name)` and use
`XferryApp.describe().workflows` for command discovery. The
[workflow status reference](frontend-contract.md#workflow-status-for-automation)
lists phase keys, counts and actions for each workflow. For deployments,
read `xferry status --instance ID --json` and the operation result. Recheck after
a mutation. Never infer success from an enabled control, a progress message,
an empty list following an error, or a lost connection.

## Browser

Owners below live under `xferry/data/static/ui/`. Test names are relative to
`tests/`. Browser journey names use `python tools/browser_smoke.py --mode NAME`.
Each row describes one independently changing part of the application.

| Workflow and owner | Transitions, guards and recovery | Checks |
| --- | --- | --- |
| Startup and registration, `bootstrap.js`, `app.js` | Register services and commands once → initialize → emit ready. Missing dependencies or duplicate registration fail visibly. A loaded document can still be waiting for discovery. | `test_browser_smoke_spa_readiness.py`, `ui-contracts` |
| Discovery, `core.js` | PING pending → ready or unavailable. A new generation supersedes older replies. Method groups and capability observers update controls. | `test_static_ui_assets.py`, `recovery` |
| Preferences and navigation, `theme.js`, `core.js`, `app.js` | Restore defaults or saved theme and locale → change → persist. Switch workspace → resolve a visible tab → update selection, panel and focus. Keyboard shortcuts respect the active context. | `first-run`, `mobile`, `ui-contracts` |
| Upload selection and preview, `upload.js` | Empty → pending → validate method, profile and MIME → compile preview. Superseded samples and previews from before a send cannot replace the result. | `basic-upload-profiles`, `test_ui_transitions.py` |
| Upload queue and retry, `upload.js` | Idle → checking → sending → idle. Each pending item can be removed until it starts. Sending owns a set of row objects. Success and error belong to the specific item. A retry uses the failed item's request settings. | `test_ui_transitions.py`, `http-errors` |
| Requests and previews, `requests.js` | Prepare → send → response or error. Method availability, the single request and the batch guard dispatch. Preview and response views have separate phases. | `test_request_demo_safety.py`, `request-matrix` |
| Batch, rerun and export, `requests.js` | Run all or rerun issues → running → optionally stopping → stopped or complete. Finish the current check, even if it is the last one. Matrix history, current execution counters and unrun checks are separate. Export only settled results. | `test_request_batch_stop.py`, `request-matrix` |
| Ordinary downloads, `requests.js` | Each request owns its progress row until load, failure, timeout or abort. The shared overlay stays visible until the last row settles. | `test_ui_transitions.py`, `files` |
| File browsing, `files.js` | Browse → loading → complete, stale or error. An empty directory completes with zero items. Only the latest generation updates the listing. A failed refresh can leave a stale list with actions disabled. | `test_files_directory.py`, `files`, `recovery` |
| Details and destructive operations, `files.js` | Select → cache hit or fetch details → show, close or supersede. Confirm deletion or clearing → mutate → refresh. Serialize competing mutations and retain failure information on partial success. | `test_files_action_disclosures.py`, `test_ui_transitions.py`, `files` |
| Advanced session, `advanced-routing.js` | Inactive → creating or checking → active → expire, revoke or invalidate. Timers and responses belong to a generation. The server rechecks ownership and expiry. | `test_advanced_routing_control.py`, `advanced-session` |
| Advanced preview and dispatch, `opsec.js`, `advanced-compiler.js` | Select → normalize → compile → ready or invalid. Only the current selection and session may dispatch. A send or retry owns the dispatch until settlement. | `test_ui_transitions.py`, `advanced-constructor-profiles` |
| Generated page UI, `smuggle.js` | Discover capability → enable or disable → configure and validate → request → show result or error. Consuming a returned link is a separate operation. | `test_static_ui_assets.py`, `smuggle` |
| Dialogs and focus, `dialogs.js` | Open → isolate background and trap focus → confirm, cancel or replace → settle the active promise and restore the appropriate focus target. | `ui-contracts`, `mobile` |
| Notifications and announcements, `notifications.js`, `core.js` | Pending → success or error → dismiss. Pause reasons suspend the timeout until all clear. A newer announcement replaces the pending timer for the same region. | `ui-contracts`, `test_static_ui_assets.py` |
| Errors and inspector, `http-errors.js`, `inspector.js` | Empty → preview or sending → result or error. Retry belongs to the originating action. Replacing that action invalidates stale controls. Redact sensitive fields before display or export. | `test_ui_inspector_redaction.py`, `http-errors` |

### Encrypted transfers

`encrypted-transfer.js` owns the foreground workflow. The network, persistence
and crypto services own transport retries, browser journals and cryptographic
operations. `counts.queued` counts waiting files. `phases.transfer` describes
the foreground operation. A deletion can remain pending while a different
file transfers.

```text
upload          preparing -> uploading -> finalizing -> complete
pause / resume  pausing -> paused -> verifying -> uploading
cancel locally  canceling -> canceled
cancel partial  canceling -> pending-delete -> canceled or complete
deletion        idle -> deleting -> idle or pending

server   partial -> committing -> complete
           |                          |
           +-- cancel or expire       +-- explicit completed-file deletion
```

| Owner | Transitions, guards and recovery | Checks |
| --- | --- | --- |
| Discovery and lists | Validate server capability and browser APIs separately. Refresh partials, files and capacity together. Ignore late list results. An unavailable list cannot establish absence. | `test_encrypted_capacity_ui.py`, `encrypted-compatibility` |
| Queue and active session | Validate aggregate quota → claim preparation → derive and send bounded chunks → finalize. Pause drains the current work. Locks prevent overlapping owners. Network retries honor cancellation. | `test_encrypted_services.py`, `test_encrypted_ui.py` |
| Recovery and deletion | Persist a retryable journal. Compare remote evidence before resuming. A partial cancellation that loses to completion must preserve the complete file. Keep uncertain deletion work pending. A background retry cannot reset the foreground action. | `test_encrypted_recovery.py` |
| Download and cache | Locked → unlock → verify and transfer → save or abort. Browser cache and output destination have different lifetimes. Reconcile cached data before reuse. Server-assisted downloads use a separate stream. | `test_encrypted_recovery.py`, `encrypted-transfer` |
| Server, `encrypted_storage.py`, `handlers/encrypted_files.py` | Reserve → partial → durable committing journal → rename and sync → complete. Startup, get and list can finish an interrupted commit. Delete checks the requested namespace under the storage lock. Invalid storage bindings fail closed. | `test_encrypted_storage.py`, `test_encrypted_storage_binding.py`, `test_encrypted_api.py` |

See [encrypted recovery](encrypted-transfers.md) for the durable format and
operator procedure. Keep passwords and keys out of journals and diagnostics.

### Notepad

| Owner | Transitions, guards and recovery | Checks |
| --- | --- | --- |
| Initialization and transport, `notepad.js` | Idle → shared initialization → ready or unavailable. A socket connects, disconnects and retries independently of the editor. A request ID links each pending operation to its acknowledgment or HTTP fallback. Settle once. | `test_ui_transitions.py`, `notepad` |
| Editor and saves, `notepad.js` | Clean → dirty → autosave or explicit save → clean only for the acknowledged revision. Serialize saves. Reuse a pending create ID after an uncertain outcome. A new edit stays dirty. | `test_ui_transitions.py`, `test_static_ui_assets.py` |
| List, load and delete, `notepad.js` | A new list or load supersedes its predecessor. Check editor identity after decryption. Confirm and finish an outstanding save before delete or clear. Preserve failed selections. Autosave surviving edits under a fresh ID if their original note was deleted. | `test_ui_transitions.py`, `notepad` |
| Server, `notepad_service.py`, `handlers/notepad.py` | Validate → lock → check existence and quotas → replace ciphertext and metadata or roll back. List, load, delete and clear use the same lock. HTTP and WebSocket share this service. | `test_handlers/test_notepad.py`, `test_state_transitions.py`, `test_websocket_handlers.py` |

## Server and ordinary storage

Paths here are relative to `xferry/`.

```text
new -> starting -> running -> stopping -> closed
          |                       ^
          +-- stop or failure ----+

dispatch -> prepare headers and open file -> commit on first write -> finish or abort
                 |                                                       |
                 +-- failure permits one error response                  +-- close resources
```

| Workflow and owner | Transitions, guards and recovery | Checks |
| --- | --- | --- |
| Listener, `lifecycle.py`, `server.py` | Start once. A stop during setup cancels readiness. Close admission, wake sockets, drain workers, stop renewal and finalize resources. Construct a new server for another lifetime. | `test_runtime_boundaries.py`, `test_state_transitions.py` |
| Capacity, `lifecycle.py`, `http/io.py`, `server.py` | Acquire, wait within budget or reject. Release each connection, TLS, body, dispatch or transfer lease once, including cancellation and submission failures. | `test_runtime_capacity.py`, `test_resource_policy.py` |
| HTTP framing and admission, `http/io.py`, `request_admission.py`, `request_pipeline.py` | Read bounded headers → validate peer, host, auth and route → reserve body → dispatch or reject. Carry surplus bytes only into the next request or accepted upgrade. | `test_http/`, `test_request_admission.py`, `test_server_live.py` |
| Method selection, `features.py`, `handlers/registry.py`, `extensions.py` | Validate core and plugin policies → register handlers → resolve an admitted request or reject. A plugin publication remains ordinary content. | `test_core_method_policy.py`, `test_handler_registry.py`, `test_extensions.py` |
| HTTP response, `http/response.py`, `server.py`, `request_pipeline.py` | Verify the opened file before headers. A socket write can partially succeed. After commitment, failures end the connection. Iterator and file streams close the connection and release cleanup callbacks. | `test_request_pipeline.py`, `test_state_transitions.py` |
| WebSocket, `websocket_runtime.py`, `websocket.py` | Admit → handshake → consume complete frames or wait for fragments → ping, timeout, protocol error or close. A session releases its own lease. | `test_websocket.py`, `test_runtime_boundaries.py` |
| Authentication, `security/auth.py` | Queue by peer → admit verification or throttle → success, failure or cancellation → release and update penalty state. Shutdown wakes waiters. | `test_auth_admission.py`, `test_security/test_auth.py` |
| TLS, `security/tls_manager.py` | Select or obtain a certificate → load context → schedule renewal → validate and replace or retain the current context and back off. Shutdown stops the renewal thread. | `test_tls_startup_backoff.py`, `test_tls_renewal.py` |
| Advanced sessions, `advanced_sessions.py`, `handlers/__init__.py` | Create under capacity → bind principal and prefix → admit and touch, revoke or expire. Idle and absolute deadlines apply independently. | `test_advanced_sessions.py`, `test_advanced_session_control.py` |
| Ordinary uploads, `storage.py`, `handlers/base.py` | Reserve → write hidden file → recheck quota → link unique destination → release temporary name. A cleanup failure after the link cannot turn publication into a failed upload. | `test_state_transitions.py`, `test_upload_profiles_and_diagnostics.py` |
| One-shot files, `smuggle/store.py`, `handlers/context.py`, `handlers/files.py` | Exclusive creation → record identity → claim once → clean up after response. Prune only unclaimed, verified files. Explicit delete or replacement invalidates old callbacks. Startup warns about unverified matches. | `test_smuggle_v3_contract.py`, `test_handler_context.py`, `test_state_transitions.py` |

## CLI, deployment and release

Owners below live under `xferry/management/` unless qualified. Deployment
state is observed from several sources. A completed command and a healthy
running service are different observations.

| Workflow and owner | Transitions, guards and recovery | Checks |
| --- | --- | --- |
| Menu, `wizard.py`, `interactive.py`, `terminal.py` | Select instance → observe → choose the primary action. The enhanced menu observes again after dispatch. The plain menu returns the action's exit code. Back and cancel can exit before applying. | `test_interactive_wizard.py`, `test_plain_wizard_transitions.py`, `test_interactive_pty.py` |
| Settings, `xferry/settings.py`, `configuration.py`, `compiler.py` | Resolve sources → edit draft → validate whole profile → review → apply or discard. Restore previous settings on failed health validation. | `test_settings.py`, `test_configuration_workflow.py` |
| Selection and ownership, `instances.py`, `deployment.py`, `managed_state.py` | Discover index entries → select unambiguously → validate manifest, resources and share identity → observe absent, incomplete, stopped, running, retained or broken. Recheck under the mutation lock. | `test_deployment_metadata_io.py`, `test_backend_lifecycle.py` |
| Setup and recovery, `application.py`, `setup.py`, `native_backend.py`, `compose_backend.py` | Plan → validate → provision or reuse retained resources → activate → health check. Failed setup may require repair. Inspect status and doctor before another attempt. | `test_management_setup.py`, `test_backend_lifecycle.py` |
| Credentials and storage changes, `credentials.py`, `storage_rebind.py` | Validate ownership → stage change → activate and verify or restore. Keep passwords out of machine-readable results. Reconcile encrypted sidecars before rebinding a folder. | `test_storage_rebind.py`, `test_management_application_cli.py` |
| Service control, `service.py`, backend adapters | Start, stop or restart → check supervisor and health separately. Unknown observations require diagnosis. | `test_management_service.py`, `test_backend_lifecycle.py` |
| Uninstall and purge, `removal.py`, backend adapters | Preview removal, retention and uncertainty → confirm purge → recheck ownership → remove runtime or purge owned state. Preserve the shared folder. Native purge also preserves the original `files` directory after remapping. Review a changed plan again. | `test_backend_lifecycle.py`, `test_management_releases.py` |
| Updates and rollback, `release_verifier.py`, `releases.py`, `compose_backend.py` | Verify target → stage → switch → check exact health → commit or restore. Incomplete restoration requires inspecting the active version. | `test_management_releases.py`, `test_native_release_application.py` |
| Progress and interruption, `progress.py`, `cli.py` | Stage running → done or failed. Observer faults do not decide the outcome. Interruption while applying can leave changes. Consult the result code and suggested checks. | `test_operation_progress.py`, `test_management_application_cli.py` |
| Distribution, `tools/production_release.py` and release workflows | Verify candidate provenance and identities → promote matching artifacts → verify published identities. Inspect existing release state before resuming an interrupted publication. | `test_candidate_promotion.py`, `test_production_release_state.py` |

## Changing a workflow

For each new transition, name the prior state, trigger, guard, owner of side
effects, terminal result and recovery observation. Add a deterministic test
with a delayed acknowledgment, competing command or injected fault. For a
presentation-only change, check the visible state and keyboard behavior.
Update this map and the affected contract together. See
[ADR-014](ADR/ADR-014-workflow-state.md) for the ownership decision.
