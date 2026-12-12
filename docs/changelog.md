<!-- Generated from ../CHANGELOG.md by tools/sync_docs.py. Edit CHANGELOG.md and rerun the sync tool. -->

# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Documentation

- Add a local preview profile and clarify foreground setup, transfer recovery,
  managed upgrades and rollback, and browser automation.

## [0.5.2] - 2026-12-12

### Added

- Read-only browser workflow status with action availability, reason codes
  and counts. The Requests batch stop action is available to automation.
- Managed removal previews now distinguish removal, retention and uncertain
  resources. Interrupted changes give scripts recovery guidance.

### Fixed

- Preserve unverified temporary-looking files at startup and warn operators.
  A late one-shot response cannot consume a replacement uploaded through xferry.
- Keep upload queues, file listings, retries, note edits and encrypted transfer
  recovery consistent when operations overlap or finish out of order.
- Prevent repeated server starts and second HTTP responses after a partial write.
  A temporary cleanup error no longer reports a published upload as failed.

## [0.5.1] - 2026-11-08

This tag did not reach public distribution. Its changes are included in 0.5.2.

### Added

- Protected testing branch with versioned TestPyPI, signed native and Docker
  previews, exact CLI/runtime build identity and manual VPS acceptance before
  stable release preparation.
- Explicit stable/testing setup and updates, plus a retained stable runtime and
  compatible configuration for rollback after multiple preview updates.
- Aggregate CI gate with documentation-only checks for prose changes.
- A keyboard-driven terminal wizard for setup and configuration, with back
  navigation, field validation, searchable settings and a review before applying.
- Live operation stages and elapsed time during installation and configuration.
  Use the global `--plain` option for the numbered text interface.
- Authenticated health latency measurements on populated workspaces and
  disk-backed Chromium encrypted-transfer memory, storage and reload-recovery
  measurements.

### Fixed

- Bound buffered HTTP connection remainders and require ASCII decimal
  `Content-Length` values; preserve initial WebSocket frames received with the
  upgrade request.
- Isolate package artifact tests from local worktrees and verification files
  while retaining current package inputs and Git-free builds.
- Retain temporary pytest directories only for failed tests, with one retained
  run.
- Show the correct controller and instance commands after setup, preserve
  module and sudo invocations, and quote PowerShell commands correctly.
- Use the minimal pipx installation dependencies in the setup documentation.
- Pin native builds to Python 3.12.16 and bound retries and timeouts for
  transient downloads.

## [0.5.0] - 2026-11-03

### Changed

- Unified foreground, native and Compose journeys around versioned profiles,
  checked deployment manifests, observed states and a shared management service.
- Separated TCP, TLS, authentication, short operations, transfers and WebSocket
  capacity; idle sockets no longer consume processing workers.
- Added reversible directory ACL grants and ownership-based removal, preserving
  shared files and the separately installed controller.
- Moved certificate state into the deployment's explicit private state root.
- Simplified Upload with a file chooser first and collapsed advanced controls.
- Start a new compatible managed release line at 0.5.0. Older deployment and
  configuration formats require the explicit migration procedure.

### Fixed

- Require explicit purge confirmation in the shared management application and
  both backends. Declining the prompt cancels removal; scripts require `--yes`.
- Preserve shared folders during purge, including the native default folder,
  and retain a service account still needed by those files or directories.
- Keep native state-directory permissions consistent across start and recovery;
  handle an already removed primary group and a confirmed missing inactive unit.
- Use the same TLS hostname for retained-service recovery and health diagnostics.
- Recognize the generated retained-state manifest in the installer, suppress
  credentials in both JSON output streams, and reject retired modules in archives.
- Refuse native bind mappings that would expose private transfer state,
  including nested paths and symlink aliases.
- Use an admitted certificate hostname when displaying URLs for file-based TLS.
- Exercise the current configuration and lifecycle contracts in native release
  fixtures and standalone executable checks.

### Removed

- Automatic conversion of old profiles, deployment schemas and release checkpoints.
  Unsupported formats are refused without changing their files.

## [0.4.0] - 2026-10-30

### Added

- Stop Requests batches after the current logical check, retaining partial
  reports and attempt history, with a complete checking/reporting guide.
- Offline encrypted-storage validation and explicit directory rebind, a cold
  backup/restore runbook and a synthetic HTTP restore rehearsal.
- Authenticated TLS transfer measurements with bounded-memory acceptance,
  restart recovery and advisory weekly performance comparisons.
- Firefox and WebKit base-workflow checks alongside the full Chromium suite,
  with explicit Large files capability checks and browser support documentation.

## [0.3.2] - 2026-10-28

Includes the setup, configuration, migration, and file-transfer features from
`0.3.1`.

### Fixed

- Use a compatible toolchain for public pipx installation checks, preventing
  the bootstrap's shared pip upgrade from conflicting with CI tool constraints.

## [0.3.1] - 2026-10-28

PyPI-only partial publication: the wheel and source distribution were published
with verified hashes. Public pipx checks then stopped on a bootstrap dependency
conflict. No GHCR image or public GitHub Release was published for this version.

### Added

- Install on the server host with `xferry setup` for native Linux or Docker,
  signed release verification, HTTPS, generated 12-character Basic Auth
  credentials, and a checked connection URL.
- An interactive `xferry config` editor and complete setting explanations,
  defaults, examples, constraints, and effective values for scripts.
- Direct `files_dir` selection with stable platform defaults and separate
  private state for notes, certificates, and encrypted-transfer recovery.
- Automatic renewal of built-in ACME certificates without interrupting active
  transfers.

- Production release and release-incident runbooks covering exact-version
  go/no-go, publish order, partial-release recovery, signing-key custody, and
  operator rollback communication.

### Changed

- **Breaking:** simplify access, HTTPS, and logging to `access`, `https_mode`,
  `log_level`, and `log_format`. Retired INI keys, environment variables, and
  CLI options are rejected; use the migration guide for existing profiles.
- **Breaking:** remove public `install`, `configure`, and `examples` commands;
  use `setup`, `config`, and the concise command help. Configuration selection
  consistently uses `--config FILE`.
- Configuration changes apply to running installations with health verification
  and rollback. Stopped servers stay stopped; ordinary Docker edits retain the
  pinned image.
- Native upgrades from the old settings format stage configuration and service
  unit conversion together. Failed activation restores the previous deployment;
  the new portable CLI can also roll back to the matching retained old format.
- Unify native and Docker lifecycle commands, including start, stop, status,
  logs, update, rollback, uninstall, and reinstallation with retained data.
- Use protected authentication files and the credentials action instead of
  inline passwords. Opening a browser remains a launch-only option.
- Shorten onboarding and operations documentation while keeping full settings,
  API, recovery, and migration references separate.

- Refresh runtime dependencies and contributor tooling together, keeping CI,
  pre-commit hooks, and release verification dependency pins aligned.
- Production drafts are resolved through authenticated paginated listings and
  bound numeric Release IDs; public pipx and anonymous native image checks run
  before the signed GitHub Release becomes visible.
- Main pushes validate documentation; Pages publication now requires successful
  production and signed public-channel evidence for the documented source.
- Signed platform manifests also authenticate the Python distributions,
  candidate inventory, and archive containing the complete OCI graph.

- Release security documentation separates `production-release` signing-key
  custody and its single release authorization from the secret-free
  `release-production` automatic publication boundary.

### Fixed

- Align release candidate containers with the standard Docker runtime: use
  canonical launch options, keep private state under writable `/data`, and use
  the same pinned base image.
- Validate managed diagnostics against the installed CLI contract, including
  the files-folder check in the new CLI.
- Preserve service-owned Basic Auth files through deployment checkpoints,
  update, and rollback while keeping control files and checkpoints root-owned.
- Preserve passwords, file paths, notes, certificates, and encrypted state
  during supported migration and retained-data reinstallation.
- Honor the saved foreground profile and explicit setup options, use the same
  CLI during privilege handoff, and reject secret-bearing retired options
  without echoing their values.
- Generate unique HTTP demo files without pre-deleting existing user files,
  remove unused upload-comparison code, and clarify the scope of clear-all.

## [0.3.0] - 2026-10-28

Unpublished candidate. Release preparation stopped before signing and
publication when the candidate container failed its startup check. No packages
or container images were published. Its changes are included in `0.3.1`.

## [0.2.1] - 2026-10-27

Public two-version managed update and rollback acceptance is established by
successful production lifecycle checks after publication.

### Changed

- Use one `production-release` approval after candidate, quality, security, and
  native readiness checks. Signed draft creation, PyPI, GHCR, GitHub Release,
  and public consumer checks then proceed in the enforced dependency order
  without additional publisher approvals.
- Align release, signing-key, threat-model, and incident-response documentation
  with the single authorization while retaining separate publisher permissions,
  immutable artifacts, and the final managed lifecycle and Pages gates.

### Fixed

- Reject missing release dependencies, bypass conditions, and error suppression
  in the signer, publisher, and blocking consumer jobs through executable policy
  checks and mutation regressions.
- Clarify that managed rollback requires trusted current state and a still-trusted
  target; signing-key compromise can require reviewed trust-root recovery instead.

## [0.2.0] - 2026-10-01

### Added

- Portable pipx, signed managed Linux, and immutable container installation
  journeys with generated CLI and managed-host references.
- Exact-version managed update, health-gated activation, rollback, and
  conservative uninstall documentation.

## [0.1.0] - 2026-08-20

### Added

- The xferry HTTP server, browser UI, and contributor source workflow.
- Basic file upload, browsing, download, deletion, and inspection APIs.
- Standard, custom, Advanced Session, NOTE, WebSocket, and SMUGGLE workflows.
- Explicit `none`, XOR, and AES-256-GCM payload modes.
- Local, local-secure, and public-direct launch presets.
- TLS, Basic Auth, browser-origin checks, request limits, storage quotas, path
  containment, and redacted diagnostics.
- Opt-in resumable client-encrypted streaming transfers up to 2 GiB, with
  browser-side download and confirmed one-shot server decryption.
