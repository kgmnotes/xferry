<!-- Generated from ../CONTRIBUTING.md by tools/sync_docs.py. Edit CONTRIBUTING.md and rerun the sync tool. -->

# Contributing

Focused fixes, tests, and documentation improvements are welcome. Open an
issue before a large behavior or protocol change so the contract can be agreed
before implementation.

For a map of the source, execution paths and focused tests, read the
[developer guide](developer-guide.md).

## Working on workflows

Contributors and coding agents can use the [state machine map](state-machines.md)
to locate the owner, recovery rules and relevant tests. Reproduce the failure
at the boundary where an operation can be interrupted, repeated or superseded.
Keep action guards next to the owner and test that commands and controls agree.
Update the map when a guard, terminal state or recovery procedure changes.

For browser automation, discover commands with `XferryApp.describe()` and read
`XferryApp.getWorkflowStatus(name)`. Keep diagnostics free of file names,
editor content, credentials, raw errors and request data. For deployment
automation use `--json`, check the exit code and observe the selected instance
again after an interruption. Use disposable local roots for integration checks.

## Development setup

Use Python 3.11 or newer for development and pre-commit hook environments;
Python 3.12 is recommended. The application continues to support Python 3.10
through 3.14. Its runtime, test, and lint checks still cover Python 3.10, but
the `dev` extra installs pre-commit only on Python 3.11 and newer so its pinned
dependencies can use supported security fixes.

```bash
git clone https://github.com/kgmnotes/xferry.git
cd xferry
python3.12 -m venv .venv
. .venv/bin/activate
PIP_CONSTRAINT=constraints/ci.txt python -m pip install -e '.[dev,lint,test,docs]'
pre-commit install
```

`constraints/ci.txt` pins the toolchain used by CI, documentation, security
checks, and container builds. Create a separate Python 3.10 environment when
checking the minimum application runtime; run hooks from the development
environment above.

On Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:PIP_CONSTRAINT = "constraints/ci.txt"
python -m pip install -e ".[dev,lint,test,docs]"
Remove-Item Env:PIP_CONSTRAINT
pre-commit install
```

## Branches and commits

Create a short-lived feature branch from `testing` and open its PR into
`testing`. Use Conventional Commit summaries, for example
`fix(upload): reject an invalid filename` or `docs(api): clarify session ownership`.
Use automated agent review and resolve its findings before merging. During
active development, human PR approval is not required. The protected `testing`
branch requires the aggregate `CI gate`: documentation-only changes run the
documentation checks, while code, dependencies, workflows and tools run the full
checks. See [the testing channel guide](testing-channel.md) for preview
installation, manual VPS checks and rollback.

After the owner accepts an exact preview on their VPS, prepare its final version
and changelog for protected `main`. Existing main status checks remain required
until the aggregate gate is present there. Functional changes after acceptance
need a new preview. Development review does not authorize production publication;
the separate `production-release` signer approval still authorizes the exact
prepared version, source and artifacts. See the
[release runbook](https://github.com/kgmnotes/xferry/blob/main/docs/release-runbook.md).

## Checks

Run the checks relevant to your change. For documentation-only edits, run the
documentation generators/guards and strict MkDocs build; runtime tests are not
required. CI makes the same conservative path classification. The complete local
set for code changes is:

```bash
python -m pip check
python tools/check_dependency_constraints.py --constraints constraints/ci.txt
ruff check xferry tests tools
ruff format --check xferry tests tools
mypy xferry
pytest --cov=xferry --cov-report=term-missing
python tools/render_settings.py --check
python tools/render_contracts.py --check
python tools/sync_docs.py --check
python tools/check_stale_docs.py
python tools/check_public_surface.py
mkdocs build --strict
```

Browser changes also require the affected browser smoke mode. Available modes
include `first-run`, `ui-contracts`, `request-matrix`, `advanced`, `files`,
`notepad`, `mobile`, and `full`.

```bash
python tools/browser_smoke.py --mode full
```

The helper defaults to the same pinned `@playwright/cli@0.1.23` as CI. An
explicit `PWCLI` wrapper overrides that default; implicitly discovered,
unversioned wrappers do not. Keep browser Web APIs inside `page.evaluate`
callbacks: the CLI driver sandbox need not expose them. On failure, bounded
CLI output is retained beside the journey's diagnostics, and JSON embedded
in an error is never accepted as a successful journey receipt.

Without `--target-url`, `full` runs the cross-tool scenario and every named
journey in separate browser sessions and temporary server roots, including
encrypted transfers. Each journey keeps its own diagnostics; any failure
fails the complete aggregate. The aggregate receipt records completed
journeys, not merely the available mode names.

With `--target-url`, `full` retains only the cross-tool scenario against that
external server and reports that narrower coverage explicitly. It is not an
isolated full-aggregate receipt. Prefer an explicit named mode for external
checks, and use only a disposable server you own: browser journeys modify
files and notes.

## Documentation

The root files `API.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, and `SECURITY.md`
are canonical. Their `docs/` copies are generated. The marked settings regions
in the Docker and systemd INI examples come from the operator settings schema;
the marked method and capability tables in `API.md` come from the runtime
contract registries. Regenerate all derived files in this order:

`docs/cli-reference.md` is the generated CLI reference captured from the real
English dispatcher. `docs/managed-hosts.md` is the generated managed support
matrix sourced from the runtime host contract.

```bash
python tools/render_settings.py --write
python tools/render_contracts.py --write
python tools/sync_docs.py --write
python tools/render_settings.py --check
python tools/render_contracts.py --check
python tools/sync_docs.py --check
```

Keep API examples synchronized with actual handlers and tests. Architectural
decisions live in `docs/ADR/`. Update an active ADR only when the decision
itself still holds; otherwise replace the decision set deliberately.

## Code conventions

- Use Python 3.10-compatible syntax and type public production code.
- Use `pathlib.Path` for paths and the shared descendant resolver for
  user-supplied path components. See
  [ADR-004](ADR/ADR-004-upload-containment.md).
- Use `secrets` for security-sensitive randomness.
- Keep response errors in the documented four-field JSON envelope.
- Keep user-facing logs, CLI help, responses, and documentation in English.
- Never log credentials, Advanced Session tokens, payload keys, note keys, or
  plaintext content.

## Adding an HTTP method

1. Add or extend the scoped handler in `xferry/handlers/`.
2. Add one `CoreMethodSpec` in `xferry/features.py`.
3. Add unit and integration coverage for dispatch, CORS, browser mutation
   policy, and `PING` discovery where applicable.
4. Document the wire contract in `API.md`.
5. Add an ADR only when the change makes a durable architectural decision.

## Writing a plugin method

Plugins are loaded only through an explicit operator allowlist. A
`PluginMethodSpec` handler has the signature
`(HTTPRequest, HandlerContext) -> HTTPResponse`. The frozen, slotted public
boundary is exactly `PluginServices(upload_dir, upload_storage)` inside
`HandlerContext(services, plugin_name)`: handlers may read
`context.plugin_name`, `context.services.upload_dir`, and
`context.services.upload_storage`.

The former `context.server` reference is removed without a property, alias,
`__getattr__`, or compatibility shim. No authentication controller, request
pipeline, TLS or lifecycle state, metrics collector, Notepad service, Advanced
Session store, or SMUGGLE coordinator is part of the supported plugin API.
Publish bytes with the quota-aware
`context.services.upload_storage.publish_bytes(file_path, data)` service;
`file_path` must be a direct child of `context.services.upload_dir`. Do not
write directly into the upload directory when publishing a plugin result.

Plugin publication does not grant SMUGGLE provenance. An ordinary XHTML file,
including one with a SMUGGLE-like name, remains an ordinary upload and is sent
as an attachment; only artifacts registered by the core SMUGGLE coordinator
retain the runnable, one-shot contract. Request admission and authentication
complete before plugin dispatch. Core override and public-direct plugin use
each require explicit operator opt-in.

## Distribution verification

The source checkout is the contributor workflow; it is not the first user
installation path. Public user documentation separates portable pipx, managed
Linux, and immutable container lifecycles. Release automation must promote one
verified candidate without rebuilding, and production publication remains
behind protected approvals. Do not deploy release-branch documentation before
the corresponding artifacts are activated. Local Compose examples may build
the checkout only when they are clearly labelled as contributor examples.

## Security reports

Do not report vulnerabilities in a public issue. Follow the private process in
[SECURITY.md](security.md).
