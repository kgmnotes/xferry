# Test a preview build

Use the protected `testing` branch's published previews to try upcoming changes.
For a local trial, [install the preview CLI](#install-and-update) and
[run it on your computer](#try-a-preview-locally). No VPS or public listener
is required. For the normal stable CLI use [PyPI](quick-start.md#install-the-cli).

A commit on `main` can precede publication. A successful preview build neither
deploys to a host nor authorizes production signing.

## Development and publication

Create feature branches from `testing` and open PRs into `testing`. The required
`CI gate` combines the relevant checks for the exact commit. Changes confined
to recognized documentation paths such as Markdown under `docs/` run the
documentation checks and skip package publication. Other paths, including
INI examples, run full checks and can trigger a preview on `testing`.
Manual Testing Builds dispatch on `testing` can rebuild a commit with a new
identity.

The `[testing].target_version` value in `packaging/channels.toml` at the
selected source commit determines the target. CI stamps a temporary source
tree with a unique PEP 440 version of the form `X.Y.Z.devN`, the source SHA
and a `run.attempt` build ID. The branch keeps its original version markers.

The wheel and sdist on TestPyPI, the signed Linux x86_64 and aarch64
executables in the `testing-vVERSION` GitHub prerelease and the multiarch
image in `ghcr.io/kgmnotes/xferry-testing` share this identity.

Testing manifests use a separate signing key. The signed manifest authenticates
the SHA-256 of `testing-images.json`, which selects the Docker digest.
Setup and update require the CLI and runtime to have
exactly the same version, source SHA and build ID. Install the wheel belonging
to the selected build first. Missing artifacts or an identity/signature mismatch
stop the operation; they never select a stable artifact as a fallback.

The Testing Builds workflow verifies published bytes, TestPyPI hashes and
anonymous access to both image architectures, then attaches
`testing-ready.json` to the prerelease. Use only a build with that report and a
successful workflow. A partially published build is not ready.

## Install and update

Open the selected [testing prerelease](https://github.com/kgmnotes/xferry/releases)
and download its `testing-ready.json`. It records the exact version, source,
build ID, image digest and copyable commands. Use `commands.pipx` to install a
separate `xferry-preview` command. Its hash-pinned wheel URL comes from TestPyPI;
dependencies use the normal PyPI index. A venv user can use `commands.pip`
instead; replace `xferry-preview` with `xferry` in the lifecycle commands when
using that venv. Do not combine TestPyPI and PyPI with `--extra-index-url`.

If you need pipx, follow the [platform instructions](quick-start.md#install-the-cli).
On a fresh Debian or Ubuntu host, install it before running `commands.pipx`.

```bash
sudo apt update
sudo apt install --no-install-recommends pipx
pipx ensurepath
```

Start a new terminal if needed, run the exact `commands.pipx` from the report
and check `xferry-preview --version` against its `version` field. The command
uses `--force` to replace a previously installed preview.

### Try a preview locally

On a clean test account or disposable VM, start the foreground server with
`xferry-preview run --open`. The `-preview` suffix separates the executable.
It does not isolate your profile, files, browser storage or private state.

If you already use xferry on this computer, save the
[local preview profile](examples/local-preview.ini) as `local-preview.ini`
outside any shared folder. It selects loopback port 18080 and
`~/xferry-preview-files`. Choose a different unused port or empty directory
if either is in use. Check for `XFERRY_*` environment overrides and keep
the profile at the same absolute path between runs.

From the directory containing the profile, validate it and check the
effective `host`, `port`, `files_dir` and `state_dir` before starting.

```console
xferry-preview config check --config local-preview.ini
xferry-preview config show --all --config local-preview.ini
```

If the paths are separate from your normal data, start the preview.

```console
xferry-preview run --config local-preview.ini --open
```

[Check readiness and send a file](quick-start.md#send-a-first-file).
Use <http://127.0.0.1:18080> in place of port 8080 for the sample profile.
Compare the version in `PING.server` with the preview version, then stop
with `Ctrl+C`. This check covers the foreground server only.

### Install a service or container

The report's `commands.native` and `commands.docker` both request **public**
access and share `/srv/share`. Check [public HTTPS requirements](public-direct.md)
first. For a private trial on an isolated host, choose one of the examples
below and replace `VERSION` with the exact preview version. Use a fresh,
dedicated folder. The native service requires a [supported host](managed-hosts.md).

```console
xferry-preview setup --channel testing --to VERSION --backend native --access private --files-dir /srv/share
```

For Docker, use a folder your user can manage.

```console
xferry-preview setup --channel testing --to VERSION --backend docker --access private --files-dir ~/xferry-share
```

Save the URL, credentials and deployment ID. The native service uses a signed
standalone executable and Docker uses the verified image digest. Neither
requires a checkout.

### Update an existing deployment

Take a [cold backup](backup-restore.md) before changing channels. Install
the matching preview wheel. Preview the report's `commands.update` with
`--instance ID --dry-run`, then remove `--dry-run` to apply the change.
The first stable-to-testing switch requires `--channel testing`. Later updates
retain the recorded channel by default. Replace `ID` with the deployment ID
and check identity and health.

```console
xferry-preview status --instance ID --json
xferry-preview doctor --instance ID --deep --json
```

## Rollback and manual checks

When switching from stable to testing, xferry retains the last stable runtime
and its compatible profile, compiled configuration and service definition.
Further preview updates do not rotate this stable snapshot out of history.
Rollback keeps the active credentials and user data.

Review `xferry-preview rollback --channel stable --instance ID --dry-run`.
If the expected stable snapshot is available, restore it and check readiness.

```console
xferry-preview rollback --channel stable --instance ID
xferry-preview doctor --instance ID --deep --json
```

A fresh preview installation has no previous stable snapshot.
Rollback between previews requires installing the target preview's CLI wheel
and selecting that exact retained version with `--to VERSION`.

For manual private-service checks, an isolated Ubuntu VM running systemd
can exercise the native lifecycle. Use a clean machine for setup and a
separate stable deployment for update and rollback.

1. Check the interactive installer and settings. Verify authenticated
   readiness and the exact expected server version.
2. Upload a test file, download it, restart the deployment and verify the
   bytes again. Keep the original outside the shared folder.
3. On the stable deployment, check the same file and configuration before
   updating, after the preview update and after stable rollback.
4. Record the backend, OS, architecture, versions and outcomes without
   credentials. Private loopback checks do not exercise external DNS,
   certificate issuance, renewal or public ingress.

Repeat relevant checks for each intended backend and architecture. Record
the environment used and any untested public paths for the release owner.

## Accept and prepare stable

After the owner explicitly accepts the exact tested build, record its version,
source SHA and build ID with **Testing Acceptance**. The workflow is dispatched
from protected `main`. Set `confirm_vps_checks` only when the owner has
accepted the environment and the completed manual checks for that build.
The workflow attaches an immutable
`testing-acceptance.json` receipt. Neither this workflow nor a `testing` push
creates a production tag.

Merge the accepted `testing` history into `main` without squashing its source
ancestry, then add a final release commit. Its allowed
changes are version markers, changelog/generated version metadata and the exact
`[promotion]` selection in `packaging/channels.toml`:

```toml
[promotion]
version = "THE_ACCEPTED_PREVIEW_VERSION"
source_commit = "THE_ACCEPTED_SOURCE_SHA"
build_id = "THE_ACCEPTED_RUN.ATTEMPT"
```

The production preflight verifies the accepted preview's signatures, receipt
and restricted source diff. Functional changes require another preview and
manual acceptance. The final stable package is rebuilt and tested with its
final version. Its bytes differ from the `.dev` package. Continue with the
[production release runbook](release-runbook.md), including the existing single
production signing approval.

## Maintainer configuration

Protect `testing` with the required `CI gate`, PR review policy and no forced
pushes. Keep existing `main` checks until the new gate exists on `main`; then
migrate its protection deliberately. During rollout, `main` also emits the
three legacy security contexts from the reusable security result, without
running the audits twice. The `testing-signing` environment permits
only the protected `testing` branch, with no repeated production approval. It
contains `XFERRY_TESTING_SIGNING_KEY_PEM` and
`XFERRY_TESTING_SIGNING_KEY_ID=xferry-testing-2026-11`. The public key is
`6086c4feb99d9ef9b059c9df6d11fcbbfdb7a89ed82b43782b387b0b78c7cf4f`.

The existing TestPyPI trusted-publisher mapping continues to use `testpypi.yml`
and environment `testpypi`; allow `testing` there without a reviewer gate.
Production workflows still use their own environments, approval and signing key.
Set the separate `xferry-testing` GHCR package public so clean VPS installs need
no registry login. Ready verification fails while anonymous pulls are blocked.
