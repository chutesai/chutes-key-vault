# Building and testing

## Requirements

- Git and Python 3.12 (`python3 -m venv`).
- For the image: Docker that can run privileged containers, and network access to Docker Hub
  (the pinned `python:3.12-slim-bookworm` base and `moby/buildkit` images) and PyPI (the hashed
  wheels).

## Tests

```bash
make test
```

`make test` creates `.venv` from `requirements-test.txt` (every package pinned with its sha256
digests; the image's packages at the image's versions, plus pytest), then runs:

- `tests/unit/key_vault` with `--confcutdir=tests/unit/key_vault`; `scripts/no_skips.py` fails the
  run if any test is skipped;
- `tests/tooling` (the vendored-sources checker);
- `tests/fixtures/generate_volume_approval_vectors.py --check` and
  `tests/fixtures/generate_runtime_events_vectors.py --check`: the shared approval and runtime
  events vectors are their generators' output, byte for byte;
- `scripts/vendored.py check`: the vendored chutes-attest copy is the pinned one.

`make lock` re-resolves `requirements-test.txt` from `requirements-test.in` with `uv`.

## Image

```bash
images/key-vault/build.sh [--config FILE] [--epoch SECONDS] ENV OUT_DIR [COMMIT]
make image ENV=vms COMMIT=<commit>
make repro ENV=vms COMMIT=<commit>
```

The build is reproducible: two builders that build the same commit get the same manifest digest.

- **Inputs.** The build context is `git archive COMMIT` of `images/key-vault`,
  `src/chutes-key-vault`, `src/chutes-attest/chutes_attest` and
  `src/chutes-guest-common/chutes_guest_common`, so
  file contents and modes are git's, never the checkout's. The base image is pinned by digest, the
  wheels by hash (`images/key-vault/requirements.lock`, installed with `--require-hashes
  --only-binary=:all:`), and BuildKit by digest.
- **Time.** `SOURCE_DATE_EPOCH` is the commit's committer time. BuildKit's `rewrite-timestamp`
  sets every file time later than it to it, and the Dockerfile sets the times of `/opt/kv` and
  normalizes its modes. Times earlier than `SOURCE_DATE_EPOCH` are kept, so a build reproduces only
  when it runs after that time.
- **Identity.** The digest depends on the bytes copied into `/opt/kv`, on the final stage's
  instruction text (BuildKit records it in the image history), on the baked configuration and on
  `SOURCE_DATE_EPOCH`. A later commit that leaves these inputs unchanged rebuilds an earlier release
  with `--epoch <that release's commit time>`. CI builds every commit, including a pull request's
  merge commit, with the `SOURCE_DATE_EPOCH` that `README.md` publishes and requires the digest
  `README.md` publishes.
- **Output.** `OUT_DIR/image.tar` (an OCI archive), `OUT_DIR/digest` and `OUT_DIR/build.json` (commit,
  epoch, environment, configuration sha256, digest, BuildKit image, builder host).

`ENV` names the baked configuration, `images/key-vault/config/ENV.json`. The service refuses a
configuration that is not exactly the expected document, and the Confidential Space launch policy in
the image's labels admits no command or environment override, so a replica always runs the baked
configuration. `--config FILE` builds an environment whose configuration is kept outside this
repository: `FILE` must be named `ENV.json`, and the commit must not hold a configuration of that
name.

### Site configuration

`images/key-vault/config/vms.json` names what the service binds to on vms.chutes.ai:

| Field | Value |
|---|---|
| `kms_key` | The Cloud KMS key that wraps the master key backup |
| `wip_provider` | The workload identity pool provider whose condition admits this image |
| `backup_bucket`, `backup_object` | The master key backup (KMS ciphertext only) and, under `approval_prefix`, the approval records |
| `catalog` | The signed site trust catalog: URL, publisher key, environment, audience, refresh interval |
| `launch_key_pem` | The validator's launch key (P-256), which signs every release claim |
| `container_projects` | The Google Cloud project numbers whose instances may receive volume keys |
| `attestation_audience` | The audience of the service's attestation tokens |

## Vendored sources

`src/chutes-attest/chutes_attest` is a copy of the `chutes_attest` package of
[chutesai/chutes-attest](https://github.com/chutesai/chutes-attest). `sources.lock.json` pins it by
the git tree id and the sha256 of its file listing (path, mode, size and sha256 of each file):

```bash
python3 scripts/vendored.py check                                  # offline: HEAD and the work tree
python3 scripts/vendored.py verify --source <chutes-attest clone> --ref origin/main
```

The copy changes only together with the lock, to a chutes-attest commit. The lock pins the
commit of chutes-attest's tag `v0.8.5`.

`src/chutes-guest-common/chutes_guest_common` holds six modules of `chutes-guest-common`, the
shared package of the Chutes guest software: `custody_contracts.py` and `custody_crypto.py` (the
custody envelope and signed documents the guest opens), `report_data_tags.py` (the quote
report-data domain tags), `runtime_events.py` (`chutes-runtime-events/v1`: the guest's runtime
event log, its replay and its rules; chutes-attest carries the same module), `owner_phrase.py` and
`bip39_english.txt` (the recovery phrase format of the owner's approval key, used by the tests and
the vector generator). The image copies `custody_crypto.py`, `custody_contracts.py`,
`report_data_tags.py`, `runtime_events.py` and `__init__.py`. They are byte for byte the guest's
modules, so the service and the guest use the same wire format and the same event rules.
