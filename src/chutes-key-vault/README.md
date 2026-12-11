# chutes-key-vault

The key service for Chutes-managed container-volume keys, one container in Google Cloud Confidential
Space on Intel TDX. The repository's `README.md` covers the build and verification; this file
describes the wire formats and the checks. The module docstrings of `chutes_key_vault` give each
step in full.

## The validator's requests

`/v1/wrap` and `/v1/approve` answer only the validator: each request carries
`Authorization: Bearer <claim>`, an ES256 JWT under the validator's launch key (the key the baked
configuration names) with header `typ` `chutes-key-vault-request+jwt` and exactly the claims `iss`
(`chutes`), `aud` (`chutes-key-vault`), `iat`, `exp` (at most 120 s later), `route` and
`body_sha256` (sha256 of the canonical JSON body: sorted keys, compact, ASCII). Anything else is
401 `request_unauthenticated`.

## Volume keys

`POST /v1/wrap {volume_id, owner_id, approval_key}` binds the volume to its owner and approval key
and makes a 32-byte key K inside the TD; it returns K's blob and a creation receipt signed by the
service key. The binding is written once as `gs://<bucket>/approvals/<volume_id>/binding`, sha256
of `{schema: "chutes-key-vault/volume-binding/v1", volume_id, owner_id, approval_key}` (canonical
JSON). A retried wrap for the same owner and key makes another blob of the same binding; a wrap for
another owner or key is 409 `volume_bound`. The blob is version 2: K under AES-256-GCM with a key
derived from the master key, and the volume, the owner and the owner's approval public key as
associated data. The validator stores blobs, never keys. The owner's client checks the receipt
against the pinned service key, so the approval key sealed into the volume is the owner's, and the
binding keeps any other blob of the volume from being approved or released.

## Approvals

`POST /v1/approve {blob, approval}` records the owner's signed approval (the allowed container image
digests and SSH keys, and a sequence number) write-once as
`gs://<bucket>/approvals/<volume_id>/<sequence>`, which holds sha256 of `{schema:
"chutes-key-vault/approval-record/v1", approval_sha256, approval_key}`: the approval and the key
that signed it. The blob must be the volume's binding (409 `blob_refused`). A volume made before
bindings existed has none, and its earlier records hold the approval's sha256 alone: its first
approval or release since binds it to the blob that comes with an approval its key signs, and
those records stay current for blobs of that binding. Sequences are contiguous, the bucket's
retention is locked, and the service reads every object version (a record is its first
generation), so deleting or replacing a live object does not roll the latest approval back.

## Releases

`POST /v1/release {blob, nonce, context, evidence, release_claim, approval}` returns K only when:

1. the blob opens and names the context's volume;
2. the context is the validator's open context plus three values the measured guest asserts:
   `recipient_key` (its X25519 key for this open), `image_digest` (the container image it will
   run) and `ssh_key_sha256` (its owner SSH key, or null), with `version` 1; or all of that with
   `version` 2 and the volume's `approval_key`, which must be the blob's;
3. the validator's ES256 release claim, under its launch key, names the same context, volume,
   server, config and job, and the blob's owner as the owner of the volume, the job and the chute;
4. the blob is the volume's binding, and the approval is signed by the sealed approval key, lists
   the image (and the SSH key), and is the volume's latest recorded approval;
5. the guest's TDX or SEV-SNP evidence binds `report_data_nonce("luks", nonce, sha256(context)) ||
   attested_spki_sha256` and matches an entry of the current signed site trust catalog that
   carries `volume_key_release: true`; for an entry that records runtime events, the guest's event
   log in the evidence holds (Runtime events, below).

The service verifies the evidence itself with chutes-attest: the Intel and AMD certificate chains;
for TDX, the instance identity token the validator signs for a GCP TDX instance in Chutes' own
project (`model_a_identity`; chutes-attest calls this deployment "Model A") and Google's provenance
of that instance; for SEV-SNP, the GCE vTPM quote. An entry with `firmware_floor` admits
Google-endorsed firmware at or above its floor, fetched from Google's `gce_tcb_integrity` bucket and
verified under the pinned GCE root.

The answer is K sealed to `recipient_key`, an Ed25519 signature of the service key over
`{envelope_sha256, context_sha256, volume_id, kid, approval_sha256}` (for a version 2 context also
`approval_key`), and the approval, which the guest checks and uses to pin the container's SSH keys.
A guest that asks for a version 2 context states the approval key in its custody record, and the
owner's client compares it with the creation receipt.

## Runtime events

A guest image whose signed catalog manifest carries `"runtime_events": {"protocol":
"chutes-runtime-events/v1"}` extends one event into its runtime register before each step takes
effect: the agent's start (`agent-ready`), an operator login to the guest (`guest-ops`), a container
placement, each key's arrival (`key-release`) and the placement's end (`teardown`). Each event's
digest is `H(label || 0x00 || canonical body)` and the register becomes `H(register || digest)`, H
being SHA-384 for RTMR3 and SHA-256 for PCR15. `chutes_guest_common/runtime_events.py` is the
protocol, byte for byte the guest's and chutes-attest's module.

For such an entry the release's `evidence` must carry the guest's log as `runtime_events`, taken
with the quote:

```
{"schema": "chutes-runtime-events/v1/event-log", "register": "rtmr3" | "pcr15",
 "algorithm": "sha384" | "sha256", "baseline": hex, "events": [{"label", "digest", "body_b64"}]}
```

The service then requires:

1. **The log.** Its exact shape, this platform's register and hash, the baseline the service uses
   (never the log's own: on TDX the entry's RTMR3, which is the register's boot-time value; on
   SEV-SNP zero), known labels, canonical bodies of each label's exact shape, and every digest
   recomputed.
2. **The register.** On TDX, MRTD and RTMR0-2 are compared as pinned and the quoted RTMR3 must be
   the entry's RTMR3 extended by the log. On SEV-SNP on Google Cloud, the log must replay over zero
   to PCR15 of the verified vTPM quote.
3. **The order.** No `guest-ops` event anywhere in the boot (`guest_ops_seen`); the first event is
   `agent-ready` and the last one names the key the quote binds (`attested_spki_sha256`); a
   placement opens only when none is open or interrupted by an agent restart; a key release names
   the open placement and a key it declares; a teardown names the open or interrupted placement
   and its generation.
4. **The placement.** The open placement is the one this release is for: the context's
   `config_id`, `server_id`, `job_id`, `enrollment_generation`, `placement_generation` and
   `image_digest`, the blob's owner, and the volume among its volumes (`placement_missing`,
   `placement_mismatch`).

A refusal answers 409 with the protocol's code (`event_log_missing`, `event_log_invalid`,
`event_log_baseline`, `event_log_mismatch`, `guest_ops_seen`, `agent_ready_missing`,
`agent_key_mismatch`, `placement_not_closed`, `key_release_foreign`, `teardown_unmatched`,
`placement_missing` or `placement_mismatch`). An entry without the block compares every register as
pinned and does not read a log; an entry with any other value of the block admits nothing. The
shared vectors are `tests/fixtures/runtime_events_vectors.json`, written by
`tests/fixtures/generate_runtime_events_vectors.py`.

## Trust catalog

The service pulls the signed site trust catalog and accepts pushes of it (`POST /v1/catalog`). It
keeps a catalog only when it verifies, is not older than the one held, and is not older than the
newest catalog any replica recorded: before a newer catalog is used, its `issued_at` and the sha256
of its signed payload are written once as `gs://<bucket>/catalogs/<issued_at>`. A replica loads the
newest record before it accepts a catalog or releases a key.

## Master key

Every boot restores it from `gs://<bucket>/master/v1` through Cloud KMS, whose key grants decrypt
only to the workload identity pool's `attribute.image_digest/<this image's digest>`. The first
replica that finds no backup makes the key and creates the object with `ifGenerationMatch=0`.

## Limits

A replica serves at most 64 connections at once (another gets 503 `busy`), each socket read or
write waits at most 10 s, a request must arrive whole within 20 s, and a body is at most 1 MiB (a
release may carry a runtime event log of up to 512 KiB).

## Attestation

`GET /v1/attestation?nonce=HEX` returns a Google-signed Confidential Space token whose `eat_nonce`
holds the caller's nonce and the sha256 of the service's Ed25519 public key.

## Configuration and tests

The configuration is baked into the image (`images/key-vault/config/<env>.json`), so any change is a
new digest. Build with `images/key-vault/build.sh [--config FILE] [--epoch SECONDS] <env> <out-dir>
[commit]` (see `BUILD.md`) and test with `make test`. The shared approval vectors are
`tests/fixtures/volume_approval_vectors.json`, written by
`tests/fixtures/generate_volume_approval_vectors.py`; the runtime events vectors are
`tests/fixtures/runtime_events_vectors.json`, written by
`tests/fixtures/generate_runtime_events_vectors.py`.
