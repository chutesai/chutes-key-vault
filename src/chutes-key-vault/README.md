# chutes-key-vault

The key service for Chutes-managed container-volume keys, one container in Google Cloud Confidential
Space on Intel TDX. The repository's `README.md` covers the build and verification; this file
describes the wire formats and the checks. The module docstrings of `chutes_key_vault` give each
step in full.

## Volume keys

`POST /v1/wrap {volume_id, owner_id, approval_key}` makes a 32-byte key K inside the TD and returns
its blob and a creation receipt signed by the service key. The blob is version 2: K under
AES-256-GCM with a key derived from the master key, and the volume, the owner and the owner's
approval public key as associated data. The validator stores blobs, never keys. The owner's client
checks the receipt against the pinned service key, so the approval key sealed into the volume is
the owner's.

## Approvals

`POST /v1/approve {blob, approval}` records the owner's signed approval (the allowed container image
digests and SSH keys, and a sequence number) write-once as `gs://<bucket>/approvals/<volume_id>/<sequence>`,
which holds the approval's sha256. Sequences are contiguous, the bucket's retention is locked, and
the service reads every object version (a record is its first generation), so deleting or replacing
a live object does not roll the latest approval back.

## Releases

`POST /v1/release {blob, nonce, context, evidence, release_claim, approval}` returns K only when:

1. the blob opens and names the context's volume;
2. the context is the validator's open context plus three values the measured guest asserts:
   `recipient_key` (its X25519 key for this open), `image_digest` (the container image it will
   run) and `ssh_key_sha256` (its owner SSH key, or null);
3. the validator's ES256 release claim, under its launch key, names the same context, volume,
   server, config and job, and the blob's owner as the owner of the volume, the job and the chute;
4. the approval is signed by the sealed approval key, lists the image (and the SSH key), and is
   the volume's latest recorded approval;
5. the guest's TDX or SEV-SNP evidence binds `report_data_nonce("luks", nonce, sha256(context)) ||
   attested_spki_sha256` and matches an entry of the current signed site trust catalog that
   carries `volume_key_release: true`.

The service verifies the evidence itself with chutes-attest: the Intel and AMD certificate chains;
for TDX, the instance identity token the validator signs for a GCP TDX instance in Chutes' own
project (`model_a_identity`; chutes-attest calls this deployment "Model A") and Google's provenance
of that instance; for SEV-SNP, the GCE vTPM quote. An entry with `firmware_floor` admits
Google-endorsed firmware at or above its floor, fetched from Google's `gce_tcb_integrity` bucket and
verified under the pinned GCE root.

The answer is K sealed to `recipient_key`, an Ed25519 signature of the service key over
`{envelope_sha256, context_sha256, volume_id, kid, approval_sha256}`, and the approval, which the
guest checks and uses to pin the container's SSH keys.

## Master key

Every boot restores it from `gs://<bucket>/master/v1` through Cloud KMS, whose key grants decrypt
only to the workload identity pool's `attribute.image_digest/<this image's digest>`. The first
replica that finds no backup makes the key and creates the object with `ifGenerationMatch=0`.

## Attestation

`GET /v1/attestation?nonce=HEX` returns a Google-signed Confidential Space token whose `eat_nonce`
holds the caller's nonce and the sha256 of the service's Ed25519 public key.

## Configuration and tests

The configuration is baked into the image (`images/key-vault/config/<env>.json`), so any change is a
new digest. Build with `images/key-vault/build.sh [--config FILE] [--epoch SECONDS] <env> <out-dir>
[commit]` (see `BUILD.md`) and test with `make test`. The shared approval vectors are
`tests/fixtures/volume_approval_vectors.json`, written by
`tests/fixtures/generate_volume_approval_vectors.py`.
