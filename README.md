# chutes-key-vault

The key service behind the "Chutes-managed key" option for container volumes on vms.chutes.ai. It
makes each volume key inside an Intel TDX confidential VM, gives Chutes only an encrypted copy, and
releases a key only to an attested Chutes machine that runs an image the volume's owner approved.
It runs as one container in Google Cloud Confidential Space on Intel TDX, on the production
`confidential-space` image family.

## Where this fits

The service works with Chutes components outside this repository:

- **Validator**: the Chutes service that places workloads on machines. It stores each volume's
  encrypted key blob and, each time a guest opens a volume, signs a release claim (ES256, under its
  launch key) naming the volume, machine and job.
- **Guest**: the Chutes software inside the confidential VM (Intel TDX or AMD SEV-SNP on Google
  Cloud) that runs the owner's container. It asks for the volume key with its hardware evidence and
  a key that exists only inside it.
- **Trust catalog**: the measurements of the guest images Chutes offers, signed by Chutes and
  published at `https://vms.chutes.ai/api/compute/trust-catalog`. Its `key-vault` entry names this
  service's image digest and source commit.
- **Owner**: the volume's owner keeps a 24-word recovery phrase. The approval key derives from it
  and signs the approvals that list the container images and SSH keys allowed to open the volume.

## Guarantees

- A volume key exists in plaintext only inside the service and inside the guest it is released to.
  Chutes stores it encrypted under a master key that exists only in the service's memory. The
  master key's backup is Cloud KMS ciphertext, and KMS decrypts it only for this image's digest.
- A key is released only when all of these hold: the guest's Intel TDX or AMD SEV-SNP evidence,
  verified by the service itself with [chutes-attest](https://github.com/chutesai/chutes-attest),
  matches an entry of the trust catalog that allows volume key release; the validator's release
  claim names the same volume, machine and job; and the owner's latest approval lists the container
  image and SSH key the guest reports. The key is sealed to a key that exists only inside that
  guest, and the answer is signed by the service key.
- Each volume is bound, once, to the owner and approval key it was made for. The service refuses
  a second volume key for the volume under another approval key, and approves or releases only
  through the volume's own key blob, so only approvals signed with the owner's approval key open
  it. For an open whose context asks for it (version 2), the signed release names that approval
  key, so the guest states it and the owner's client compares it with the creation receipt.
- Approvals are numbered and written once, each recorded with the key that signed it. Only the
  latest approval releases a key; deleting or replacing a stored approval does not bring an
  earlier one back.
- The trust catalog never goes back: each newer catalog the service accepts is recorded once
  before it is used, and a restarted replica loads the newest record before it releases anything.
- On AMD SEV-SNP on Google Cloud, the SEV-SNP report measures Google's firmware; the guest image is
  identified by the PCRs of Google's virtual TPM, whose quote the service verifies.
- For a guest image whose trust catalog entry records runtime events (`chutes-runtime-events/v1`),
  the guest's event log must replay to the runtime register in its evidence (RTMR3 on Intel TDX,
  the virtual TPM's PCR15 on AMD SEV-SNP on Google Cloud), record no operator login to the guest
  since it booted, and hold open the placement the key is for, recorded before any key: the
  machine, the launch, the job, the volume's owner, the container image and the volume. An entry
  without runtime events is compared as before; an entry with them releases nothing without the
  log.

Only the validator can create volume keys and record approvals: those requests carry a claim
signed with the validator's launch key, which the service's configuration names.

The service does not:

- decide which guest measurements are trusted: the trust catalog lists them, and Chutes signs it;
- stop the administrators of its Google Cloud project from changing who may decrypt the master
  key backup; the trust catalog states the condition Chutes applies;
- keep volumes available: while no replica runs, or Cloud KMS, Intel PCS, AMD KDS or Google's
  firmware endorsements cannot be reached, no key is released;
- protect a key after its release, or against flaws in Intel TDX, AMD SEV-SNP, Confidential Space
  or Cloud KMS.

## Release

| | |
|---|---|
| Version | 0.3.0, tag `v0.3.0` |
| Source commit | The commit tagged `v0.3.0`, which holds this file |
| Image digest | `sha256:eec825eb57c7d9099fb067a920f761faae1d2feb9ebbbddd71f000c9187cb902` |
| `SOURCE_DATE_EPOCH` | 1796950800, the time of the commit tagged `v0.3.0` |
| Service key | kid `006ffaac89d77160`, Ed25519 `MGtyRgWshFXddJTMff1kz_0JHReJbE3hJzPc3loOd9g` (raw key, base64url) |
| Configuration | `images/key-vault/config/vms.json`, sha256 `51cd4430fd1884cd29013d2d554422bf5d7db63934f2a220d4fe3c2d92a718ac` |

The kid is the first 16 hex digits of the sha256 of the raw Ed25519 key. The key derives from the
master key, so it stays the same across releases of the image.

## Build

Requires Docker that can run privileged containers, git and Python 3.

```bash
git clone --branch v0.3.0 https://github.com/chutesai/chutes-key-vault && cd chutes-key-vault
images/key-vault/build.sh vms out v0.3.0
cat out/digest
```

The build is reproducible: `make repro` builds the image twice and compares the digests. `make test`
runs the tests from the hash-locked `requirements-test.txt` and fails if any test is skipped.
`BUILD.md` describes the inputs and the configuration.

## Use

The service answers the validator and attested guests:

| Route | What it does |
|---|---|
| `POST /v1/wrap` | Binds the volume to its owner and approval key (once), makes a 32-byte volume key inside the TD and returns only its encrypted blob, with the volume, the owner and the owner's approval key sealed in, and a creation receipt signed by the service key. Validator only |
| `POST /v1/approve` | Records the owner's signed approval (the container image digests and SSH keys that may open the volume) write-once in the backup bucket. Validator only |
| `POST /v1/release` | Releases a volume key, sealed to the guest's key, when the checks above pass |
| `POST /v1/catalog` | Accepts a signed trust catalog that is newer than the one held and not older than the newest one recorded |
| `GET /v1/attestation` | Returns a Google-signed Confidential Space token that binds the caller's nonce and the service key |
| `GET /healthz` | Readiness, the service key and the held catalog |

Anyone can fetch the service's attestation through vms.chutes.ai:

```bash
NONCE=$(openssl rand -hex 32)
curl -s "https://vms.chutes.ai/api/compute/key-vault/attestation?nonce=$NONCE" > attestation.json
```

The answer holds `token`, `nonce`, `audience`, `issued_at`, `ed25519_pub`, `ed25519_pub_sha256`,
`kid` and `image_digest`. `src/chutes-key-vault/README.md` describes the wire formats and every
check.

## Verify

1. **The catalog entry.** Check the trust catalog's signature with the publisher key the service
   itself trusts, then the `key-vault` entry's signature with the key the catalog names:

   ```bash
   curl -s https://vms.chutes.ai/api/compute/trust-catalog > envelope.json
   jq -r .payload envelope.json | base64 -d > catalog.json
   jq -r .signature envelope.json | base64 -d > catalog.sig
   jq -r .catalog.publisher_pem images/key-vault/config/vms.json > catalog-publisher.pem
   openssl dgst -sha256 -verify catalog-publisher.pem -signature catalog.sig catalog.json
   jq '.entries[] | select(.selector.runtime == "key-vault")' catalog.json > entry.json
   jq -r .manifest entry.json | base64 -d > key-vault.json
   jq -r .manifest_signature entry.json | base64 -d > key-vault.sig
   jq -r .manifest_key entry.json > manifest-publisher.pem
   openssl dgst -sha256 -verify manifest-publisher.pem -signature key-vault.sig key-vault.json
   jq '{image_digest, source_commit, kid, public_key}' key-vault.json
   ```

   `image_digest` must be the digest above, `source_commit` the commit of tag `v0.3.0`
   (`git rev-parse 'v0.3.0^{commit}'`), and `kid` and `public_key` the service key above.
2. **The image.** Rebuild it from `source_commit` (Build) and compare `out/digest` with
   `image_digest`.
3. **The running replicas.** With `attestation.json` from Use, check the token's signature
   against Google's Confidential Space keys and print its claims:

   ```python
   import base64, json, urllib.request
   from cryptography.hazmat.primitives import hashes
   from cryptography.hazmat.primitives.asymmetric import padding, rsa

   def b64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
   def get(url): return json.load(urllib.request.urlopen(url))

   head, body, sig = json.load(open("attestation.json"))["token"].split(".")
   config = get("https://confidentialcomputing.googleapis.com/.well-known/openid-configuration")
   jwk = next(k for k in get(config["jwks_uri"])["keys"] if k["kid"] == json.loads(b64(head))["kid"])
   key = rsa.RSAPublicNumbers(int.from_bytes(b64(jwk["e"]), "big"), int.from_bytes(b64(jwk["n"]), "big"))
   key.public_key().verify(b64(sig), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
   print(json.dumps(json.loads(b64(body)), indent=1))
   ```

   The claims must hold issuer `https://confidentialcomputing.googleapis.com`, audience
   `https://vms.chutes.ai/key-vault`, an `exp` in the future, `swname` `CONFIDENTIAL_SPACE`,
   `hwmodel` `GCP_INTEL_TDX`, `dbgstat` `disabled-since-boot`, `STABLE` among
   `submods.confidential_space.support_attributes`, `submods.container.image_digest` equal to the
   digest you built, and `eat_nonce` equal to `[$NONCE, sha256 of the raw service public key]`
   (`ed25519_pub_sha256`). The public key and kid must be the ones above.
4. **The master key.** The `key-vault` entry names the KMS key (`kms_key`), the workload identity
   provider (`workload_identity_provider`) and its attribute condition (`provider_condition`):
   Confidential Space, Intel TDX, debug disabled, `STABLE`, this image digest and the service
   account (`service_account`).

## Layout

| Path | What |
|---|---|
| `src/chutes-key-vault/chutes_key_vault` | The service |
| `images/key-vault` | `Dockerfile`, `build.sh`, the hashed wheel lock and the site configuration |
| `src/chutes-attest/chutes_attest` | chutes-attest, the verifier the service uses, pinned by `sources.lock.json` |
| `src/chutes-guest-common/chutes_guest_common` | The custody wire format, the report-data tags, the recovery phrase format and the runtime events protocol, which the guest uses too |
| `tests` | Unit tests, the approval and runtime events vectors and their generators |

## Licence

[PolyForm Shield 1.0.0](https://polyformproject.org/licenses/shield/1.0.0) (`LICENSE`): any use,
including commercial, except providing a product that competes with Chutes. The certificates that
the vendored chutes-attest embeds, the BIP-39 wordlist (MIT) and Google's endorsement test vector
belong to their publishers (`NOTICE`).
