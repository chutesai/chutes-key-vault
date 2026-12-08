"""The key service's rules: ``/v1/wrap``, ``/v1/approve`` and ``/v1/release``.

``/v1/wrap`` ``{volume_id, owner_id, approval_key}`` makes K in the TD and answers its v2 blob (the
owner's approval public key sealed in) and a creation receipt signed by the service key.

``/v1/approve`` ``{blob, approval}``: the blob opens; the approval verifies under the blob's
approval key and names its volume and owner; record ``sequence-1`` exists when ``sequence`` > 1
(``approval_sequence_gap``); record ``sequence`` is created write-once with the approval's hash and
read back. A replay of the same approval answers 200; another approval under a taken sequence is
``approval_stale``. The answer carries an approval receipt.

``/v1/release``, in order:

1. The blob opens under the KEK; the context's ``storage_uuid`` is the blob's volume and its
   ``purpose`` ``member_volume_open``.
2. The context has exactly ``CONTEXT_FIELDS``: the fields of the validator's open context plus the
   guest-asserted ``recipient_key`` (raw X25519, base64url), ``image_digest`` (``sha256:<64 hex>``,
   the container manifest digest the measured guest pulled and will run) and ``ssh_key_sha256``
   (64 hex or null), ``version`` 1.
3. The validator's release claim verifies under the baked launch key; its ``context_sha256`` is
   the context's; its volume, server, config and job are the context's; the volume's, job's and
   chute's owners all equal the owner sealed in the blob.
4. The owner's approval: present (``approval_missing``); signed by the blob's approval key for
   this volume and owner (``approval_invalid``); ``image_digest`` among its images
   (``image_not_approved``); a non-null ``ssh_key_sha256`` the hash of one of its SSH keys
   (``ssh_key_not_approved``); and current: the first generation of record ``sequence``
   holds its hash and no version of any higher record exists (``approval_not_current``;
   ``store.py``).
5. The evidence: the quote binds ``report_data_nonce("luks", nonce, sha256(context)) ||
   context.attested_spki_sha256`` and verifies against an entry of the current signed catalog
   flagged ``volume_key_release`` (``evidence.verify``; ``firmware_floor`` entries through the
   endorsed-firmware substitution).
6. The answer: K sealed to ``recipient_key`` (``seal_envelope``, kind ``release``), a service
   signature over ``{envelope_sha256, context_sha256, volume_id, kid, approval_sha256}``, and the
   approval echoed (the validator cannot alter it: its hash is inside the signature).

The cheap checks (1-4) run before any hardware verification, so an unattested caller, a replayed
or foreign context, a blob of another volume or an unapproved image is refused without contacting
Intel, AMD or Google. Replay needs no cache: an answer opens only with the recipient key that
exists in that guest.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Optional

from chutes_key_vault import approval as approval_mod
from chutes_key_vault import claim as claim_mod
from chutes_key_vault import crypto
from chutes_key_vault import evidence as evidence_mod
from chutes_key_vault.catalog import CatalogStore, CatalogUnavailable
from chutes_key_vault.firmware import FirmwareIndex
from chutes_key_vault.store import ApprovalStore, ApprovalStoreUnavailable
from cryptography.hazmat.primitives.asymmetric import x25519

NONCE_PURPOSE = "member_volume_open"
CONTEXT_FIELDS = frozenset(
    {
        "version",
        "purpose",
        "server_id",
        "storage_uuid",
        "config_id",
        "job_id",
        "enrollment_generation",
        "placement_generation",
        "attested_spki_sha256",
        "profile_id",
        "state",
        "confirmed_generation",
        "pinned_identity",
        "observation",
        "geometry",
        "recipient_key",
        "image_digest",
        "ssh_key_sha256",
    }
)
REQUEST_KEYS = frozenset(
    {"blob", "nonce", "context", "evidence", "release_claim", "approval"}
)
WRAP_KEYS = frozenset({"volume_id", "owner_id", "approval_key"})
APPROVE_KEYS = frozenset({"blob", "approval"})
# The approval refusals a guest waits on (it retries until approved or its wait runs out).
WAIT_CODES = frozenset(
    {
        "approval_missing",
        "image_not_approved",
        "ssh_key_not_approved",
        "approval_not_current",
    }
)
POLICY_ID = hashlib.sha256(b"chutes-key-vault/v1").hexdigest()
SUBJECT_KIND = "volume_key"
KEY_EPOCH = 1
_HEX64 = re.compile(r"[0-9a-f]{64}")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")


class Refused(Exception):
    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


@dataclass
class ReleaseService:
    keys: crypto.VaultKeys
    launch_key: object
    catalog: CatalogStore
    container_projects: frozenset
    store: ApprovalStore
    firmware: Optional[FirmwareIndex] = None

    def _open(self, blob) -> crypto.Opened:
        try:
            return crypto.unwrap(self.keys, blob)
        except crypto.BlobError as exc:
            raise Refused(409, "blob_refused", str(exc)) from exc

    def wrap(self, body) -> dict:
        if not isinstance(body, dict) or set(body) != WRAP_KEYS:
            raise Refused(
                400,
                "request_invalid",
                "the body is not {volume_id, owner_id, approval_key}",
            )
        try:
            blob = crypto.wrap(
                self.keys, body["volume_id"], body["owner_id"], body["approval_key"]
            )
        except ValueError as exc:
            raise Refused(400, "request_invalid", str(exc)) from exc
        return {
            "kid": self.keys.kid,
            "blob": blob,
            "receipt": approval_mod.creation_receipt(self.keys, blob),
        }

    def approve(self, body) -> dict:
        if not isinstance(body, dict) or set(body) != APPROVE_KEYS:
            raise Refused(400, "request_invalid", "the body is not {blob, approval}")
        opened = self._open(body["blob"])
        try:
            document = approval_mod.check_approval(body["approval"], opened)
        except approval_mod.ApprovalInvalid as exc:
            raise Refused(409, "approval_invalid", str(exc)) from exc
        finally:
            del opened
        volume_id, sequence = document["volume_id"], document["sequence"]
        digest = approval_mod.approval_sha256(document)
        try:
            if sequence > 1 and self.store.read(volume_id, sequence - 1) is None:
                raise Refused(
                    409,
                    "approval_sequence_gap",
                    f"approval {sequence - 1} of this volume does not exist",
                )
            self.store.create(volume_id, sequence, digest)
            # The record is its first generation: ours, or the one a race or an earlier
            # approval wrote (a create that succeeded over a deleted live object counts nothing).
            if self.store.read(volume_id, sequence) != digest:
                raise Refused(
                    409,
                    "approval_stale",
                    f"another approval {sequence} of this volume exists",
                )
        except ApprovalStoreUnavailable as exc:
            raise Refused(503, "approval_store_unavailable", str(exc)[:300]) from exc
        return {
            "sequence": sequence,
            "approval_sha256": digest,
            "receipt": approval_mod.approval_receipt(
                self.keys, volume_id, sequence, digest
            ),
        }

    def check_release_approval(self, value, opened: crypto.Opened, context) -> dict:
        """Step 4: the owner's approval admits this context's image and SSH key and is current;
        returns the document."""
        if value is None:
            raise Refused(409, "approval_missing", "this volume has no approval")
        try:
            document = approval_mod.check_approval(value, opened)
        except approval_mod.ApprovalInvalid as exc:
            raise Refused(409, "approval_invalid", str(exc)) from exc
        if context["image_digest"] not in document["images"]:
            raise Refused(
                409,
                "image_not_approved",
                "the image is not in the volume's approval",
            )
        ssh_key = context["ssh_key_sha256"]
        if ssh_key is not None and ssh_key not in {
            approval_mod.ssh_key_sha256(line) for line in document["ssh_keys"]
        }:
            raise Refused(
                409,
                "ssh_key_not_approved",
                "the container's SSH key is not in the volume's approval",
            )
        volume_id, sequence = document["volume_id"], document["sequence"]
        digest = approval_mod.approval_sha256(document)
        try:
            current = (
                self.store.highest(volume_id) == sequence
                and self.store.read(volume_id, sequence) == digest
            )
        except ApprovalStoreUnavailable as exc:
            raise Refused(503, "approval_store_unavailable", str(exc)[:300]) from exc
        if not current:
            raise Refused(
                409,
                "approval_not_current",
                "the approval is not this volume's latest recorded approval",
            )
        return document

    async def release(self, body, *, now: Optional[float] = None) -> dict:
        from chutes_guest_common.custody_crypto import (
            canonical_sha256,
            seal_envelope,
            sign_document,
        )
        from chutes_guest_common.report_data_tags import report_data_nonce

        if not isinstance(body, dict) or set(body) != REQUEST_KEYS:
            raise Refused(
                400, "request_invalid", "the body is not exactly the release fields"
            )
        # 1. The blob.
        opened = self._open(body["blob"])
        volume_id, owner_id = opened.volume_id, opened.owner_id
        context = body["context"]
        # 2. The context.
        if (
            not isinstance(context, dict)
            or set(context) != CONTEXT_FIELDS
            or context.get("version") != 1
            or context.get("purpose") != NONCE_PURPOSE
        ):
            raise Refused(
                409, "context_refused", "the context is not a vault open context"
            )
        if context.get("storage_uuid") != volume_id:
            raise Refused(
                409, "context_refused", "the context names another volume than the blob"
            )
        spki = context.get("attested_spki_sha256")
        if not isinstance(spki, str) or not _HEX64.fullmatch(spki):
            raise Refused(
                409, "context_refused", "the context's attested key digest is malformed"
            )
        image_digest = context.get("image_digest")
        if not isinstance(image_digest, str) or not _IMAGE.fullmatch(image_digest):
            raise Refused(
                409, "context_refused", "the context's image_digest is not sha256:<hex>"
            )
        ssh_key = context.get("ssh_key_sha256")
        if ssh_key is not None and (
            not isinstance(ssh_key, str) or not _HEX64.fullmatch(ssh_key)
        ):
            raise Refused(
                409,
                "context_refused",
                "the context's ssh_key_sha256 is not 64 hex or null",
            )
        try:
            raw_recipient = crypto.unb64url(context.get("recipient_key"), 32)
            if len(raw_recipient) != 32:
                raise ValueError("length")
            recipient = x25519.X25519PublicKey.from_public_bytes(raw_recipient)
        except (ValueError, TypeError) as exc:
            raise Refused(
                409, "context_refused", "recipient_key is not a raw X25519 key"
            ) from exc
        try:
            context_sha256 = canonical_sha256(context)
        except (TypeError, ValueError) as exc:
            raise Refused(
                409, "context_refused", "the context is not canonical JSON"
            ) from exc
        nonce = body["nonce"]
        if not isinstance(nonce, str) or not _HEX64.fullmatch(nonce):
            raise Refused(400, "request_invalid", "the nonce is not 64 lowercase hex")
        # 3. The validator's claim.
        try:
            claim = claim_mod.verify(body["release_claim"], self.launch_key, now=now)
        except claim_mod.ClaimError as exc:
            raise Refused(409, "claim_refused", str(exc)) from exc
        if claim["context_sha256"] != context_sha256:
            raise Refused(409, "claim_refused", "the claim is for another open context")
        for name, field in (
            ("volume_id", "storage_uuid"),
            ("server_id", "server_id"),
            ("config_id", "config_id"),
            ("job_id", "job_id"),
        ):
            if claim[name] != context.get(field):
                raise Refused(
                    409, "claim_refused", f"the claim's {name} is not the context's"
                )
        if not (
            claim["volume_owner"]
            == claim["job_owner"]
            == claim["chute_owner"]
            == owner_id
        ):
            raise Refused(
                409,
                "owner_mismatch",
                "the volume, job and chute owners are not the blob's owner",
            )
        # 4. The owner's approval.
        document = self.check_release_approval(body["approval"], opened, context)
        approval_digest = approval_mod.approval_sha256(document)
        # 5. The evidence, against the current signed catalog.
        try:
            _catalog, entries = self.catalog.current()
        except CatalogUnavailable as exc:
            raise Refused(503, "catalog_unavailable", str(exc)) from exc
        slot = report_data_nonce("luks", nonce, context_sha256)
        try:
            admission = await evidence_mod.verify(
                body["evidence"],
                slot=slot,
                spki_sha256=spki,
                server_id=context["server_id"],
                entries=entries,
                container_projects=self.container_projects,
                now=None if now is None else int(now),
                firmware=self.firmware,
            )
        except evidence_mod.EvidenceRefused as exc:
            raise Refused(409, exc.code, exc.detail) from exc
        except evidence_mod.EvidenceUnavailable as exc:
            raise Refused(503, "verifier_unavailable", str(exc)[:300]) from exc
        # 6. The answer.
        envelope = seal_envelope(
            opened.volume_key,
            recipient,
            policy_id=POLICY_ID,
            policy_generation=1,
            subject_kind=SUBJECT_KIND,
            subject_id=volume_id,
            key_epoch=KEY_EPOCH,
            envelope_kind="release",
        )
        del opened
        envelope_doc = envelope.model_dump(mode="json")
        signature = sign_document(
            {
                "envelope_sha256": canonical_sha256(envelope_doc),
                "context_sha256": context_sha256,
                "volume_id": volume_id,
                "kid": self.keys.kid,
                "approval_sha256": approval_digest,
            },
            self.keys.signing_key,
        )
        return {
            "envelope": envelope_doc,
            "signature": signature.model_dump(mode="json"),
            "approval": body["approval"],
            "entry": admission.entry,
        }
