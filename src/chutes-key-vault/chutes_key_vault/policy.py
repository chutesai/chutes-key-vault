"""The key service's rules: ``/v1/wrap``, ``/v1/approve`` and ``/v1/release``.

Only the validator calls ``/v1/wrap`` and ``/v1/approve``: each carries its request claim, an ES256
JWT under the baked launch key that names the route and the body (``authorize``; ``claim.py``).

``/v1/wrap`` ``{volume_id, owner_id, approval_key}`` binds the volume to its owner and approval key
and answers a fresh K's v2 blob (the owner's approval public key sealed in) and a creation receipt
signed by the service key. The volume's first wrap writes its binding record once
(``approval.binding_sha256``; ``store.py``); a later wrap of the volume for another owner or
approval key is ``volume_bound``.

``/v1/approve`` ``{blob, approval}``: the blob opens; the approval verifies under the blob's
approval key and names its volume and owner; the blob is the volume's binding (``blob_refused``);
record ``sequence-1`` exists when ``sequence`` > 1 (``approval_sequence_gap``); record ``sequence``
is created write-once with the approval's hash and its signer (``approval.record_sha256``) and read
back. A replay of the same approval answers 200; another approval under a taken sequence is
``approval_stale``. The answer carries an approval receipt.

A volume made before bindings existed has no binding record, and its approval records hold the
approval's hash alone. Its first approval or release since, with a blob whose approval key signs
that approval, writes its binding; from then on it is held to that binding like any other volume,
and its earlier records stay current for blobs of that binding.

``/v1/release``, in order:

1. The blob opens under the KEK; the context's ``storage_uuid`` is the blob's volume and its
   ``purpose`` ``member_volume_open``.
2. The context is version 1, exactly ``CONTEXT_FIELDS``: the fields of the validator's open
   context plus the guest-asserted ``recipient_key`` (raw X25519, base64url), ``image_digest``
   (``sha256:<64 hex>``, the container manifest digest the measured guest pulled and will run) and
   ``ssh_key_sha256`` (64 hex or null); or version 2, exactly ``CONTEXT_FIELDS_V2``: the same plus
   the volume's ``approval_key``, which must be the blob's.
3. The validator's release claim verifies under the baked launch key; its ``context_sha256`` is
   the context's; its volume, server, config and job are the context's; the volume's, job's and
   chute's owners all equal the owner sealed in the blob.
4. The owner's approval: present (``approval_missing``); signed by the blob's approval key for
   this volume and owner (``approval_invalid``); the blob is the volume's binding
   (``blob_refused``); ``image_digest`` is among its images (``image_not_approved``); a non-null
   ``ssh_key_sha256`` is the hash of one of its SSH keys (``ssh_key_not_approved``); and it is
   current: the first generation of record ``sequence`` holds its record hash (this document
   under this approval key; for a record written before bindings existed, the document's hash)
   and no version of any higher record exists (``approval_not_current``; ``store.py``).
5. The evidence: the quote binds ``report_data_nonce("luks", nonce, sha256(context)) ||
   context.attested_spki_sha256`` and verifies against an entry of the current signed catalog
   flagged ``volume_key_release`` (``evidence.verify``; ``firmware_floor`` entries through the
   endorsed-firmware substitution). For an entry that records runtime events, the guest's event
   log replays to the quoted register, keeps the protocol's rules, and holds open the placement
   this release is for: the context's config, server, job, generations and image digest, the
   blob's owner, and this volume (``runtime_events_policy``).
6. The answer: K sealed to ``recipient_key`` (``seal_envelope``, kind ``release``), a service
   signature over ``{envelope_sha256, context_sha256, volume_id, kid, approval_sha256}`` (for a
   version 2 context also ``approval_key``), and the approval echoed (the validator cannot alter
   it: its hash is inside the signature).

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
from chutes_key_vault import runtime_events_policy as events_mod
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
# Version 2 adds the volume's approval key, so the signed release names it.
CONTEXT_FIELDS_V2 = CONTEXT_FIELDS | {"approval_key"}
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


def _store_unavailable(exc: ApprovalStoreUnavailable) -> Refused:
    return Refused(503, "approval_store_unavailable", str(exc)[:300])


def _records(recorded: Optional[str], document: dict, approval_key: str) -> bool:
    """Whether a stored approval record is this approval: its record hash under this approval key,
    or, written before bindings existed, the document's hash (the caller has checked that the
    blob of this approval key is the volume's binding)."""
    return recorded is not None and recorded in (
        approval_mod.record_sha256(document, approval_key),
        approval_mod.approval_sha256(document),
    )


@dataclass
class ReleaseService:
    keys: crypto.VaultKeys
    launch_key: object
    catalog: CatalogStore
    container_projects: frozenset
    store: ApprovalStore
    firmware: Optional[FirmwareIndex] = None

    def authorize(
        self, route: str, body, authorization: Optional[str], *, now=None
    ) -> None:
        """The validator's request claim for ``route`` and ``body`` (``Authorization: Bearer``);
        401 ``request_unauthenticated`` otherwise."""
        token = None
        if isinstance(authorization, str) and authorization.startswith("Bearer "):
            token = authorization[len("Bearer ") :].strip()
        try:
            claim_mod.verify_request(
                token, self.launch_key, route=route, body=body, now=now
            )
        except claim_mod.ClaimError as exc:
            raise Refused(401, "request_unauthenticated", str(exc)) from exc

    def _open(self, blob) -> crypto.Opened:
        try:
            return crypto.unwrap(self.keys, blob)
        except crypto.BlobError as exc:
            raise Refused(409, "blob_refused", str(exc)) from exc

    def _bound(self, opened: crypto.Opened) -> None:
        """The blob is the volume's binding. A volume with none (made before bindings existed) is
        bound to this blob; the caller has verified an approval under its key."""
        expected = approval_mod.binding_sha256(
            opened.volume_id, opened.owner_id, opened.approval_key
        )
        try:
            recorded = self.store.read_binding(opened.volume_id)
            if recorded is None:
                self.store.create_binding(opened.volume_id, expected)
                recorded = self.store.read_binding(opened.volume_id)
        except ApprovalStoreUnavailable as exc:
            raise _store_unavailable(exc) from exc
        if recorded != expected:
            raise Refused(
                409,
                "blob_refused",
                "the blob is not the one this volume was made with",
            )

    def wrap(self, body) -> dict:
        if not isinstance(body, dict) or set(body) != WRAP_KEYS:
            raise Refused(
                400,
                "request_invalid",
                "the body is not {volume_id, owner_id, approval_key}",
            )
        volume_id, owner_id, approval_key = (
            body["volume_id"],
            body["owner_id"],
            body["approval_key"],
        )
        if not crypto.valid_id(volume_id) or not crypto.valid_id(owner_id):
            raise Refused(
                400,
                "request_invalid",
                "volume_id and owner_id must be 1-128 characters of [A-Za-z0-9._:@-]",
            )
        if not crypto.valid_approval_key(approval_key):
            raise Refused(
                400,
                "request_invalid",
                "approval_key is not a raw Ed25519 public key in base64url",
            )
        binding = approval_mod.binding_sha256(volume_id, owner_id, approval_key)
        try:
            if not self.store.create_binding(volume_id, binding):
                # A retried wrap (the same owner and key) makes another blob of the same
                # binding; any other is refused.
                if self.store.read_binding(volume_id) != binding:
                    raise Refused(
                        409,
                        "volume_bound",
                        "this volume was made for another owner or approval key",
                    )
        except ApprovalStoreUnavailable as exc:
            raise _store_unavailable(exc) from exc
        blob = crypto.wrap(self.keys, volume_id, owner_id, approval_key)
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
        try:
            self._bound(opened)
            approval_key = opened.approval_key
        finally:
            del opened
        volume_id, sequence = document["volume_id"], document["sequence"]
        digest = approval_mod.approval_sha256(document)
        record = approval_mod.record_sha256(document, approval_key)
        try:
            if sequence > 1 and self.store.read(volume_id, sequence - 1) is None:
                raise Refused(
                    409,
                    "approval_sequence_gap",
                    f"approval {sequence - 1} of this volume does not exist",
                )
            self.store.create(volume_id, sequence, record)
            # The record is its first generation: ours, or the one a race or an earlier
            # approval wrote (a create that succeeded over a deleted live object counts nothing).
            if not _records(self.store.read(volume_id, sequence), document, approval_key):
                raise Refused(
                    409,
                    "approval_stale",
                    f"another approval {sequence} of this volume exists",
                )
        except ApprovalStoreUnavailable as exc:
            raise _store_unavailable(exc) from exc
        return {
            "sequence": sequence,
            "approval_sha256": digest,
            "receipt": approval_mod.approval_receipt(
                self.keys, volume_id, sequence, digest
            ),
        }

    def check_release_approval(self, value, opened: crypto.Opened, context) -> dict:
        """Step 4: the blob is the volume's binding, and the owner's approval admits this
        context's image and SSH key and is current; returns the document."""
        if value is None:
            raise Refused(409, "approval_missing", "this volume has no approval")
        try:
            document = approval_mod.check_approval(value, opened)
        except approval_mod.ApprovalInvalid as exc:
            raise Refused(409, "approval_invalid", str(exc)) from exc
        self._bound(opened)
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
        try:
            current = self.store.highest(volume_id) == sequence and _records(
                self.store.read(volume_id, sequence), document, opened.approval_key
            )
        except ApprovalStoreUnavailable as exc:
            raise _store_unavailable(exc) from exc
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
            or context.get("purpose") != NONCE_PURPOSE
            or not (
                (context.get("version") == 1 and set(context) == CONTEXT_FIELDS)
                or (context.get("version") == 2 and set(context) == CONTEXT_FIELDS_V2)
            )
        ):
            raise Refused(
                409, "context_refused", "the context is not a vault open context"
            )
        if context.get("storage_uuid") != volume_id:
            raise Refused(
                409, "context_refused", "the context names another volume than the blob"
            )
        names_key = context["version"] == 2
        if names_key and context["approval_key"] != opened.approval_key:
            raise Refused(
                409,
                "context_refused",
                "the context names another approval key than the blob",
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
        # 4. The volume's binding and the owner's approval.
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
                expected=events_mod.expectation(context, owner_id),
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
        approval_key = opened.approval_key
        del opened
        envelope_doc = envelope.model_dump(mode="json")
        signed = {
            "envelope_sha256": canonical_sha256(envelope_doc),
            "context_sha256": context_sha256,
            "volume_id": volume_id,
            "kid": self.keys.kid,
            "approval_sha256": approval_digest,
        }
        if names_key:
            signed["approval_key"] = approval_key
        signature = sign_document(signed, self.keys.signing_key)
        return {
            "envelope": envelope_doc,
            "signature": signature.model_dump(mode="json"),
            "approval": body["approval"],
            "entry": admission.entry,
        }
