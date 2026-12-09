"""The recipient's side of a release: the guest, or a test workload.

Before it opens anything, ``open_release`` checks:

1. the service signature under the pinned service key (raw Ed25519, base64url, the key in the
   guest's measured config) over exactly ``{envelope_sha256, context_sha256, volume_id, kid,
   approval_sha256}`` for this open context, this volume and the envelope it came with, plus
   ``approval_key`` when the open context is version 2 (``approval_key`` given: the context's);
2. that sha256 of the canonical ``approval.document`` is the signed ``approval_sha256``;
3. that the approval names this volume, lists the image digest the guest asserted, and, when the
   guest has an owner SSH key installed (``ssh_key_sha256`` not None), lists that key.

It then opens the envelope with the per-open X25519 private key and returns ``Released``: K, the
approval document and the approval key the release names (None for a version 1 context). The caller pins the approved SSH keys with ``ssh_key_pins`` before it opens
the volume, and derives the passphrase with ``crypto.passphrase``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from chutes_key_vault import approval as approval_mod
from chutes_key_vault import crypto
from cryptography.hazmat.primitives.asymmetric import ed25519

ANSWER_KEYS = frozenset({"envelope", "signature", "approval"})


class ReleaseRejected(ValueError):
    pass


@dataclass(frozen=True)
class Released:
    volume_key: bytes
    approval: dict  # the verified approval document
    approval_sha256: str
    approval_key: Optional[str] = None

    @property
    def ssh_key_pins(self) -> list:
        """sha256 of each approved SSH key line (the guest's ``owner_access_key_sha256``)."""
        return sorted(approval_mod.ssh_key_sha256(k) for k in self.approval["ssh_keys"])


def open_release(
    answer,
    *,
    recipient_private_key,
    vault_public_b64url,
    context_sha256,
    volume_id,
    image_digest,
    ssh_key_sha256,
    approval_key: Optional[str] = None,
) -> Released:
    from chutes_guest_common.custody_crypto import canonical_sha256
    from chutes_guest_common.custody_crypto import key_id as der_key_id
    from chutes_guest_common.custody_crypto import open_envelope, verify_document

    if not isinstance(answer, dict) or not ANSWER_KEYS <= set(answer):
        raise ReleaseRejected("the answer is not a release")
    raw_public = crypto.unb64url(vault_public_b64url, 32)
    public = ed25519.Ed25519PublicKey.from_public_bytes(raw_public)
    try:
        signed = verify_document(answer["signature"], {der_key_id(public): public})
    except Exception as exc:  # noqa: BLE001 - every failure is a rejection
        raise ReleaseRejected(f"the release signature does not verify: {exc}") from exc
    approval = answer["approval"]
    if (
        not isinstance(approval, dict)
        or set(approval) != approval_mod.SIGNED_KEYS
        or not isinstance(approval["document"], dict)
    ):
        raise ReleaseRejected("the release carries no approval")
    document = approval["document"]
    try:
        approval_digest = approval_mod.approval_sha256(document)
    except (TypeError, ValueError) as exc:
        raise ReleaseRejected("the approval is not canonical JSON") from exc
    kid = hashlib.sha256(raw_public).hexdigest()[:16]
    expected = {
        "envelope_sha256": canonical_sha256(answer["envelope"]),
        "context_sha256": context_sha256,
        "volume_id": volume_id,
        "kid": kid,
        "approval_sha256": approval_digest,
    }
    if approval_key is not None:
        expected["approval_key"] = approval_key
    if signed != expected:
        raise ReleaseRejected(
            "the signed release is for another open, volume, envelope or approval"
        )
    try:
        approval_mod.check_approval_shape(document)
    except approval_mod.ApprovalInvalid as exc:
        raise ReleaseRejected(f"the approval is malformed: {exc}") from exc
    if document["volume_id"] != volume_id:
        raise ReleaseRejected("the approval is for another volume")
    if image_digest not in document["images"]:
        raise ReleaseRejected("the approval does not list this container's image")
    if ssh_key_sha256 is not None and ssh_key_sha256 not in {
        approval_mod.ssh_key_sha256(line) for line in document["ssh_keys"]
    }:
        raise ReleaseRejected("the approval does not list this container's SSH key")
    envelope = answer["envelope"]
    if (
        not isinstance(envelope, dict)
        or envelope.get("envelope_kind") != "release"
        or envelope.get("subject_id") != volume_id
    ):
        raise ReleaseRejected("the envelope is not a release of this volume")
    try:
        volume_key = open_envelope(envelope, recipient_private_key)
    except Exception as exc:  # noqa: BLE001
        raise ReleaseRejected(
            f"the envelope does not open with this recipient key: {exc}"
        ) from exc
    if len(volume_key) != crypto.VOLUME_KEY_BYTES:
        raise ReleaseRejected("the envelope does not hold a volume key")
    return Released(
        volume_key=bytes(volume_key),
        approval=document,
        approval_sha256=approval_digest,
        approval_key=approval_key,
    )
