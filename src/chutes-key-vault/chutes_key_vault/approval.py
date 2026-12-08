"""The owner's approvals and the service's receipts.

**Signed object** (the approval and both receipts)::

    {"document": D, "signature": b64url(Ed25519.sign(key, D["schema"] || 0x00 || canonical(D)))}

The schema prefix separates the domains: the service key also signs the guest's release document in
the custody format, whose signed bytes start with ``{``.

- **Approval** (signed with the owner's approval key, sealed into the volume's blob at creation):
  ``{schema: "chutes-volume-approval/v1", volume_id, owner_id, sequence, images, ssh_keys,
  issued_at}``. ``sequence`` 1..2^31-1; ``images`` 1-32 container manifest digests
  ``sha256:<64 hex>``, strictly ascending; ``ssh_keys`` 0-16 canonical OpenSSH lines ``ALG BASE64``
  (no comment, no options; Ed25519, ECDSA P-256/384/521 or RSA of at least 3072 bits), strictly
  ascending; ``issued_at`` integer Unix seconds (shown, never checked against a clock); at most
  32 KiB canonical. Each approval is the complete allowed set.
- **Creation receipt** (service key): ``{schema: "chutes-key-vault/creation-receipt/v1", volume_id,
  owner_id, approval_key, kid}``.
- **Approval receipt** (service key): ``{schema: "chutes-key-vault/approval-receipt/v1", volume_id,
  sequence, approval_sha256, kid}``.

``approval_sha256`` is sha256 of the canonical approval document (the document only). The approval
key derives from the owner's 24-word phrase: ``seed = HKDF-SHA256(IKM=E, salt="chutes-owner-key/v1",
info="volume-approval/v1", L=32)``, the Ed25519 private key from that seed.

The service's records (``store.py``) bind the signer:

- **Volume binding**: ``binding_sha256`` = sha256 of canonical ``{schema:
  "chutes-key-vault/volume-binding/v1", volume_id, owner_id, approval_key}``, written once by the
  volume's first ``/v1/wrap``.
- **Approval record**: ``record_sha256`` = sha256 of canonical ``{schema:
  "chutes-key-vault/approval-record/v1", approval_sha256, approval_key}``.
"""

from __future__ import annotations

import hashlib
import re

from chutes_key_vault import crypto
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

APPROVAL_SCHEMA = "chutes-volume-approval/v1"
CREATION_RECEIPT_SCHEMA = "chutes-key-vault/creation-receipt/v1"
APPROVAL_RECEIPT_SCHEMA = "chutes-key-vault/approval-receipt/v1"
BINDING_SCHEMA = "chutes-key-vault/volume-binding/v1"
RECORD_SCHEMA = "chutes-key-vault/approval-record/v1"
APPROVAL_KEYS = frozenset(
    {"schema", "volume_id", "owner_id", "sequence", "images", "ssh_keys", "issued_at"}
)
SIGNED_KEYS = frozenset({"document", "signature"})
MAX_SEQUENCE = 2**31 - 1
MAX_IMAGES = 32
MAX_SSH_KEYS = 16
MAX_APPROVAL_BYTES = 32 * 1024
MAX_ISSUED_AT = 2**63 - 1
KEY_SALT = b"chutes-owner-key/v1"
APPROVAL_KEY_INFO = b"volume-approval/v1"
SSH_ALGORITHMS = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    }
)
MIN_RSA_BITS = 3072
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
_SIGNATURE = re.compile(r"[A-Za-z0-9_-]{86}")


class ApprovalInvalid(ValueError):
    """An approval (or receipt) whose shape, schema, ids or signature are wrong."""


def approval_private_key(entropy: bytes) -> ed25519.Ed25519PrivateKey:
    """The owner's approval key from the 32-byte entropy of the 24-word phrase."""
    if not isinstance(entropy, (bytes, bytearray)) or len(entropy) != 32:
        raise ValueError("the phrase entropy is 32 bytes")
    seed = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=KEY_SALT, info=APPROVAL_KEY_INFO
    ).derive(bytes(entropy))
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed)


def public_b64url(private_key: ed25519.Ed25519PrivateKey) -> str:
    return crypto.b64url(
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )


def signed_bytes(document: dict) -> bytes:
    return document["schema"].encode("utf-8") + b"\x00" + crypto.canonical(document)


def sign_object(document: dict, private_key: ed25519.Ed25519PrivateKey) -> dict:
    if not isinstance(document.get("schema"), str):
        raise ValueError("a signed document names its schema")
    return {
        "document": document,
        "signature": crypto.b64url(private_key.sign(signed_bytes(document))),
    }


def verify_object(
    value, public_key: ed25519.Ed25519PublicKey, schema: str, maximum: int
) -> dict:
    """The document of a signed object under ``public_key`` with ``schema``; ``ApprovalInvalid``."""
    if not isinstance(value, dict) or set(value) != SIGNED_KEYS:
        raise ApprovalInvalid("not a signed object {document, signature}")
    document, signature = value["document"], value["signature"]
    if not isinstance(document, dict) or document.get("schema") != schema:
        raise ApprovalInvalid(f"the document is not {schema}")
    try:
        raw = crypto.canonical(document)
    except (TypeError, ValueError) as exc:
        raise ApprovalInvalid("the document is not canonical JSON") from exc
    if len(raw) > maximum:
        raise ApprovalInvalid(f"the document exceeds {maximum} bytes")
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise ApprovalInvalid("the signature is not 64 bytes of base64url")
    try:
        sig = crypto.unb64url(signature, 64)
        if crypto.b64url(sig) != signature:
            raise ValueError("non-canonical")
        public_key.verify(sig, signed_bytes(document))
    except (InvalidSignature, ValueError) as exc:
        raise ApprovalInvalid("the signature does not verify") from exc
    return document


def approval_sha256(document: dict) -> str:
    return crypto.canonical_sha256(document)


def binding_sha256(volume_id: str, owner_id: str, approval_key: str) -> str:
    """The volume binding record: the owner and approval key the volume was made for."""
    return crypto.canonical_sha256(
        {
            "schema": BINDING_SCHEMA,
            "volume_id": volume_id,
            "owner_id": owner_id,
            "approval_key": approval_key,
        }
    )


def record_sha256(document: dict, approval_key: str) -> str:
    """The approval record: the approval's hash and the key that signed it."""
    return crypto.canonical_sha256(
        {
            "schema": RECORD_SCHEMA,
            "approval_sha256": approval_sha256(document),
            "approval_key": approval_key,
        }
    )


def ssh_key_sha256(line: str) -> str:
    """The guest's ``owner_access_key_sha256``: sha256 of the exact line, UTF-8."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def canonical_ssh_key(line) -> bool:
    """True for one canonical OpenSSH public key line ``ALG BASE64``: an allowed algorithm, RSA
    of at least 3072 bits, and exactly the bytes ``cryptography`` re-serializes (no comment,
    options or padding variant).
    """
    if not isinstance(line, str) or len(line) > 16384 or not line.isascii():
        return False
    parts = line.split(" ")
    if len(parts) != 2 or parts[0] not in SSH_ALGORITHMS:
        return False
    try:
        public = serialization.load_ssh_public_key(line.encode("ascii"))
    except (ValueError, TypeError, UnicodeError):
        return False
    if isinstance(public, rsa.RSAPublicKey):
        if public.key_size < MIN_RSA_BITS:
            return False
    elif not isinstance(public, (ed25519.Ed25519PublicKey, ec.EllipticCurvePublicKey)):
        return False
    again = public.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")
    return again == line


def _strictly_ascending(items: list) -> bool:
    return all(a < b for a, b in zip(items, items[1:]))


def check_approval_shape(document: dict) -> None:
    """The approval document's exact shape (its ids are checked by the caller)."""
    if set(document) != APPROVAL_KEYS or document["schema"] != APPROVAL_SCHEMA:
        raise ApprovalInvalid("the approval is not exactly chutes-volume-approval/v1")
    if not crypto.valid_id(document["volume_id"]) or not crypto.valid_id(
        document["owner_id"]
    ):
        raise ApprovalInvalid("the approval's volume or owner is malformed")
    sequence = document["sequence"]
    if type(sequence) is not int or not 1 <= sequence <= MAX_SEQUENCE:
        raise ApprovalInvalid("sequence is not an integer in 1..2^31-1")
    issued_at = document["issued_at"]
    if type(issued_at) is not int or not 0 <= issued_at <= MAX_ISSUED_AT:
        raise ApprovalInvalid("issued_at is not integer Unix seconds")
    images = document["images"]
    if (
        not isinstance(images, list)
        or not 1 <= len(images) <= MAX_IMAGES
        or any(not isinstance(i, str) or not _IMAGE.fullmatch(i) for i in images)
        or not _strictly_ascending(images)
    ):
        raise ApprovalInvalid(
            "images are not 1-32 distinct sha256:<64 hex> digests in ascending order"
        )
    ssh_keys = document["ssh_keys"]
    if (
        not isinstance(ssh_keys, list)
        or len(ssh_keys) > MAX_SSH_KEYS
        or any(not canonical_ssh_key(k) for k in ssh_keys)
        or not _strictly_ascending(ssh_keys)
    ):
        raise ApprovalInvalid(
            "ssh_keys are not 0-16 distinct canonical OpenSSH lines in ascending order"
        )


def check_approval(value, opened: crypto.Opened) -> dict:
    """The approval document, verified under the blob's sealed approval key and naming the
    blob's volume and owner; ``ApprovalInvalid`` otherwise."""
    public = crypto.approval_public_key(opened.approval_key)
    document = verify_object(value, public, APPROVAL_SCHEMA, MAX_APPROVAL_BYTES)
    check_approval_shape(document)
    if (
        document["volume_id"] != opened.volume_id
        or document["owner_id"] != opened.owner_id
    ):
        raise ApprovalInvalid("the approval names another volume or owner")
    return document


def creation_receipt(keys: crypto.VaultKeys, opened_or_blob: dict) -> dict:
    return sign_object(
        {
            "schema": CREATION_RECEIPT_SCHEMA,
            "volume_id": opened_or_blob["volume_id"],
            "owner_id": opened_or_blob["owner_id"],
            "approval_key": opened_or_blob["approval_key"],
            "kid": keys.kid,
        },
        keys.signing_key,
    )


def approval_receipt(
    keys: crypto.VaultKeys, volume_id: str, sequence: int, digest: str
) -> dict:
    return sign_object(
        {
            "schema": APPROVAL_RECEIPT_SCHEMA,
            "volume_id": volume_id,
            "sequence": sequence,
            "approval_sha256": digest,
            "kid": keys.kid,
        },
        keys.signing_key,
    )
