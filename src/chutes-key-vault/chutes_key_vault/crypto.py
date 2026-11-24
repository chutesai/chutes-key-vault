"""The keys derived from the master key, and the volume key blobs.

HKDF-SHA256 over the 32-byte master key M with salt ``chutes-key-vault/v1``:

- ``volume-wrap``: the KEK, AES-256-GCM, that wraps every volume key;
- ``release-signing``: the Ed25519 seed of the service key, which signs every release;
- ``kid``: the first 16 hex characters of sha256 of the raw Ed25519 public key.

A blob is ``{"v": 2, "kid", "volume_id", "owner_id", "approval_key", "n", "ct"}`` with
``ct = AES-GCM(KEK, K, n, aad = canonical{"v", "kid", "volume_id", "owner_id", "approval_key"})``.
The volume, its owner and the owner's approval public key (raw Ed25519, base64url) are sealed in
when the key is made, so no later edit of a stored record changes them. A blob of any other
version is refused.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HKDF_SALT = b"chutes-key-vault/v1"
BLOB_VERSION = 2
BLOB_KEYS = frozenset({"v", "kid", "volume_id", "owner_id", "approval_key", "n", "ct"})
VOLUME_KEY_BYTES = 32
MAX_ID = 128
_ID = re.compile(r"[A-Za-z0-9._:@-]{1,128}")
_APPROVAL_KEY = re.compile(r"[A-Za-z0-9_-]{43}")


class BlobError(ValueError):
    """A blob that is malformed, for another vault key, or does not open."""


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64url(value: str, maximum: int = 4096) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) > maximum * 2
        or not re.fullmatch(r"[A-Za-z0-9_-]*", value)
    ):
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) > maximum:
        raise ValueError("value too large")
    return raw


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def canonical_sha256(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def valid_id(value) -> bool:
    return isinstance(value, str) and bool(_ID.fullmatch(value))


def valid_approval_key(value) -> bool:
    """A raw Ed25519 public key in canonical unpadded base64url (43 characters)."""
    if not isinstance(value, str) or not _APPROVAL_KEY.fullmatch(value):
        return False
    try:
        raw = unb64url(value, 32)
        if len(raw) != 32 or b64url(raw) != value:
            return False
        ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        return False
    return True


def approval_public_key(value: str) -> ed25519.Ed25519PublicKey:
    if not valid_approval_key(value):
        raise ValueError("approval_key is not a raw Ed25519 public key in base64url")
    return ed25519.Ed25519PublicKey.from_public_bytes(unb64url(value, 32))


def _hkdf(master: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=HKDF_SALT, info=info).derive(
        master
    )


@dataclass(frozen=True)
class VaultKeys:
    """The derived keys; M itself is not kept here."""

    kek: bytes
    signing_key: ed25519.Ed25519PrivateKey
    public_raw: bytes
    kid: str

    @property
    def public_b64url(self) -> str:
        return b64url(self.public_raw)

    @property
    def public_pem(self) -> str:
        return (
            self.signing_key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode()
        )


def derive(master: bytes) -> VaultKeys:
    if not isinstance(master, (bytes, bytearray)) or len(master) != 32:
        raise ValueError("the master key is 32 bytes")
    master = bytes(master)
    signing = ed25519.Ed25519PrivateKey.from_private_bytes(
        _hkdf(master, b"release-signing")
    )
    public_raw = signing.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return VaultKeys(
        kek=_hkdf(master, b"volume-wrap"),
        signing_key=signing,
        public_raw=public_raw,
        kid=hashlib.sha256(public_raw).hexdigest()[:16],
    )


def _aad(kid: str, volume_id: str, owner_id: str, approval_key: str) -> bytes:
    return canonical(
        {
            "v": BLOB_VERSION,
            "kid": kid,
            "volume_id": volume_id,
            "owner_id": owner_id,
            "approval_key": approval_key,
        }
    )


@dataclass(frozen=True)
class Opened:
    """An opened blob: K and what was sealed in with it."""

    volume_key: bytes
    volume_id: str
    owner_id: str
    approval_key: str


def wrap(keys: VaultKeys, volume_id: str, owner_id: str, approval_key: str) -> dict:
    """Make a fresh volume key K inside the service and return only its blob."""
    if not valid_id(volume_id) or not valid_id(owner_id):
        raise ValueError(
            "volume_id and owner_id must be 1-128 characters of [A-Za-z0-9._:@-]"
        )
    if not valid_approval_key(approval_key):
        raise ValueError("approval_key is not a raw Ed25519 public key in base64url")
    volume_key = os.urandom(VOLUME_KEY_BYTES)
    nonce = os.urandom(12)
    ciphertext = AESGCM(keys.kek).encrypt(
        nonce, volume_key, _aad(keys.kid, volume_id, owner_id, approval_key)
    )
    return {
        "v": BLOB_VERSION,
        "kid": keys.kid,
        "volume_id": volume_id,
        "owner_id": owner_id,
        "approval_key": approval_key,
        "n": b64url(nonce),
        "ct": b64url(ciphertext),
    }


def unwrap(keys: VaultKeys, blob) -> Opened:
    """K and the sealed volume, owner and approval key of a blob made under these keys; raises
    ``BlobError``."""
    if (
        not isinstance(blob, dict)
        or set(blob) != BLOB_KEYS
        or blob.get("v") != BLOB_VERSION
    ):
        raise BlobError("the blob is not a version 2 blob")
    if blob["kid"] != keys.kid:
        raise BlobError("the blob was made under another key service key")
    volume_id, owner_id = blob["volume_id"], blob["owner_id"]
    approval_key = blob["approval_key"]
    if not valid_id(volume_id) or not valid_id(owner_id):
        raise BlobError("the blob's volume or owner is malformed")
    if not valid_approval_key(approval_key):
        raise BlobError("the blob's approval key is malformed")
    try:
        nonce, ciphertext = unb64url(blob["n"], 12), unb64url(blob["ct"], 64)
        if len(nonce) != 12:
            raise ValueError("nonce length")
        volume_key = AESGCM(keys.kek).decrypt(
            nonce, ciphertext, _aad(keys.kid, volume_id, owner_id, approval_key)
        )
    except (InvalidTag, ValueError, TypeError) as exc:
        raise BlobError("the blob does not open under this key service") from exc
    if len(volume_key) != VOLUME_KEY_BYTES:
        raise BlobError("the blob does not hold a volume key")
    return Opened(volume_key, volume_id, owner_id, approval_key)


def passphrase(volume_key: bytes) -> str:
    """The guest's LUKS passphrase of K (``ccv1:`` + base64url of K), as for every container volume."""
    return "ccv1:" + b64url(volume_key)
