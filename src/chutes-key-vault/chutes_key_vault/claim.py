"""The validator's release claim: an ES256 JWT under its launch key, which is baked into the image.

Header exactly ``{"alg": "ES256", "typ": "chutes-volume-release+jwt", "kid"}`` with ``kid`` the
sha256 of the launch key's SubjectPublicKeyInfo DER. Payload exactly ``CLAIM_FIELDS``: ``aud``
``chutes-key-vault``, a lifetime of at most 120 s that includes now, ``context_sha256`` of the open
context, the volume, server, config and job of that context, and the owners of the volume, the job
and the chute as the validator records them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

CLAIM_TYP = "chutes-volume-release+jwt"
CLAIM_AUDIENCE = "chutes-key-vault"
CLAIM_ISSUER = "chutes"
MAX_LIFETIME = 120
CLOCK_SKEW = 30
MAX_TOKEN = 4096
HEADER_FIELDS = frozenset({"alg", "typ", "kid"})
CLAIM_FIELDS = frozenset(
    {
        "iss",
        "aud",
        "iat",
        "exp",
        "context_sha256",
        "volume_id",
        "server_id",
        "config_id",
        "job_id",
        "volume_owner",
        "job_owner",
        "chute_owner",
    }
)
_TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class ClaimError(ValueError):
    pass


def key_id(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _segment(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _no_duplicates(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _object(value: str, what: str) -> dict:
    try:
        decoded = json.loads(_segment(value), object_pairs_hook=_no_duplicates)
    except ValueError as exc:
        raise ClaimError(f"the claim {what} is not a JSON object") from exc
    if not isinstance(decoded, dict):
        raise ClaimError(f"the claim {what} is not a JSON object")
    return decoded


def verify(token, launch_key, *, now: Optional[float] = None) -> dict:
    """The verified payload; raises ``ClaimError``."""
    if (
        not isinstance(token, str)
        or len(token) > MAX_TOKEN
        or not _TOKEN.fullmatch(token)
    ):
        raise ClaimError("the release claim is not a compact JWS")
    header_b64, payload_b64, signature_b64 = token.split(".")
    header = _object(header_b64, "header")
    if (
        set(header) != HEADER_FIELDS
        or header["alg"] != "ES256"
        or header["typ"] != CLAIM_TYP
        or header["kid"] != key_id(launch_key)
    ):
        raise ClaimError(
            "the release claim header is not ES256 of this type under the launch key"
        )
    signature = _segment(signature_b64)
    if len(signature) != 64:
        raise ClaimError("the release claim signature is not 64 bytes")
    der = encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    try:
        launch_key.verify(
            der,
            (header_b64 + "." + payload_b64).encode("ascii"),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise ClaimError("the release claim signature does not verify") from exc
    payload = _object(payload_b64, "payload")
    if set(payload) != CLAIM_FIELDS:
        raise ClaimError("the release claim payload is not exactly the claim fields")
    now = time.time() if now is None else now
    iat, exp = payload["iat"], payload["exp"]
    if (
        payload["iss"] != CLAIM_ISSUER
        or payload["aud"] != CLAIM_AUDIENCE
        or type(iat) is not int
        or type(exp) is not int
        or not 0 < exp - iat <= MAX_LIFETIME
        or iat > now + CLOCK_SKEW
        or now >= exp
    ):
        raise ClaimError(
            "the release claim is expired, too long-lived or for another audience"
        )
    if not isinstance(payload["context_sha256"], str) or not _HEX64.fullmatch(
        payload["context_sha256"]
    ):
        raise ClaimError("the release claim context digest is malformed")
    for name in CLAIM_FIELDS - {"iss", "aud", "iat", "exp", "context_sha256"}:
        if not isinstance(payload[name], str) or not 0 < len(payload[name]) <= 128:
            raise ClaimError(f"the release claim {name} is malformed")
    return payload


def sign(private_key, payload: dict) -> str:
    """Produce a claim (the validator's side; also used by tests)."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    def enc(value) -> str:
        raw = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = {"alg": "ES256", "typ": CLAIM_TYP, "kid": key_id(private_key.public_key())}
    signing_input = enc(header) + "." + enc(payload)
    r, s = decode_dss_signature(
        private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    )
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return (
        signing_input + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    )
