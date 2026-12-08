"""The validator's claims: ES256 JWTs under its launch key, which is baked into the image.

Header exactly ``{"alg": "ES256", "typ", "kid"}`` with ``kid`` the sha256 of the launch key's
SubjectPublicKeyInfo DER; ``iss`` ``chutes``, ``aud`` ``chutes-key-vault`` and a lifetime of at most
120 s that includes now.

- **Release claim** (``typ`` ``chutes-volume-release+jwt``, the ``release_claim`` of
  ``/v1/release``): payload exactly ``CLAIM_FIELDS``: ``context_sha256`` of the open context, the
  volume, server, config and job of that context, and the owners of the volume, the job and the
  chute as the validator records them.
- **Request claim** (``typ`` ``chutes-key-vault-request+jwt``, sent as ``Authorization: Bearer``
  with ``/v1/wrap`` and ``/v1/approve``): payload exactly ``REQUEST_FIELDS``: the ``route`` and
  ``body_sha256``, sha256 of the canonical JSON body. Only the validator can call those routes.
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
REQUEST_TYP = "chutes-key-vault-request+jwt"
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
REQUEST_FIELDS = frozenset({"iss", "aud", "iat", "exp", "route", "body_sha256"})
REQUEST_ROUTES = frozenset({"/v1/wrap", "/v1/approve"})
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


def _verified_payload(token, launch_key, typ: str, fields: frozenset, now) -> dict:
    """The payload of a compact ES256 JWS of ``typ`` under the launch key, exactly ``fields``,
    issued by the validator for the service and within its lifetime; ``ClaimError``."""
    if (
        not isinstance(token, str)
        or len(token) > MAX_TOKEN
        or not _TOKEN.fullmatch(token)
    ):
        raise ClaimError("the claim is not a compact JWS")
    header_b64, payload_b64, signature_b64 = token.split(".")
    header = _object(header_b64, "header")
    if (
        set(header) != HEADER_FIELDS
        or header["alg"] != "ES256"
        or header["typ"] != typ
        or header["kid"] != key_id(launch_key)
    ):
        raise ClaimError("the claim header is not ES256 of this type under the launch key")
    signature = _segment(signature_b64)
    if len(signature) != 64:
        raise ClaimError("the claim signature is not 64 bytes")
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
        raise ClaimError("the claim signature does not verify") from exc
    payload = _object(payload_b64, "payload")
    if set(payload) != fields:
        raise ClaimError("the claim payload is not exactly the claim fields")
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
        raise ClaimError("the claim is expired, too long-lived or for another audience")
    return payload


def verify(token, launch_key, *, now: Optional[float] = None) -> dict:
    """The verified release claim; raises ``ClaimError``."""
    payload = _verified_payload(token, launch_key, CLAIM_TYP, CLAIM_FIELDS, now)
    if not isinstance(payload["context_sha256"], str) or not _HEX64.fullmatch(
        payload["context_sha256"]
    ):
        raise ClaimError("the release claim context digest is malformed")
    for name in CLAIM_FIELDS - {"iss", "aud", "iat", "exp", "context_sha256"}:
        if not isinstance(payload[name], str) or not 0 < len(payload[name]) <= 128:
            raise ClaimError(f"the release claim {name} is malformed")
    return payload


def body_sha256(body) -> str:
    """sha256 of the canonical JSON of a request body (sorted, compact, ASCII)."""
    raw = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_request(
    token, launch_key, *, route: str, body, now: Optional[float] = None
) -> dict:
    """The verified request claim for ``route`` and this body; raises ``ClaimError``."""
    payload = _verified_payload(token, launch_key, REQUEST_TYP, REQUEST_FIELDS, now)
    if payload["route"] != route or route not in REQUEST_ROUTES:
        raise ClaimError("the request claim is for another route")
    try:
        digest = body_sha256(body)
    except (TypeError, ValueError) as exc:
        raise ClaimError("the request body is not canonical JSON") from exc
    if payload["body_sha256"] != digest:
        raise ClaimError("the request claim is for another body")
    return payload


def sign(private_key, payload: dict, *, typ: str = CLAIM_TYP) -> str:
    """Produce a claim (the validator's side; also used by tests)."""
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    def enc(value) -> str:
        raw = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = {"alg": "ES256", "typ": typ, "kid": key_id(private_key.public_key())}
    signing_input = enc(header) + "." + enc(payload)
    r, s = decode_dss_signature(
        private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    )
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return (
        signing_input + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    )


def sign_request(private_key, route: str, body, *, now: Optional[int] = None) -> str:
    """A request claim for ``route`` and ``body`` (the validator's side; also used by tests)."""
    issued = int(time.time()) if now is None else int(now)
    return sign(
        private_key,
        {
            "iss": CLAIM_ISSUER,
            "aud": CLAIM_AUDIENCE,
            "iat": issued,
            "exp": issued + 60,
            "route": route,
            "body_sha256": body_sha256(body),
        },
        typ=REQUEST_TYP,
    )
