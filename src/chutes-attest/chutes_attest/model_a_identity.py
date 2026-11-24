"""Verification of the instance identity token the Chutes validator signs for a GCP TDX instance.

Chutes runs its GCP TDX instances in its own Google Cloud project, a deployment Chutes calls
"Model A"; hence the names ``model_a_identity`` and ``--model-a-identity``. The token is the
validator's statement, ES256 under its launch key, that a GCP TDX enrollment
(server, project number, zone, instance id, release lineage, enrolled TD key) carries the MROWNER
the validator bound at its first verified enrollment. It is not Google evidence: ``assurance`` is
always ``unassured``, and Google's provenance of the instance is checked separately
(``gcp_tdx_provenance``).

The key the token carries is never trusted on its own: ``jwk`` must hash to ``kid`` and ``kid``
must be one of the key ids the caller anchors from an artifact it already trusts (a signed
measurement manifest's ``gcp_tdx.identity_key_ids``). Checks, in order, each refusal carrying its
code: ``malformed`` (compact JWS grammar, size, JSON objects without duplicate keys), ``header``
(exactly ``alg`` ES256, ``typ`` of this kind, ``kid``, ``jwk``: a launch or provision token is
refused here), ``key_id`` (``kid`` is not sha256 of the ``jwk`` SubjectPublicKeyInfo DER),
``unanchored`` (``kid`` is not anchored), ``signature`` (64-byte r||s over the signing input),
``claims`` (the closed payload: every field present, no other, each constant and grammar,
including ``purpose`` and ``aud`` of this kind). The caller then binds the verified identity to
its evidence (``binding_problems``): the token's TD key is the key the quote's report_data binds,
the token's server is the claimed one, and the quote meets the GCP TDX rule against the token's
MROWNER (``gcp_tdx_owner_problems``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

TOKEN_TYP = "chutes-model-a-identity+jwt"
TOKEN_PURPOSE = "model-a-identity"
TOKEN_AUDIENCE = "chutes-independent-verifier"
TOKEN_ISSUER = "chutes"
MAX_TOKEN_BYTES = 8192
MAX_IDENTITY_KEY_IDS = 8
HEADER_FIELDS = frozenset({"alg", "typ", "kid", "jwk"})
PAYLOAD_FIELDS = frozenset(
    {
        "iss",
        "purpose",
        "aud",
        "iat",
        "server_id",
        "provider",
        "deployment_model",
        "tee_type",
        "assurance",
        "project_number",
        "zone",
        "instance_id",
        "measurement_name",
        "release_id",
        "image_sha256",
        "enrollment_generation",
        "attested_spki_sha256",
        "td_mr_owner",
    }
)
CONSTANT_CLAIMS = {
    "iss": TOKEN_ISSUER,
    "purpose": TOKEN_PURPOSE,
    "aud": TOKEN_AUDIENCE,
    "provider": "gcp",
    "deployment_model": "model-a",
    "tee_type": "tdx",
    "assurance": "unassured",
}
CODES = ("malformed", "header", "key_id", "unanchored", "signature", "claims")
# The TD identity registers: pinnable, upper-case hex of these lengths.
TD_IDENTITY_KEYS = {
    "xfam": 16,
    "mr_config_id": 96,
    "mr_owner": 96,
    "mr_owner_config": 96,
}
# GCP TDX rule: these two stay all-zero; MROWNER is non-zero and bound.
GCP_TDX_ZERO_KEYS = ("mr_config_id", "mr_owner_config")

_TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_B64_COORDINATE = re.compile(r"[A-Za-z0-9_-]{43}")
_KEY_ID = re.compile(r"[0-9a-f]{64}")
_DIGITS = re.compile(r"[0-9]{1,20}")
_ZONE = re.compile(r"[a-z0-9-]{1,64}")
_LABEL = re.compile(r"[\x21-\x7e]{1,128}")
_MR = re.compile(r"[0-9A-F]{96}")


class ModelAIdentityError(ValueError):
    """A refused token; ``code`` is one of ``CODES``."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ModelAIdentity:
    """A verified token's statement (never Google evidence: ``assurance`` is ``unassured``)."""

    key_id: str
    server_id: str
    project_number: str
    zone: str
    instance_id: str
    measurement_name: str
    release_id: str
    image_sha256: str
    enrollment_generation: int
    attested_spki_sha256: str
    td_mr_owner: str
    issued_at: int

    def summary(self) -> dict:
        """The identity a transcript names (no MROWNER: the quote carries it)."""
        return {
            "server_id": self.server_id,
            "project_number": self.project_number,
            "zone": self.zone,
            "instance_id": self.instance_id,
            "enrollment_generation": self.enrollment_generation,
            "key_id": self.key_id,
            "assurance": "unassured",
        }


def validate_identity_key_ids(value) -> tuple:
    """1..``MAX_IDENTITY_KEY_IDS`` distinct lower-case 64-hex launch key ids (the
    ``launch_public_key_id`` form: sha256 of the key's SubjectPublicKeyInfo DER)."""
    if (
        not isinstance(value, (list, tuple))
        or not 1 <= len(value) <= MAX_IDENTITY_KEY_IDS
    ):
        raise ValueError(
            f"identity_key_ids must list 1 to {MAX_IDENTITY_KEY_IDS} launch key ids"
        )
    if any(not isinstance(item, str) or not _KEY_ID.fullmatch(item) for item in value):
        raise ValueError(
            "identity_key_ids must be lower-case 64-hex sha256 SubjectPublicKeyInfo digests"
        )
    if len(set(value)) != len(value):
        raise ValueError("identity_key_ids must be distinct")
    return tuple(value)


def _b64url(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _no_duplicates(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate JSON key")
    return dict(pairs)


def _json_object(segment: str, what: str) -> dict:
    try:
        value = json.loads(
            _b64url(segment).decode("utf-8"), object_pairs_hook=_no_duplicates
        )
    except (ValueError, UnicodeDecodeError) as exc:
        raise ModelAIdentityError("malformed", f"the token {what} is not JSON") from exc
    if not isinstance(value, dict):
        raise ModelAIdentityError("malformed", f"the token {what} is not a JSON object")
    return value


def jwk_public_key(jwk) -> tuple:
    """``(key_id, public_key)`` of an exact P-256 ``jwk`` (``kty``, ``crv``, ``x``, ``y``)."""
    if (
        not isinstance(jwk, dict)
        or set(jwk) != {"kty", "crv", "x", "y"}
        or jwk.get("kty") != "EC"
        or jwk.get("crv") != "P-256"
        or not all(
            isinstance(jwk.get(name), str) and _B64_COORDINATE.fullmatch(jwk[name])
            for name in ("x", "y")
        )
    ):
        raise ModelAIdentityError(
            "key_id", "the token's jwk is not an exact P-256 public key"
        )
    try:
        public_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(_b64url(jwk["x"]), "big"),
            int.from_bytes(_b64url(jwk["y"]), "big"),
            ec.SECP256R1(),
        ).public_key()
    except ValueError as exc:
        raise ModelAIdentityError(
            "key_id", "the token's jwk is not a P-256 point"
        ) from exc
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest(), public_key


def _claims_problem(payload: dict) -> Optional[str]:
    if set(payload) != PAYLOAD_FIELDS:
        missing = sorted(PAYLOAD_FIELDS - set(payload))
        extra = sorted(set(payload) - PAYLOAD_FIELDS)
        return f"the payload is not the closed field set (missing {missing}, extra {extra})"
    for name, expected in CONSTANT_CLAIMS.items():
        if payload[name] != expected:
            return f"{name} is not {expected!r}"
    for name in ("iat", "enrollment_generation"):
        value = payload[name]
        if type(value) is not int or value < (
            1 if name == "enrollment_generation" else 0
        ):
            return f"{name} is not a valid integer"
    grammar = {
        "project_number": _DIGITS,
        "instance_id": _DIGITS,
        "zone": _ZONE,
        "measurement_name": _LABEL,
        "release_id": _LABEL,
        "image_sha256": _KEY_ID,
        "attested_spki_sha256": _KEY_ID,
        "td_mr_owner": _MR,
    }
    for name, pattern in grammar.items():
        value = payload[name]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            return f"{name} is malformed"
    if payload["server_id"] != f"gcp-{payload['instance_id']}":
        return "server_id is not gcp-<instance_id>"
    if not payload["td_mr_owner"].strip("0"):
        return "td_mr_owner is all-zero"
    return None


def verify_token(token, anchored_key_ids) -> ModelAIdentity:
    """Verify ``token`` under the caller's anchored launch key ids; raises
    ``ModelAIdentityError`` (with its ``code``) on every refusal, ``ValueError`` for a malformed
    anchor set."""
    anchored = validate_identity_key_ids(anchored_key_ids)
    if (
        not isinstance(token, str)
        or len(token) > MAX_TOKEN_BYTES
        or not _TOKEN.fullmatch(token)
    ):
        raise ModelAIdentityError(
            "malformed",
            f"the token is not a compact JWS of at most {MAX_TOKEN_BYTES} bytes",
        )
    header_b64, payload_b64, signature_b64 = token.split(".")
    header = _json_object(header_b64, "header")
    payload = _json_object(payload_b64, "payload")
    try:
        signature = _b64url(signature_b64)
    except ValueError as exc:
        raise ModelAIdentityError(
            "malformed", "the token signature is not base64url"
        ) from exc
    if set(header) != HEADER_FIELDS or header.get("alg") != "ES256":
        raise ModelAIdentityError(
            "header", "the token header is not exactly alg ES256, typ, kid and jwk"
        )
    if header.get("typ") != TOKEN_TYP:
        raise ModelAIdentityError("header", f"the token type is not {TOKEN_TYP}")
    kid = header.get("kid")
    if not isinstance(kid, str) or not _KEY_ID.fullmatch(kid):
        raise ModelAIdentityError("key_id", "the token kid is not a 64-hex key id")
    key_id, public_key = jwk_public_key(header.get("jwk"))
    if key_id != kid:
        raise ModelAIdentityError("key_id", "the token kid is not sha256 of its jwk")
    if kid not in anchored:
        raise ModelAIdentityError(
            "unanchored", f"launch key {kid[:16]}... is not an anchored identity key id"
        )
    if len(signature) != 64:
        raise ModelAIdentityError(
            "signature", "the token signature is not a raw P-256 r||s"
        )
    try:
        public_key.verify(
            encode_dss_signature(
                int.from_bytes(signature[:32], "big"),
                int.from_bytes(signature[32:], "big"),
            ),
            f"{header_b64}.{payload_b64}".encode("ascii"),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise ModelAIdentityError(
            "signature", "the token signature does not verify"
        ) from exc
    problem = _claims_problem(payload)
    if problem is not None:
        raise ModelAIdentityError("claims", problem)
    return ModelAIdentity(
        key_id=kid,
        server_id=payload["server_id"],
        project_number=payload["project_number"],
        zone=payload["zone"],
        instance_id=payload["instance_id"],
        measurement_name=payload["measurement_name"],
        release_id=payload["release_id"],
        image_sha256=payload["image_sha256"],
        enrollment_generation=payload["enrollment_generation"],
        attested_spki_sha256=payload["attested_spki_sha256"],
        td_mr_owner=payload["td_mr_owner"],
        issued_at=payload["iat"],
    )


def gcp_tdx_owner_problems(
    td_identity: Mapping, bound_mr_owner: str, pinned: Optional[Mapping] = None
) -> list:
    """The GCP TDX identity rule over the quote's authenticated TD identity.

    Every pinned key equals the quote; MRCONFIGID and MROWNERCONFIG are all-zero; MROWNER is
    non-zero, well formed and equal to ``bound_mr_owner``. Returns the problems (empty: met).
    """
    pins = {name: str(value).upper() for name, value in (pinned or {}).items()}
    actual = {
        name: str(td_identity.get(name) or "").upper() for name in TD_IDENTITY_KEYS
    }
    problems = [
        f"{name} differs from the pin"
        for name in TD_IDENTITY_KEYS
        if name in pins and actual[name] != pins[name]
    ]
    problems += [
        f"{name} is not all-zero (GCP TDX)"
        for name in GCP_TDX_ZERO_KEYS
        if not actual[name] or actual[name].strip("0")
    ]
    owner = actual["mr_owner"]
    if not _MR.fullmatch(owner) or not owner.strip("0"):
        problems.append("mr_owner is all-zero or malformed (GCP TDX)")
    elif owner != str(bound_mr_owner or "").upper():
        problems.append("mr_owner differs from the MROWNER the identity token binds")
    return problems


def binding_problems(
    identity: ModelAIdentity,
    *,
    attested_spki_sha256: str,
    td_identity: Mapping,
    pinned: Optional[Mapping] = None,
    server_id: Optional[str] = None,
) -> list:
    """Bind a verified identity to the authenticated evidence: the quote's key (the digest the
    quote's report_data binds), the claimed server (when the caller has one) and the GCP TDX
    MROWNER rule. Returns the problems (empty: bound)."""
    problems = []
    if str(attested_spki_sha256 or "").lower() != identity.attested_spki_sha256:
        problems.append("the token names another TD key than the quote binds")
    if server_id is not None and server_id != identity.server_id:
        problems.append("the token names another server than the claims")
    return problems + gcp_tdx_owner_problems(td_identity, identity.td_mr_owner, pinned)
