"""Custody wire cryptography: canonical JSON, signed documents, policy chains and sealed envelopes.

No settings, database or network access.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519, rsa, ec, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .custody_contracts import (
    CustodyEnvelopeV1,
    CustodyPolicyV1,
    CustodySignedDocumentV1,
    DocumentSignature,
    KeyThreshold,
    PolicyChain,
)
from .report_data_tags import report_data_nonce

MAX_DOCUMENT_BYTES = 3 * 1024 * 1024


def document_value(value):
    return (
        value.model_dump(mode="json", by_alias=True)
        if hasattr(value, "model_dump")
        else value
    )


def canonical_bytes(value) -> bytes:
    return json.dumps(
        document_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def unb64(value: str, maximum=MAX_DOCUMENT_BYTES) -> bytes:
    if len(value) > (maximum + 2) // 3 * 4:
        raise ValueError("Encoded value exceeds limit")
    raw = base64.b64decode(value, validate=True)
    if len(raw) > maximum:
        raise ValueError("Decoded value exceeds limit")
    return raw


def public_der(key) -> bytes:
    if hasattr(key, "public_key"):
        key = key.public_key()
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def public_pem(key) -> str:
    if hasattr(key, "public_key"):
        key = key.public_key()
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def key_id(key) -> str:
    return hashlib.sha256(public_der(key)).hexdigest()


def load_public_key(value: str):
    return serialization.load_pem_public_key(value.encode())


def derive_policy_id(genesis_key_ids: list[str], owner_id: str) -> str:
    # JSON lengths and separators remove any concatenation ambiguity.
    return canonical_sha256(
        {"genesis_key_ids": sorted(genesis_key_ids), "owner_id": owner_id}
    )


def sign_document(value, private_keys) -> CustodySignedDocumentV1:
    if not isinstance(private_keys, (list, tuple)):
        private_keys = [private_keys]
    raw = canonical_bytes(value)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ValueError("Document exceeds limit")
    signatures = []
    for key in private_keys:
        if isinstance(key, ed25519.Ed25519PrivateKey):
            algorithm, signature = "ed25519", key.sign(raw)
        elif isinstance(key, rsa.RSAPrivateKey):
            algorithm, signature = (
                "rsa-pkcs1-sha256",
                key.sign(raw, padding.PKCS1v15(), hashes.SHA256()),
            )
        elif isinstance(key, ec.EllipticCurvePrivateKey):
            algorithm, signature = (
                "ecdsa-sha256",
                key.sign(raw, ec.ECDSA(hashes.SHA256())),
            )
        else:
            raise ValueError("Unsupported signing key")
        signatures.append(
            DocumentSignature(
                key_id=key_id(key), sig=b64(signature), algorithm=algorithm
            )
        )
    return CustodySignedDocumentV1(
        document=b64(raw),
        document_sha256=hashlib.sha256(raw).hexdigest(),
        signatures=signatures,
    )


def unsigned_document(signed: CustodySignedDocumentV1) -> dict:
    raw = unb64(signed.document)
    if hashlib.sha256(raw).hexdigest() != signed.document_sha256:
        raise ValueError("Document digest mismatch")
    value = json.loads(raw)
    if not isinstance(value, dict) or canonical_bytes(value) != raw:
        raise ValueError("Document is not canonical JSON")
    return value


def verify_document(
    signed,
    public_keys: dict,
    threshold: KeyThreshold | None = None,
    *,
    ed25519_only=True,
) -> dict:
    if not isinstance(signed, CustodySignedDocumentV1):
        signed = CustodySignedDocumentV1.model_validate(signed)
    value = unsigned_document(signed)
    raw = unb64(signed.document)
    accepted = set()
    allowed = set(threshold.key_ids) if threshold else set(public_keys)
    for signature in signed.signatures:
        if (
            signature.key_id in accepted
            or signature.key_id not in allowed
            or signature.key_id not in public_keys
        ):
            continue
        key = public_keys[signature.key_id]
        if isinstance(key, str):
            key = load_public_key(key)
        if key_id(key) != signature.key_id:
            raise ValueError("Public-key fingerprint mismatch")
        sig = unb64(signature.sig, 2048)
        if (
            isinstance(key, ed25519.Ed25519PublicKey)
            and signature.algorithm == "ed25519"
        ):
            key.verify(sig, raw)
        elif (
            not ed25519_only
            and isinstance(key, rsa.RSAPublicKey)
            and signature.algorithm == "rsa-pkcs1-sha256"
        ):
            key.verify(sig, raw, padding.PKCS1v15(), hashes.SHA256())
        elif (
            not ed25519_only
            and isinstance(key, ec.EllipticCurvePublicKey)
            and signature.algorithm == "ecdsa-sha256"
        ):
            key.verify(sig, raw, ec.ECDSA(hashes.SHA256()))
        else:
            raise ValueError("Unsupported signature algorithm")
        accepted.add(signature.key_id)
    if len(accepted) < (threshold.threshold if threshold else 1):
        raise ValueError("Signature threshold not met")
    return value


def verify_policy_chain(
    chain: PolicyChain | dict, policy_id: str, *, now=None
) -> CustodyPolicyV1:
    chain = (
        chain if isinstance(chain, PolicyChain) else PolicyChain.model_validate(chain)
    )
    previous = None
    for generation, signed in enumerate(chain.policies, 1):
        policy = CustodyPolicyV1.model_validate(unsigned_document(signed))
        if policy.policy_id != policy_id or policy.policy_generation != generation:
            raise ValueError("Policy chain generation/identity mismatch")
        if previous is None:
            if derive_policy_id(policy.signers.key_ids, policy.owner_id) != policy_id:
                raise ValueError("Policy genesis identity mismatch")
            verify_document(signed, chain.public_keys, policy.signers)
        else:
            if policy.owner_id != previous.owner_id:
                raise ValueError("Policy owner cannot change")
            try:
                verify_document(signed, chain.public_keys, previous.signers)
            except Exception:
                verify_document(signed, chain.public_keys, previous.recovery)
        previous = policy
    now = int(time.time()) if now is None else now
    if previous.issued_at > now + 60 or previous.not_after <= now:
        raise ValueError("Policy is not currently valid")
    return previous


def envelope_header(envelope) -> dict:
    value = document_value(envelope)
    return {
        key: value[key]
        for key in (
            "envelope_id",
            "envelope_kind",
            "policy_id",
            "policy_generation",
            "subject_kind",
            "subject_id",
            "key_epoch",
            "kek_key_id",
            "recipient_pub_sha256",
            "eph_pub",
        )
    }


def _envelope_key(shared: bytes, header: dict) -> bytes:
    binding = canonical_bytes(
        {
            key: header[key]
            for key in ("policy_id", "subject_kind", "subject_id", "key_epoch")
        }
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=header["envelope_id"].encode(),
        info=b"chutes.custody-envelope.v1|" + binding,
    ).derive(shared)


def seal_envelope(
    plaintext: bytes,
    recipient_public_key,
    *,
    policy_id,
    policy_generation,
    subject_kind,
    subject_id,
    key_epoch,
    envelope_kind="custody",
    envelope_id=None,
) -> CustodyEnvelopeV1:
    if not isinstance(recipient_public_key, x25519.X25519PublicKey):
        raise ValueError("Envelope recipient must be X25519")
    if len(plaintext) > 1024 * 1024:
        raise ValueError("Envelope plaintext exceeds limit")
    ephemeral = x25519.X25519PrivateKey.generate()
    recipient_id = key_id(recipient_public_key)
    header = dict(
        envelope_id=envelope_id or str(uuid.uuid4()),
        envelope_kind=envelope_kind,
        policy_id=policy_id,
        policy_generation=policy_generation,
        subject_kind=subject_kind,
        subject_id=subject_id,
        key_epoch=key_epoch,
        kek_key_id=recipient_id,
        recipient_pub_sha256=recipient_id if envelope_kind == "release" else None,
        eph_pub=public_pem(ephemeral),
    )
    key = _envelope_key(ephemeral.exchange(recipient_public_key), header)
    ciphertext = AESGCM(key).encrypt(b"\0" * 12, plaintext, canonical_bytes(header))
    return CustodyEnvelopeV1(
        **header, ciphertext=b64(ciphertext), header_sha256=canonical_sha256(header)
    )


def open_envelope(envelope, recipient_private_key) -> bytes:
    envelope = (
        envelope
        if isinstance(envelope, CustodyEnvelopeV1)
        else CustodyEnvelopeV1.model_validate(envelope)
    )
    header = envelope_header(envelope)
    if (
        canonical_sha256(header) != envelope.header_sha256
        or key_id(recipient_private_key) != envelope.kek_key_id
    ):
        raise ValueError("Envelope header/recipient mismatch")
    ephemeral = load_public_key(envelope.eph_pub)
    if not isinstance(ephemeral, x25519.X25519PublicKey):
        raise ValueError("Ephemeral key must be X25519")
    key = _envelope_key(recipient_private_key.exchange(ephemeral), header)
    return AESGCM(key).decrypt(
        b"\0" * 12,
        unb64(envelope.ciphertext, 1024 * 1024 + 16),
        canonical_bytes(header),
    )


def release_nonce_binding_v2(nonce: str, commitment) -> str:
    """The custody-release slot of the report_data tag table.

    ``report_data_nonce("custody-release", nonce, canonical_sha256(commitment))``, so no
    network-reachable quote route (tagged ``public-quote``) can produce it. The custody
    recipient quotes it and the custody authority verifies it for every release, requester and
    metadata broker proof. There is no untagged form of the slot.
    """
    if len(nonce) != 64 or nonce.lower() != nonce:
        raise ValueError("Invalid release nonce")
    return report_data_nonce("custody-release", nonce, canonical_sha256(commitment))


def verify_release_response(
    response,
    *,
    authority_keys,
    policy_id,
    policy_generation,
    custody_epoch,
    commitment,
    recipient_private_key,
) -> bytes:
    value = verify_document(response.authority_signature, authority_keys)
    expected = {
        "request_id": response.request_id,
        "envelope": document_value(response.envelope),
        "key_epoch": response.key_epoch,
        "release_id": response.release_id,
        "custody_epoch": custody_epoch,
        "policy_generation": policy_generation,
        "commitment_sha256": canonical_sha256(commitment),
    }
    if value != expected or response.request_id != commitment.request_id:
        raise ValueError("Release response binding mismatch")
    envelope = response.envelope
    if (
        envelope.envelope_kind != "release"
        or envelope.policy_id != policy_id
        or envelope.policy_generation != policy_generation
        or envelope.key_epoch != commitment.key_epoch
        or envelope.subject_id != commitment.subject_id
        or envelope.subject_kind != commitment.subject_kind
    ):
        raise ValueError("Release envelope does not match requested custody")
    return open_envelope(envelope, recipient_private_key)


# The mount authorisation header: the value a relay, a customer's own VM or the owner's computer
# sends as ``X-Chutes-Mount-Authorization`` on every request to a chutefs metadata gateway. It
# keeps the whole header block below the gateway's 16 KiB ``MaxHeaderBytes``.
MOUNT_AUTHORIZATION_HEADER_MAX_BYTES = 12288
MOUNT_AUTHORIZATION_KINDS = ("capability", "owner_intent")
_BASE64URL_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def _base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def encode_mount_authorization(kind: str, signed) -> str:
    """Unpadded base64url of canonical ``{"document", "kind"}``; ValueError above the bound."""
    if kind not in MOUNT_AUTHORIZATION_KINDS:
        raise ValueError("Unknown mount authorisation kind")
    if not isinstance(signed, CustodySignedDocumentV1):
        signed = CustodySignedDocumentV1.model_validate(signed)
    value = _base64url(
        canonical_bytes({"document": document_value(signed), "kind": kind})
    )
    if len(value) > MOUNT_AUTHORIZATION_HEADER_MAX_BYTES:
        raise ValueError("Mount authorisation exceeds the header budget")
    return value


def decode_mount_authorization(value) -> tuple[str, CustodySignedDocumentV1]:
    """Strict inverse of ``encode_mount_authorization``: bounded, exact charset, canonical."""
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= MOUNT_AUTHORIZATION_HEADER_MAX_BYTES
        or not set(value) <= _BASE64URL_ALPHABET
        or len(value) % 4 == 1
    ):
        raise ValueError("Malformed mount authorisation")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if _base64url(raw) != value:
        raise ValueError("Mount authorisation is not canonical base64url")
    try:
        parsed = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Mount authorisation is not JSON") from exc
    if (
        not isinstance(parsed, dict)
        or set(parsed) != {"document", "kind"}
        or canonical_bytes(parsed) != raw
        or parsed["kind"] not in MOUNT_AUTHORIZATION_KINDS
    ):
        raise ValueError("Mount authorisation is not a canonical document")
    return parsed["kind"], CustodySignedDocumentV1.model_validate(parsed["document"])
