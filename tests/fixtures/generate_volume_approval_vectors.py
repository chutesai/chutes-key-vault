"""Write tests/fixtures/volume_approval_vectors.json.

The shared vectors of Chutes-managed volume approvals: phrase -> approval key, approval documents
-> canonical bytes -> signature -> approval_sha256, the SSH key hashes, and a test service key's
creation and approval receipts. Everything is deterministic (Ed25519 signatures are), so a rerun
writes the same bytes; ``tests/unit/key_vault/test_vectors.py`` holds the file to this generator and
to the key service's code, so other implementations of the approval format can test against it.

  python tests/fixtures/generate_volume_approval_vectors.py [--check]
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for name in ("chutes-key-vault", "chutes-attest", "chutes-guest-common"):
    path = str(REPO / "src" / name)
    if path not in sys.path:
        sys.path.insert(0, path)

from chutes_key_vault import approval as approval_mod  # noqa: E402
from chutes_key_vault import crypto  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519  # noqa: E402
from chutes_guest_common import owner_phrase  # noqa: E402

OUT = Path(__file__).with_name("volume_approval_vectors.json")
SCHEMA = "chutes-volume-approval-vectors/v1"
VOLUME_ID = "3f0c9a52-6d1e-4b7a-9c2f-8e5d1a7b4c60"
OWNER_ID = "b8e4d1c2-7a3f-4e5b-9d6c-0f1a2b3c4d5e"
IMAGE_A = "sha256:" + hashlib.sha256(b"vector image a").hexdigest()
IMAGE_B = "sha256:" + hashlib.sha256(b"vector image b").hexdigest()
SERVICE_MASTER = hashlib.sha256(b"chutes-key-vault test-only master").digest()


def _openssh(public) -> str:
    return public.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")


def _ssh_keys() -> list:
    lines = [
        _openssh(
            ed25519.Ed25519PrivateKey.from_private_bytes(
                hashlib.sha256(b"vector ssh ed25519 1").digest()
            ).public_key()
        ),
        _openssh(
            ed25519.Ed25519PrivateKey.from_private_bytes(
                hashlib.sha256(b"vector ssh ed25519 2").digest()
            ).public_key()
        ),
        _openssh(ec.derive_private_key(7, ec.SECP256R1()).public_key()),
    ]
    return [
        {"line": line, "sha256": approval_mod.ssh_key_sha256(line)} for line in lines
    ]


def _approval_vector(private_key, document) -> dict:
    signed = approval_mod.sign_object(document, private_key)
    return {
        "document": document,
        "canonical": crypto.canonical(document).decode("ascii"),
        "signed_message_hex": approval_mod.signed_bytes(document).hex(),
        "signed": signed,
        "approval_sha256": approval_mod.approval_sha256(document),
    }


def build() -> dict:
    entropy = hashlib.sha256(b"chutes volume approval test vector phrase").digest()
    words = " ".join(owner_phrase.words_of(entropy))
    private_key = approval_mod.approval_private_key(entropy)
    approval_key = approval_mod.public_b64url(private_key)
    service = crypto.derive(SERVICE_MASTER)
    ssh_keys = _ssh_keys()
    base = {
        "schema": approval_mod.APPROVAL_SCHEMA,
        "volume_id": VOLUME_ID,
        "owner_id": OWNER_ID,
    }
    first = dict(base, sequence=1, images=[IMAGE_A], ssh_keys=[], issued_at=1795000000)
    second = dict(
        base,
        sequence=2,
        images=sorted([IMAGE_A, IMAGE_B]),
        ssh_keys=sorted([ssh_keys[0]["line"], ssh_keys[2]["line"]]),
        issued_at=1795003600,
    )
    approvals = [
        _approval_vector(private_key, first),
        _approval_vector(private_key, second),
    ]
    stranger = approval_mod.approval_private_key(b"\x00" * 32)
    invalid = [
        {
            "why": "signed by another approval key",
            "signed": approval_mod.sign_object(first, stranger),
        },
        {
            "why": "images not in ascending order",
            "signed": approval_mod.sign_object(
                dict(second, images=sorted([IMAGE_A, IMAGE_B], reverse=True)),
                private_key,
            ),
        },
        {
            "why": "an SSH key with a comment",
            "signed": approval_mod.sign_object(
                dict(first, ssh_keys=[ssh_keys[0]["line"] + " me@laptop"]),
                private_key,
            ),
        },
        {
            "why": "signature over the canonical bytes without the schema prefix",
            "signed": {
                "document": first,
                "signature": crypto.b64url(private_key.sign(crypto.canonical(first))),
            },
        },
        {
            "why": "another volume",
            "signed": approval_mod.sign_object(
                dict(first, volume_id="vol-other"), private_key
            ),
        },
    ]
    for item in invalid:
        item["code"] = "approval_invalid"
    creation = approval_mod.creation_receipt(
        service,
        {"volume_id": VOLUME_ID, "owner_id": OWNER_ID, "approval_key": approval_key},
    )
    return {
        "schema": SCHEMA,
        "note": "test-only keys; generated by tests/fixtures/generate_volume_approval_vectors.py",
        "phrase": {
            "words": words,
            "entropy_hex": entropy.hex(),
            "hkdf": {
                "salt": approval_mod.KEY_SALT.decode(),
                "info": approval_mod.APPROVAL_KEY_INFO.decode(),
                "length": 32,
            },
            "approval_seed_hex": private_key.private_bytes_raw().hex(),
            "approval_key": approval_key,
        },
        "service": {
            "master_hex": SERVICE_MASTER.hex(),
            "public_key": service.public_b64url,
            "kid": service.kid,
        },
        "ssh_keys": ssh_keys,
        "approvals": approvals,
        "invalid_approvals": invalid,
        "creation_receipt": creation,
        "approval_receipts": [
            approval_mod.approval_receipt(
                service,
                VOLUME_ID,
                item["document"]["sequence"],
                item["approval_sha256"],
            )
            for item in approvals
        ],
    }


def render() -> bytes:
    return (json.dumps(build(), indent=1, sort_keys=True) + "\n").encode("ascii")


def main() -> int:
    data = render()
    if "--check" in sys.argv[1:]:
        return 0 if OUT.read_bytes() == data else 1
    OUT.write_bytes(data)
    print(f"{OUT} sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
