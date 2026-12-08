"""The shared approval vectors (tests/fixtures/volume_approval_vectors.json) match the generator's
output and the key service's code, so other implementations of the approval format can test
against the same file."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from chutes_key_vault import approval as approval_mod
from chutes_key_vault import crypto

REPO = Path(__file__).resolve().parents[3]
VECTORS = REPO / "tests" / "fixtures" / "volume_approval_vectors.json"


def _generator():
    spec = importlib.util.spec_from_file_location(
        "generate_volume_approval_vectors",
        REPO / "tests" / "fixtures" / "generate_volume_approval_vectors.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def vectors():
    return json.loads(VECTORS.read_text())


def test_the_file_is_the_generators_output():
    assert VECTORS.read_bytes() == _generator().render()


def test_phrase_to_approval_key(vectors):
    from chutes_guest_common import owner_phrase

    phrase = vectors["phrase"]
    entropy = owner_phrase.parse(phrase["words"])
    assert entropy.hex() == phrase["entropy_hex"]
    key = approval_mod.approval_private_key(entropy)
    assert key.private_bytes_raw().hex() == phrase["approval_seed_hex"]
    assert approval_mod.public_b64url(key) == phrase["approval_key"]
    assert crypto.valid_approval_key(phrase["approval_key"])


def test_approvals_verify_and_hash(vectors):
    public = crypto.approval_public_key(vectors["phrase"]["approval_key"])
    for item in vectors["approvals"]:
        document = approval_mod.verify_object(
            item["signed"], public, approval_mod.APPROVAL_SCHEMA, 32 * 1024
        )
        assert document == item["document"]
        approval_mod.check_approval_shape(document)
        assert crypto.canonical(document).decode() == item["canonical"]
        assert approval_mod.signed_bytes(document).hex() == item["signed_message_hex"]
        assert approval_mod.approval_sha256(document) == item["approval_sha256"]
    for key in vectors["ssh_keys"]:
        assert approval_mod.canonical_ssh_key(key["line"])
        assert approval_mod.ssh_key_sha256(key["line"]) == key["sha256"]


def test_invalid_approvals_are_refused(vectors):
    opened = crypto.Opened(
        volume_key=b"\0" * 32,
        volume_id=vectors["approvals"][0]["document"]["volume_id"],
        owner_id=vectors["approvals"][0]["document"]["owner_id"],
        approval_key=vectors["phrase"]["approval_key"],
    )
    assert approval_mod.check_approval(vectors["approvals"][0]["signed"], opened)
    for item in vectors["invalid_approvals"]:
        with pytest.raises(approval_mod.ApprovalInvalid):
            approval_mod.check_approval(item["signed"], opened)
        assert item["code"] == "approval_invalid"


def test_receipts_verify_under_the_test_service_key(vectors):
    service = crypto.derive(bytes.fromhex(vectors["service"]["master_hex"]))
    assert service.public_b64url == vectors["service"]["public_key"]
    assert service.kid == vectors["service"]["kid"]
    public = service.signing_key.public_key()
    creation = approval_mod.verify_object(
        vectors["creation_receipt"],
        public,
        approval_mod.CREATION_RECEIPT_SCHEMA,
        4096,
    )
    assert creation["approval_key"] == vectors["phrase"]["approval_key"]
    assert creation["kid"] == service.kid
    for receipt, item in zip(vectors["approval_receipts"], vectors["approvals"]):
        document = approval_mod.verify_object(
            receipt, public, approval_mod.APPROVAL_RECEIPT_SCHEMA, 4096
        )
        assert document["approval_sha256"] == item["approval_sha256"]
        assert document["sequence"] == item["document"]["sequence"]
