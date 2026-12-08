"""A volume is bound to the owner and approval key it was made for: the "shadow blob" attack, the
write-once binding, approvals recorded with their signer, volumes made before bindings existed, and
the version 2 open context whose signed release names the approval key."""

from __future__ import annotations

import asyncio
import os

import pytest
from chutes_key_vault import approval as approval_mod
from chutes_key_vault import client, crypto
from chutes_key_vault import evidence as evidence_mod
from chutes_key_vault.policy import CONTEXT_FIELDS, CONTEXT_FIELDS_V2, Refused, ReleaseService
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

OWNER = "user-victim"
VOLUME = "vol-0001"
OWNER_IMAGE = "sha256:" + "1" * 64
ATTACKER_IMAGE = "sha256:" + "e" * 64


@pytest.fixture
def vault(keys, launch_key, store, publisher, helpers, approval_store, monkeypatch):
    """The service with the hardware evidence check stubbed: a genuine guest's quote does not
    depend on the blob or the approval the validator relays."""
    store.offer(
        helpers.envelope(
            publisher,
            [
                helpers.catalog_entry(
                    helpers.tdx_manifest(helpers.measurements(1)),
                    ed25519.Ed25519PrivateKey.generate(),
                )
            ],
        )
    )

    async def genuine_guest(evidence, **kwargs):
        return evidence_mod.Admission(entry="chutes-cpu-tdx-genuine", tee_type="tdx", detail="stub")

    monkeypatch.setattr(evidence_mod, "verify", genuine_guest)
    return ReleaseService(
        keys=keys,
        launch_key=launch_key.public_key(),
        catalog=store,
        container_projects=frozenset({"123"}),
        store=approval_store,
    )


def _wrap(service, key, owner=OWNER, volume=VOLUME):
    return service.wrap(
        {"volume_id": volume, "owner_id": owner, "approval_key": approval_mod.public_b64url(key)}
    )


def _document(sequence=1, images=(OWNER_IMAGE,), issued_at=1796600000):
    return {
        "schema": approval_mod.APPROVAL_SCHEMA,
        "volume_id": VOLUME,
        "owner_id": OWNER,
        "sequence": sequence,
        "images": sorted(images),
        "ssh_keys": [],
        "issued_at": issued_at,
    }


def _release(service, launch_key, helpers, blob, approval, image, *, version=1, approval_key=None):
    recipient = x25519.X25519PrivateKey.generate()
    context = helpers.open_context(
        VOLUME, recipient.public_key().public_bytes_raw(), image_digest=image
    )
    if version == 2:
        context = dict(context, version=2, approval_key=approval_key)
    body = {
        "blob": blob,
        "nonce": os.urandom(32).hex(),
        "context": context,
        "evidence": {"tee_type": "tdx", "quote": "genuine"},
        "release_claim": helpers.release_claim(launch_key, context, OWNER),
        "approval": approval,
    }
    return asyncio.run(service.release(body)), recipient, context


def _code(call):
    with pytest.raises(Refused) as caught:
        call()
    return caught.value.status, caught.value.code


def _guest_open(answer, keys, recipient, context, **overrides):
    from chutes_guest_common.custody_crypto import canonical_sha256

    arguments = dict(
        recipient_private_key=recipient,
        vault_public_b64url=keys.public_b64url,
        context_sha256=canonical_sha256(context),
        volume_id=VOLUME,
        image_digest=context["image_digest"],
        ssh_key_sha256=None,
    )
    arguments.update(overrides)
    return client.open_release(answer, **arguments)


def test_the_shadow_blob_attack_fails(vault, keys, launch_key, helpers):
    """The shadow-blob attack, step by step: a control plane that makes the volume a second blob
    under its own approval key. Every step it takes with that key is refused, and the owner's
    path still works."""
    owner_key = approval_mod.approval_private_key(os.urandom(32))
    shadow_key = approval_mod.approval_private_key(os.urandom(32))

    # 1. Volume creation: the validator wraps for the owner (blob B); the receipt names the owner's key.
    honest = _wrap(vault, owner_key)
    receipt = approval_mod.verify_object(
        honest["receipt"],
        keys.signing_key.public_key(),
        approval_mod.CREATION_RECEIPT_SCHEMA,
        4096,
    )
    assert receipt["approval_key"] == approval_mod.public_b64url(owner_key)

    # 2. A second wrap of the volume with the validator's own approval key is refused.
    assert _code(lambda: _wrap(vault, shadow_key)) == (409, "volume_bound")
    # A shadow blob made anyway (by a replica that predates bindings) is not the volume's.
    shadow = crypto.wrap(keys, VOLUME, OWNER, approval_mod.public_b64url(shadow_key))

    # 3. The owner's approval 1 is recorded through B.
    d1 = _document()
    vault.approve({"blob": honest["blob"], "approval": approval_mod.sign_object(d1, owner_key)})

    # 4. The open with S and approval 1 re-signed by the validator is refused before any evidence.
    d1_shadow = approval_mod.sign_object(d1, shadow_key)
    assert _code(
        lambda: _release(vault, launch_key, helpers, shadow, d1_shadow, OWNER_IMAGE)
    ) == (409, "blob_refused")

    # 5. The validator cannot record its own approval through S either.
    d2_shadow = approval_mod.sign_object(
        _document(sequence=2, images=(ATTACKER_IMAGE,)), shadow_key
    )
    assert _code(lambda: vault.approve({"blob": shadow, "approval": d2_shadow})) == (
        409,
        "blob_refused",
    )
    assert _code(
        lambda: _release(vault, launch_key, helpers, shadow, d2_shadow, ATTACKER_IMAGE)
    ) == (409, "blob_refused")
    # Nor through B: the approval does not verify under the owner's key.
    assert _code(
        lambda: _release(vault, launch_key, helpers, honest["blob"], d2_shadow, ATTACKER_IMAGE)
    ) == (409, "approval_invalid")

    # 6. The owner's open releases B's key, and the owner's next approval is recorded.
    answer, recipient, context = _release(
        vault,
        launch_key,
        helpers,
        honest["blob"],
        approval_mod.sign_object(d1, owner_key),
        OWNER_IMAGE,
        version=2,
        approval_key=approval_mod.public_b64url(owner_key),
    )
    opened = _guest_open(
        answer, keys, recipient, context, approval_key=approval_mod.public_b64url(owner_key)
    )
    assert opened.volume_key == crypto.unwrap(keys, honest["blob"]).volume_key
    assert opened.approval_key == approval_mod.public_b64url(owner_key)
    d2 = approval_mod.sign_object(_document(sequence=2, issued_at=1796800000), owner_key)
    assert vault.approve({"blob": honest["blob"], "approval": d2})["sequence"] == 2


def test_wrap_writes_the_binding_once(vault, keys, approval_store):
    key = approval_mod.approval_private_key(b"\x01" * 32)
    first = _wrap(vault, key)
    assert approval_store.read_binding(VOLUME) == approval_mod.binding_sha256(
        VOLUME, OWNER, approval_mod.public_b64url(key)
    )
    # A retried wrap for the same owner and key makes another blob of the same binding.
    again = _wrap(vault, key)
    assert again["blob"]["ct"] != first["blob"]["ct"]
    assert approval_mod.verify_object(
        again["receipt"], keys.signing_key.public_key(), approval_mod.CREATION_RECEIPT_SCHEMA, 4096
    )["approval_key"] == approval_mod.public_b64url(key)
    # Another owner or another approval key for the volume is refused.
    assert _code(lambda: _wrap(vault, key, owner="user-2")) == (409, "volume_bound")
    other = approval_mod.approval_private_key(b"\x02" * 32)
    assert _code(lambda: _wrap(vault, other)) == (409, "volume_bound")
    # Another volume is its own binding.
    assert _wrap(vault, other, volume="vol-0002")["blob"]["volume_id"] == "vol-0002"


def test_wrap_refuses_malformed_input_before_any_record(vault, approval_store):
    for body in (
        {"volume_id": "a b", "owner_id": OWNER, "approval_key": "A" * 43},
        {"volume_id": VOLUME, "owner_id": OWNER, "approval_key": "short"},
        {"volume_id": VOLUME, "owner_id": OWNER},
    ):
        assert _code(lambda: vault.wrap(body)) == (400, "request_invalid")
    assert not approval_store.objects


def test_wrap_makes_no_blob_while_the_store_is_down(vault, approval_store):
    approval_store.fail = True
    key = approval_mod.approval_private_key(b"\x01" * 32)
    assert _code(lambda: _wrap(vault, key)) == (503, "approval_store_unavailable")
    approval_store.fail = False
    assert approval_store.read_binding(VOLUME) is None


def test_the_approval_record_covers_its_signer(vault, approval_store):
    key = approval_mod.approval_private_key(b"\x01" * 32)
    other = approval_mod.approval_private_key(b"\x02" * 32)
    blob = _wrap(vault, key)["blob"]
    document = _document()
    vault.approve({"blob": blob, "approval": approval_mod.sign_object(document, key)})
    recorded = approval_store.read(VOLUME, 1)
    assert recorded == approval_mod.record_sha256(document, approval_mod.public_b64url(key))
    assert recorded != approval_mod.record_sha256(document, approval_mod.public_b64url(other))
    assert recorded != approval_mod.approval_sha256(document)


def test_a_volume_made_before_bindings_is_bound_by_its_first_use(
    vault, keys, launch_key, helpers, approval_store
):
    """A volume wrapped by an earlier release has no binding and document-only approval records.
    Its first release (or approval) since, with a blob whose key signs the approval, binds it to
    that blob and honours the earlier record; another blob of the volume is refused from then on,
    and new approvals are recorded with their signer."""
    owner_key = approval_mod.approval_private_key(b"\x03" * 32)
    blob = crypto.wrap(keys, VOLUME, OWNER, approval_mod.public_b64url(owner_key))
    d1 = approval_mod.sign_object(_document(), owner_key)
    approval_store.create(VOLUME, 1, approval_mod.approval_sha256(d1["document"]))
    answer, recipient, context = _release(vault, launch_key, helpers, blob, d1, OWNER_IMAGE)
    assert _guest_open(answer, keys, recipient, context).volume_key == (
        crypto.unwrap(keys, blob).volume_key
    )
    assert approval_store.read_binding(VOLUME) == approval_mod.binding_sha256(
        VOLUME, OWNER, approval_mod.public_b64url(owner_key)
    )
    # A replay of the earlier approval answers as before.
    assert vault.approve({"blob": blob, "approval": d1})["sequence"] == 1
    other_key = approval_mod.approval_private_key(b"\x04" * 32)
    other = crypto.wrap(keys, VOLUME, OWNER, approval_mod.public_b64url(other_key))
    resigned = approval_mod.sign_object(d1["document"], other_key)
    assert _code(lambda: _release(vault, launch_key, helpers, other, resigned, OWNER_IMAGE)) == (
        409,
        "blob_refused",
    )
    d2_other = approval_mod.sign_object(_document(sequence=2), other_key)
    assert _code(lambda: vault.approve({"blob": other, "approval": d2_other})) == (
        409,
        "blob_refused",
    )
    d2 = approval_mod.sign_object(_document(sequence=2, issued_at=1796700000), owner_key)
    vault.approve({"blob": blob, "approval": d2})
    assert approval_store.read(VOLUME, 2) == approval_mod.record_sha256(
        d2["document"], approval_mod.public_b64url(owner_key)
    )
    assert _release(vault, launch_key, helpers, blob, d2, OWNER_IMAGE)[0]
    assert _code(lambda: _release(vault, launch_key, helpers, blob, d1, OWNER_IMAGE)) == (
        409,
        "approval_not_current",
    )


def test_an_unbound_volume_takes_the_binding_of_its_first_use(
    vault, keys, launch_key, helpers, approval_store
):
    """What the binding cannot settle for a volume made before it existed: the first blob that
    comes with an approval its key signs is the one the volume is held to. Its owner's blob is
    refused from then on (its owner's next approval fails), and a guest that names the approval
    key in its custody record shows the other key to the owner's client."""
    owner_key = approval_mod.approval_private_key(b"\x07" * 32)
    shadow_key = approval_mod.approval_private_key(b"\x08" * 32)
    honest = crypto.wrap(keys, VOLUME, OWNER, approval_mod.public_b64url(owner_key))
    shadow = crypto.wrap(keys, VOLUME, OWNER, approval_mod.public_b64url(shadow_key))
    d1 = _document()
    approval_store.create(VOLUME, 1, approval_mod.approval_sha256(d1))
    answer, recipient, context = _release(
        vault,
        launch_key,
        helpers,
        shadow,
        approval_mod.sign_object(d1, shadow_key),
        OWNER_IMAGE,
        version=2,
        approval_key=approval_mod.public_b64url(shadow_key),
    )
    opened = _guest_open(
        answer, keys, recipient, context, approval_key=approval_mod.public_b64url(shadow_key)
    )
    assert opened.approval_key != approval_mod.public_b64url(owner_key)
    d2 = approval_mod.sign_object(_document(sequence=2), owner_key)
    assert _code(lambda: vault.approve({"blob": honest, "approval": d2})) == (
        409,
        "blob_refused",
    )


def test_a_binding_is_written_only_after_the_approval_verifies(
    vault, keys, launch_key, helpers, approval_store
):
    owner_key = approval_mod.approval_private_key(b"\x03" * 32)
    blob = crypto.wrap(keys, VOLUME, OWNER, approval_mod.public_b64url(owner_key))
    forged = approval_mod.sign_object(_document(), ed25519.Ed25519PrivateKey.generate())
    assert _code(lambda: vault.approve({"blob": blob, "approval": forged})) == (
        409,
        "approval_invalid",
    )
    assert _code(lambda: _release(vault, launch_key, helpers, blob, forged, OWNER_IMAGE)) == (
        409,
        "approval_invalid",
    )
    assert _code(lambda: _release(vault, launch_key, helpers, blob, None, OWNER_IMAGE)) == (
        409,
        "approval_missing",
    )
    assert approval_store.read_binding(VOLUME) is None


def test_a_version_2_context_puts_the_approval_key_in_the_signed_release(
    vault, keys, launch_key, helpers
):
    from chutes_guest_common.custody_crypto import key_id, verify_document

    public = keys.signing_key.public_key()
    assert CONTEXT_FIELDS_V2 == CONTEXT_FIELDS | {"approval_key"}
    owner_key = approval_mod.approval_private_key(b"\x05" * 32)
    approval_key = approval_mod.public_b64url(owner_key)
    blob = _wrap(vault, owner_key)["blob"]
    d1 = approval_mod.sign_object(_document(), owner_key)
    vault.approve({"blob": blob, "approval": d1})
    answer, recipient, context = _release(
        vault, launch_key, helpers, blob, d1, OWNER_IMAGE, version=2, approval_key=approval_key
    )
    signed = verify_document(answer["signature"], {key_id(public): public})
    assert signed["approval_key"] == approval_key
    assert _guest_open(answer, keys, recipient, context, approval_key=approval_key).approval_key
    with pytest.raises(client.ReleaseRejected, match="another open"):
        _guest_open(answer, keys, recipient, context)  # read as a version 1 release
    other = approval_mod.public_b64url(approval_mod.approval_private_key(b"\x06" * 32))
    with pytest.raises(client.ReleaseRejected, match="another open"):
        _guest_open(answer, keys, recipient, context, approval_key=other)
    # A version 2 context naming another approval key than the blob's is refused.
    assert _code(
        lambda: _release(
            vault, launch_key, helpers, blob, d1, OWNER_IMAGE, version=2, approval_key=other
        )
    ) == (409, "context_refused")
    # A version 1 context (a guest that predates version 2) is answered as before.
    answer, recipient, context = _release(vault, launch_key, helpers, blob, d1, OWNER_IMAGE)
    assert "approval_key" not in verify_document(answer["signature"], {key_id(public): public})
    assert _guest_open(answer, keys, recipient, context).approval_key is None
