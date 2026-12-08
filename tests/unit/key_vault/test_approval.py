"""Owner approval per image: the approval document, /v1/approve and its store, the release's
approval checks and the guest's verification."""

from __future__ import annotations

import copy

import pytest
from chutes_key_vault import approval as approval_mod
from chutes_key_vault import client, crypto
from chutes_key_vault import evidence as evidence_mod
from chutes_key_vault.policy import WAIT_CODES, Refused, ReleaseService
from chutes_key_vault.store import ApprovalStoreUnavailable, GcsApprovalStore
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519

OWNER = "user-1"
VOLUME = "vol-1"


@pytest.fixture
def vault(keys, launch_key, store, publisher, helpers, approval_key, approval_store):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    store.offer(
        helpers.envelope(
            publisher,
            [
                helpers.catalog_entry(
                    helpers.tdx_manifest(helpers.measurements(1)), manifest_key
                )
            ],
        )
    )
    service = ReleaseService(
        keys=keys,
        launch_key=launch_key.public_key(),
        catalog=store,
        container_projects=frozenset({"123"}),
        store=approval_store,
    )
    wrapped = service.wrap(
        {
            "volume_id": VOLUME,
            "owner_id": OWNER,
            "approval_key": helpers.approval_b64(approval_key),
        }
    )
    return service, wrapped["blob"], wrapped["receipt"]


def _approval(helpers, approval_key, **kwargs):
    return helpers.signed_approval(approval_key, VOLUME, OWNER, **kwargs)


# --- the document ----------------------------------------------------------------------------


def _rsa_line(bits):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode()
    )


def test_canonical_ssh_keys(helpers):
    ec_line = (
        ec.generate_private_key(ec.SECP384R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode()
    )
    assert approval_mod.canonical_ssh_key(helpers.ssh_line())
    assert approval_mod.canonical_ssh_key(ec_line)
    assert approval_mod.canonical_ssh_key(_rsa_line(3072))
    assert not approval_mod.canonical_ssh_key(_rsa_line(2048))
    line = helpers.ssh_line()
    for bad in (
        line + " me@laptop",
        line.replace(" ", "  "),
        'command="x" ' + line,
        line + "\n",
        "ssh-dss " + line.split()[1],
        line.split()[1],
        "",
        None,
    ):
        assert not approval_mod.canonical_ssh_key(bad), bad


def test_the_approval_key_derives_from_the_phrase_entropy():
    first = approval_mod.approval_private_key(b"\x01" * 32)
    again = approval_mod.approval_private_key(b"\x01" * 32)
    assert approval_mod.public_b64url(first) == approval_mod.public_b64url(again)
    assert approval_mod.public_b64url(first) != approval_mod.public_b64url(
        approval_mod.approval_private_key(b"\x02" * 32)
    )
    assert crypto.valid_approval_key(approval_mod.public_b64url(first))
    with pytest.raises(ValueError):
        approval_mod.approval_private_key(b"\x01" * 31)


# --- /v1/wrap and /v1/approve ------------------------------------------------------------------


def test_wrap_seals_the_approval_key_and_signs_a_receipt(
    vault, keys, helpers, approval_key
):
    service, blob, receipt = vault
    assert crypto.unwrap(keys, blob).approval_key == helpers.approval_b64(approval_key)
    document = approval_mod.verify_object(
        receipt,
        keys.signing_key.public_key(),
        approval_mod.CREATION_RECEIPT_SCHEMA,
        4096,
    )
    assert document["approval_key"] == blob["approval_key"]
    # A receipt under another service key is not this service's.
    other = crypto.derive(b"\x05" * 32)
    with pytest.raises(approval_mod.ApprovalInvalid):
        approval_mod.verify_object(
            receipt,
            other.signing_key.public_key(),
            approval_mod.CREATION_RECEIPT_SCHEMA,
            4096,
        )
    # Swapping the approval key in the blob does not open: the client's receipt is what pins it.
    swapped = dict(
        blob, approval_key=helpers.approval_b64(ed25519.Ed25519PrivateKey.generate())
    )
    with pytest.raises(Refused) as caught:
        service.approve({"blob": swapped, "approval": _approval(helpers, approval_key)})
    assert caught.value.code == "blob_refused"


def test_approve_records_sequences_and_answers_a_receipt(
    vault, keys, helpers, approval_key
):
    service, blob, _ = vault
    first = _approval(helpers, approval_key)
    answer = service.approve({"blob": blob, "approval": first})
    digest = approval_mod.approval_sha256(first["document"])
    assert answer["sequence"] == 1 and answer["approval_sha256"] == digest
    receipt = approval_mod.verify_object(
        answer["receipt"],
        keys.signing_key.public_key(),
        approval_mod.APPROVAL_RECEIPT_SCHEMA,
        4096,
    )
    assert receipt == {
        "schema": "chutes-key-vault/approval-receipt/v1",
        "volume_id": VOLUME,
        "sequence": 1,
        "approval_sha256": digest,
        "kid": keys.kid,
    }
    # A replay of the same approval is idempotent.
    assert service.approve({"blob": blob, "approval": first}) == answer
    # Another approval under a taken sequence is stale.
    other = _approval(helpers, approval_key, images=(helpers.OTHER_IMAGE,))
    with pytest.raises(Refused) as caught:
        service.approve({"blob": blob, "approval": other})
    assert caught.value.code == "approval_stale"
    # A gap is refused; the next sequence is recorded.
    gap = _approval(helpers, approval_key, sequence=3)
    with pytest.raises(Refused) as caught:
        service.approve({"blob": blob, "approval": gap})
    assert caught.value.code == "approval_sequence_gap"
    second = _approval(helpers, approval_key, sequence=2, images=(helpers.OTHER_IMAGE,))
    assert service.approve({"blob": blob, "approval": second})["sequence"] == 2
    assert service.store.read(VOLUME, 2) == approval_mod.record_sha256(
        second["document"], helpers.approval_b64(approval_key)
    )


def _mutations(helpers):
    line = helpers.ssh_line()
    return [
        ("extra key", lambda d: d.update(extra=1)),
        ("schema", lambda d: d.update(schema="chutes-volume-approval/v2")),
        ("other volume", lambda d: d.update(volume_id="vol-2")),
        ("other owner", lambda d: d.update(owner_id="user-2")),
        ("sequence 0", lambda d: d.update(sequence=0)),
        ("sequence 2^31", lambda d: d.update(sequence=2**31)),
        ("sequence bool", lambda d: d.update(sequence=True)),
        ("sequence float", lambda d: d.update(sequence=1.0)),
        ("issued_at float", lambda d: d.update(issued_at=1.5)),
        ("issued_at negative", lambda d: d.update(issued_at=-1)),
        ("no images", lambda d: d.update(images=[])),
        (
            "unsorted images",
            lambda d: d.update(images=[helpers.OTHER_IMAGE, helpers.IMAGE]),
        ),
        ("duplicate images", lambda d: d.update(images=[helpers.IMAGE, helpers.IMAGE])),
        ("upper-case digest", lambda d: d.update(images=["sha256:" + "A" * 64])),
        ("tagged image", lambda d: d.update(images=["chutes/app:latest"])),
        (
            "33 images",
            lambda d: d.update(images=[f"sha256:{i:064x}" for i in range(33)]),
        ),
        ("commented key", lambda d: d.update(ssh_keys=[line + " me@host"])),
        (
            "17 keys",
            lambda d: d.update(
                ssh_keys=sorted(helpers.ssh_line(i) for i in range(1, 18))
            ),
        ),
        (
            "unsorted keys",
            lambda d: d.update(
                ssh_keys=sorted(
                    {helpers.ssh_line(1), helpers.ssh_line(2)}, reverse=True
                )
            ),
        ),
        ("long key line", lambda d: d.update(ssh_keys=["ssh-ed25519 " + "A" * 20000])),
    ]


@pytest.mark.parametrize("index", range(20))
def test_approve_refuses_a_malformed_approval(vault, helpers, approval_key, index):
    service, blob, _ = vault
    name, mutate = _mutations(helpers)[index]
    document = helpers.approval_document(VOLUME, OWNER)
    mutate(document)
    signed = approval_mod.sign_object(document, approval_key)
    with pytest.raises(Refused) as caught:
        service.approve({"blob": blob, "approval": signed})
    assert caught.value.code == "approval_invalid", name
    assert service.store.highest(VOLUME) == 0


def test_approve_refuses_a_bad_signature(vault, helpers, approval_key):
    service, blob, _ = vault
    good = _approval(helpers, approval_key)
    stranger = _approval(helpers, ed25519.Ed25519PrivateKey.generate())
    unprefixed = dict(
        good,
        signature=crypto.b64url(approval_key.sign(crypto.canonical(good["document"]))),
    )
    edited = copy.deepcopy(good)
    edited["document"]["images"] = [helpers.OTHER_IMAGE]
    for bad in (
        stranger,
        unprefixed,
        edited,
        dict(good, signature="A" * 86),
        dict(good, signature=good["signature"][:-1]),
        dict(good, extra=1),
        {"document": good["document"]},
        None,
        "approval",
    ):
        with pytest.raises(Refused) as caught:
            service.approve({"blob": blob, "approval": bad})
        assert caught.value.code == "approval_invalid"
    sig = crypto.unb64url(good["signature"], 64)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    sloppy = (
        good["signature"][:-1] + alphabet[alphabet.index(good["signature"][-1]) | 1]
    )
    if crypto.unb64url(sloppy, 64) == sig and sloppy != good["signature"]:
        with pytest.raises(Refused) as caught:
            service.approve({"blob": blob, "approval": dict(good, signature=sloppy)})
        assert caught.value.code == "approval_invalid"


def test_a_document_over_the_bound_is_refused_before_its_signature(
    approval_key, helpers
):
    signed = _approval(helpers, approval_key)
    with pytest.raises(approval_mod.ApprovalInvalid, match="exceeds"):
        approval_mod.verify_object(
            signed, approval_key.public_key(), approval_mod.APPROVAL_SCHEMA, 64
        )


def test_approve_shape_and_store_outage(vault, helpers, approval_key):
    service, blob, _ = vault
    with pytest.raises(Refused) as caught:
        service.approve({"blob": blob})
    assert (caught.value.status, caught.value.code) == (400, "request_invalid")
    with pytest.raises(Refused) as caught:
        service.approve({"blob": dict(blob, ct="AAAA"), "approval": None})
    assert caught.value.code == "blob_refused"
    service.store.fail = True
    with pytest.raises(Refused) as caught:
        service.approve({"blob": blob, "approval": _approval(helpers, approval_key)})
    assert (caught.value.status, caught.value.code) == (
        503,
        "approval_store_unavailable",
    )


def test_a_create_race_has_one_winner_and_the_loser_sees_a_replay(
    vault, helpers, approval_key
):
    service, blob, _ = vault
    first = _approval(helpers, approval_key)
    record = approval_mod.record_sha256(
        first["document"], helpers.approval_b64(approval_key)
    )
    service.store.replace_live(VOLUME, 1, record.encode())  # the other replica won
    assert service.approve({"blob": blob, "approval": first})["sequence"] == 1


# --- /v1/release ---------------------------------------------------------------------------------


@pytest.fixture
def release(vault, keys, launch_key, helpers, approval_key, monkeypatch):
    service, blob, _ = vault
    calls = []

    async def fake_verify(evidence, **kwargs):
        calls.append(kwargs)
        return evidence_mod.Admission(entry="e", tee_type="tdx", detail="ok")

    monkeypatch.setattr(evidence_mod, "verify", fake_verify)

    def run(approval, *, image=None, ssh_key=None):
        recipient = x25519.X25519PrivateKey.generate()
        context = helpers.open_context(
            VOLUME,
            recipient.public_key().public_bytes_raw(),
            image_digest=image or helpers.IMAGE,
            ssh_key_sha256=ssh_key,
        )
        body = {
            "blob": blob,
            "nonce": "0" * 64,
            "context": context,
            "evidence": {"tee_type": "tdx", "quote": "q"},
            "release_claim": helpers.release_claim(launch_key, context, OWNER),
            "approval": approval,
        }
        import asyncio

        answer = asyncio.run(service.release(body))
        return answer, recipient, context

    return service, blob, run, calls


def _code(run, *args, **kwargs):
    with pytest.raises(Refused) as caught:
        run(*args, **kwargs)
    return caught.value.status, caught.value.code


def test_release_needs_a_current_approval_of_this_image_and_key(
    release, helpers, approval_key, keys
):
    from chutes_guest_common.custody_crypto import canonical_sha256

    service, blob, run, calls = release
    line = helpers.ssh_line()
    key_hash = approval_mod.ssh_key_sha256(line)
    first = _approval(helpers, approval_key, ssh_keys=(line,))
    assert _code(run, None) == (409, "approval_missing")
    assert _code(run, first) == (409, "approval_not_current")  # not recorded yet
    service.approve({"blob": blob, "approval": first})
    answer, recipient, context = run(first, ssh_key=key_hash)
    assert answer["approval"] == first
    released = client.open_release(
        answer,
        recipient_private_key=recipient,
        vault_public_b64url=keys.public_b64url,
        context_sha256=canonical_sha256(context),
        volume_id=VOLUME,
        image_digest=helpers.IMAGE,
        ssh_key_sha256=key_hash,
    )
    assert released.ssh_key_pins == [key_hash]
    assert released.approval_sha256 == approval_mod.approval_sha256(first["document"])
    assert run(first)[0]  # a container with no owner key installed
    assert _code(run, first, image=helpers.OTHER_IMAGE) == (409, "image_not_approved")
    assert _code(run, first, ssh_key="ab" * 32) == (409, "ssh_key_not_approved")
    stranger = _approval(helpers, ed25519.Ed25519PrivateKey.generate())
    assert _code(run, stranger) == (409, "approval_invalid")
    # The owner replaces the image: the first approval is no longer current.
    second = _approval(helpers, approval_key, sequence=2, images=(helpers.OTHER_IMAGE,))
    service.approve({"blob": blob, "approval": second})
    assert _code(run, first) == (409, "approval_not_current")
    assert run(second, image=helpers.OTHER_IMAGE)[0]
    assert _code(run, second) == (409, "image_not_approved")
    # The approval checks run before any evidence is verified.
    refused_calls = len(calls)
    _code(run, first)
    assert len(calls) == refused_calls
    service.store.fail = True
    assert _code(run, second, image=helpers.OTHER_IMAGE) == (
        503,
        "approval_store_unavailable",
    )


def test_an_approval_signed_but_never_recorded_is_not_current(
    release, helpers, approval_key
):
    service, blob, run, calls = release
    service.approve({"blob": blob, "approval": _approval(helpers, approval_key)})
    unrecorded = _approval(helpers, approval_key, issued_at=1)
    assert _code(run, unrecorded) == (409, "approval_not_current")


def test_wait_codes():
    assert WAIT_CODES == {
        "approval_missing",
        "image_not_approved",
        "ssh_key_not_approved",
        "approval_not_current",
    }


# --- the guest's verification --------------------------------------------------------------------


def test_the_guest_refuses_an_altered_approval_or_another_image(
    release, helpers, approval_key, keys
):
    from chutes_guest_common.custody_crypto import canonical_sha256

    service, blob, run, calls = release
    line = helpers.ssh_line()
    first = _approval(helpers, approval_key, ssh_keys=(line,))
    service.approve({"blob": blob, "approval": first})
    answer, recipient, context = run(first)

    def open_(value, **overrides):
        arguments = dict(
            recipient_private_key=recipient,
            vault_public_b64url=keys.public_b64url,
            context_sha256=canonical_sha256(context),
            volume_id=VOLUME,
            image_digest=helpers.IMAGE,
            ssh_key_sha256=None,
        )
        arguments.update(overrides)
        return client.open_release(value, **arguments)

    assert open_(answer).volume_key == crypto.unwrap(keys, blob).volume_key
    other = _approval(helpers, approval_key, ssh_keys=(line, helpers.ssh_line(2)))
    with pytest.raises(client.ReleaseRejected, match="approval"):
        open_(dict(answer, approval=other))  # the validator swaps the approval
    with pytest.raises(client.ReleaseRejected, match="image"):
        open_(answer, image_digest=helpers.OTHER_IMAGE)
    with pytest.raises(client.ReleaseRejected, match="SSH key"):
        open_(answer, ssh_key_sha256="cd" * 32)
    assert open_(answer, ssh_key_sha256=approval_mod.ssh_key_sha256(line))
    with pytest.raises(client.ReleaseRejected, match="not a release"):
        open_({"envelope": answer["envelope"], "signature": answer["signature"]})
    with pytest.raises(client.ReleaseRejected, match="no approval"):
        open_(dict(answer, approval={"document": "x", "signature": "y"}))


# --- the GCS store -----------------------------------------------------------------------------


def test_a_deleted_or_replaced_live_record_rolls_nothing_back(
    release, helpers, approval_key
):
    """Object Versioning on: deleting or replacing a live record leaves the first generation
    noncurrent and retained. The store reads every version."""
    service, blob, run, calls = release
    first = _approval(helpers, approval_key)
    second = _approval(helpers, approval_key, sequence=2, images=(helpers.OTHER_IMAGE,))
    service.approve({"blob": blob, "approval": first})
    service.approve({"blob": blob, "approval": second})
    service.store.delete_live(VOLUME, 2)  # an insider hides the newer approval
    assert _code(run, first) == (409, "approval_not_current")
    # Re-recording sequence 2 over the deleted live object does not replace the first write.
    other = _approval(helpers, approval_key, sequence=2, issued_at=7)
    with pytest.raises(Refused) as caught:
        service.approve({"blob": blob, "approval": other})
    assert caught.value.code == "approval_stale"
    assert _code(run, other) == (409, "approval_not_current")
    assert run(second, image=helpers.OTHER_IMAGE)[0]
    # Replacing the live record of sequence 1 with another hash changes nothing either.
    service.store.replace_live(VOLUME, 1, b"0" * 64)
    assert service.store.read(VOLUME, 1) == approval_mod.record_sha256(
        first["document"], helpers.approval_b64(approval_key)
    )
    # A gap is judged on every version, too.
    third = _approval(helpers, approval_key, sequence=3, images=(helpers.IMAGE,))
    assert service.approve({"blob": blob, "approval": third})["sequence"] == 3


def _gcs(monkeypatch, versions, bodies, *, fail_list=False):
    """A fake GCS JSON API: ``versions`` name -> generations, ``bodies`` (name, gen) -> bytes."""
    import json as json_mod
    import urllib.parse

    from chutes_key_vault import gcp

    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs.get("body")))
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parts.query)
        if method == "POST":
            name = query["name"][0]
            if name in versions and versions[name][1]:
                return 412, b""
            generation = (max(versions.get(name, ([0], False))[0]) or 0) + 1
            gens = versions.get(name, ([], False))[0] + [generation]
            versions[name] = (gens, True)
            bodies[(name, generation)] = kwargs["body"]
            return 200, b"{}"
        if "versions" in query:
            if fail_list:
                return 503, b"busy"
            prefix = query["prefix"][0]
            items = [
                {"name": name, "generation": str(g)}
                for name, (gens, _live) in versions.items()
                if name.startswith(prefix)
                for g in gens
            ]
            return 200, json_mod.dumps({"items": items}).encode()
        name = urllib.parse.unquote(parts.path.split("/o/", 1)[1])
        body = bodies.get((name, int(query["generation"][0])))
        return (404, b"") if body is None else (200, body)

    monkeypatch.setattr(gcp, "_request", fake_request)
    return calls


def test_gcs_store_reads_every_version(monkeypatch):
    digest, other = "ab" * 32, "cd" * 32
    name = "approvals/vol:1/3"
    versions = {name: ([5, 9], False), "approvals/vol:1/30": ([1], True)}
    bodies = {(name, 5): digest.encode(), (name, 9): other.encode()}
    calls = _gcs(monkeypatch, versions, bodies)
    store = GcsApprovalStore("bucket-1", "approvals/", lambda: "token")
    assert store.read("vol:1", 3) == digest  # the first generation, not the live one
    assert store.read("vol:1", 4) is None
    assert store.highest("vol:1") == 30
    assert store.highest("vol:2") == 0
    assert store.create("vol:1", 3, other) is True  # no live object: a new generation
    assert store.read("vol:1", 3) == digest
    assert store.create("vol:1", 3, other) is False  # live now: 412
    post = [c for c in calls if c[0] == "POST"][0]
    assert "ifGenerationMatch=0" in post[1] and "approvals%2Fvol%3A1%2F3" in post[1]
    assert post[2] == other.encode()
    assert any("versions=true" in c[1] for c in calls)


def test_gcs_store_bindings_and_catalog_records(monkeypatch):
    binding, other = "ab" * 32, "cd" * 32
    versions = {
        "approvals/vol:1/binding": ([4, 6], True),
        "approvals/vol:1/2": ([1], True),
        "catalogs/100": ([1], True),
        "catalogs/2000": ([2], True),
        "catalogs/0300": ([1], True),
        "catalogs/1e4": ([1], True),
        "catalogs/junk": ([1], True),
    }
    bodies = {
        ("approvals/vol:1/binding", 4): binding.encode(),
        ("approvals/vol:1/binding", 6): other.encode(),
        ("catalogs/2000", 2): other.encode(),
    }
    calls = _gcs(monkeypatch, versions, bodies)
    store = GcsApprovalStore("bucket-1", "approvals/", lambda: "token")
    assert store.read_binding("vol:1") == binding  # the first generation
    assert store.read_binding("vol:2") is None
    assert store.highest("vol:1") == 2  # the binding is no sequence
    assert store.create_binding("vol:2", binding) is True
    assert store.create_binding("vol:2", other) is False
    assert store.read_binding("vol:2") == binding
    assert store.catalog_floor() == (2000, other)
    assert store.create_catalog(2001, binding) is True
    assert store.read_catalog(2001) == binding
    assert store.catalog_floor() == (2001, binding)
    posts = [c[1] for c in calls if c[0] == "POST"]
    assert any("approvals%2Fvol%3A2%2Fbinding" in url for url in posts)
    assert any("catalogs%2F2001" in url for url in posts)


def test_gcs_store_outages_are_unavailable(monkeypatch):
    from chutes_key_vault import gcp

    _gcs(monkeypatch, {}, {}, fail_list=True)
    store = GcsApprovalStore("bucket-1", "approvals/", lambda: "token")
    with pytest.raises(ApprovalStoreUnavailable):
        store.read("v", 1)
    with pytest.raises(ApprovalStoreUnavailable):
        store.highest("v")
    name = "approvals/v/1"
    _gcs(monkeypatch, {name: ([3], True)}, {(name, 3): b"junk"})
    with pytest.raises(ApprovalStoreUnavailable):
        store.read("v", 1)
    _gcs(monkeypatch, {name: ([3], True)}, {})
    with pytest.raises(ApprovalStoreUnavailable):
        store.read("v", 1)

    def answers(*items):
        queue = list(items)

        def fake(method, url, **kwargs):
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        monkeypatch.setattr(gcp, "_request", fake)

    answers((503, b"busy"))
    with pytest.raises(ApprovalStoreUnavailable):
        store.create("v", 1, "ab" * 32)
    answers(gcp.GcpError("dns"))
    with pytest.raises(ApprovalStoreUnavailable):
        store.create("v", 1, "ab" * 32)

    def no_token():
        raise gcp.GcpError("STS exchange refused (403)")

    with pytest.raises(ApprovalStoreUnavailable):
        GcsApprovalStore("bucket-1", "approvals/", no_token).read("v", 1)


def test_the_master_backup_is_its_first_generation(monkeypatch):
    from chutes_key_vault import gcp

    name = "master/v1"
    versions = {name: ([11, 12], True), "master/v1x": ([1], True)}
    bodies = {(name, 11): b"first", (name, 12): b"replaced"}
    _gcs(monkeypatch, versions, bodies)
    backend = gcp.GcpBackend("k", "bucket-1", name, lambda: "token")
    assert backend.read_backup() == b"first"
    _gcs(monkeypatch, {"master/v1x": ([1], True)}, {})
    assert backend.read_backup() is None
