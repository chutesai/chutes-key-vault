"""Every refusal of the release rule, the sealed answer, and the evidence checks that need no network."""

from __future__ import annotations

import base64
import copy

import pytest
from chutes_key_vault import client, crypto
from chutes_key_vault import evidence as evidence_mod
from chutes_key_vault.policy import CONTEXT_FIELDS, Refused, ReleaseService
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

OWNER = "user-1"


@pytest.fixture
def setup(
    keys,
    launch_key,
    store,
    publisher,
    helpers,
    monkeypatch,
    approval_key,
    approval_store,
):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    meas = helpers.measurements(1)
    store.offer(
        helpers.envelope(
            publisher, [helpers.catalog_entry(helpers.tdx_manifest(meas), manifest_key)]
        )
    )
    service = ReleaseService(
        keys=keys,
        launch_key=launch_key.public_key(),
        catalog=store,
        container_projects=frozenset({"123"}),
        store=approval_store,
    )
    recipient = x25519.X25519PrivateKey.generate()
    blob = crypto.wrap(keys, "vol-1", OWNER, helpers.approval_b64(approval_key))
    context = helpers.open_context("vol-1", recipient.public_key().public_bytes_raw())
    approval = helpers.signed_approval(approval_key, "vol-1", OWNER)
    service.approve({"blob": blob, "approval": approval})
    calls = []

    async def fake_verify(evidence, **kwargs):
        calls.append(kwargs)
        if evidence.get("quote") == "refuse":
            raise evidence_mod.EvidenceRefused("measurement_not_listed", "not listed")
        if evidence.get("quote") == "outage":
            raise evidence_mod.EvidenceUnavailable("Intel PCS down")
        return evidence_mod.Admission(
            entry="chutes-cpu-tdx-test-m", tee_type="tdx", detail="ok"
        )

    monkeypatch.setattr(evidence_mod, "verify", fake_verify)

    def body(**overrides):
        value = {
            "blob": blob,
            "nonce": "0" * 64,
            "context": context,
            "evidence": {"tee_type": "tdx", "quote": "good"},
            "release_claim": helpers.release_claim(launch_key, context, OWNER),
            "approval": approval,
        }
        value.update(overrides)
        return value

    return service, body, context, recipient, blob, calls


def _open(answer, keys, recipient, context, **overrides):
    from chutes_guest_common.custody_crypto import canonical_sha256

    arguments = dict(
        recipient_private_key=recipient,
        vault_public_b64url=keys.public_b64url,
        context_sha256=canonical_sha256(context),
        volume_id=context["storage_uuid"],
        image_digest=context["image_digest"],
        ssh_key_sha256=context["ssh_key_sha256"],
    )
    arguments.update(overrides)
    return client.open_release(answer, **arguments)


@pytest.mark.asyncio
async def test_release_seals_k_to_the_recipient_and_signs(setup, keys):
    from chutes_guest_common.custody_crypto import canonical_sha256
    from chutes_guest_common.report_data_tags import report_data_nonce

    service, body, context, recipient, blob, calls = setup
    answer = await service.release(body())
    assert set(answer) == {"envelope", "signature", "approval", "entry"}
    released = _open(answer, keys, recipient, context)
    assert released.volume_key == crypto.unwrap(keys, blob).volume_key
    assert released.approval == answer["approval"]["document"]
    assert released.ssh_key_pins == []
    assert calls[0]["slot"] == report_data_nonce(
        "luks", "0" * 64, canonical_sha256(context)
    )
    assert calls[0]["spki_sha256"] == context["attested_spki_sha256"]
    assert calls[0]["server_id"] == "srv-1"
    assert answer["entry"] == "chutes-cpu-tdx-test-m"


@pytest.mark.asyncio
async def test_a_replayed_answer_does_not_open_under_another_recipient(setup, keys):
    service, body, context, recipient, blob, calls = setup
    answer = await service.release(body())
    with pytest.raises(client.ReleaseRejected):
        _open(answer, keys, x25519.X25519PrivateKey.generate(), context)


@pytest.mark.asyncio
async def test_the_guest_refuses_an_answer_not_signed_by_the_pinned_service(
    setup, keys
):
    service, body, context, recipient, blob, calls = setup
    answer = await service.release(body())
    other = crypto.derive(b"\x05" * 32)
    with pytest.raises(client.ReleaseRejected, match="signature"):
        _open(answer, keys, recipient, context, vault_public_b64url=other.public_b64url)
    with pytest.raises(client.ReleaseRejected, match="another open"):
        _open(answer, keys, recipient, context, context_sha256="0" * 64)


@pytest.mark.asyncio
async def test_another_volumes_blob_with_this_context_is_refused(setup, keys):
    service, body, context, recipient, blob, calls = setup
    other_blob = crypto.wrap(keys, "vol-2", OWNER, blob["approval_key"])
    with pytest.raises(Refused) as caught:
        await service.release(body(blob=other_blob))
    assert caught.value.code == "context_refused" and not calls


@pytest.mark.asyncio
async def test_a_tampered_blob_is_refused(setup):
    service, body, context, recipient, blob, calls = setup
    tampered = dict(blob, owner_id="user-2")
    with pytest.raises(Refused) as caught:
        await service.release(body(blob=tampered))
    assert caught.value.code == "blob_refused"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.pop("recipient_key"),
        lambda c: c.update(extra=1),
        lambda c: c.update(purpose="workspace_open"),
        lambda c: c.update(version=2),
        lambda c: c.update(recipient_key="AAAA"),
        lambda c: c.update(attested_spki_sha256="xyz"),
        lambda c: c.pop("image_digest"),
        lambda c: c.update(image_digest="sha256:XYZ"),
        lambda c: c.update(image_digest=None),
        lambda c: c.update(ssh_key_sha256="ab"),
        lambda c: c.pop("ssh_key_sha256"),
    ],
)
@pytest.mark.asyncio
async def test_context_refusals(setup, helpers, launch_key, mutate):
    service, body, context, recipient, blob, calls = setup
    changed = copy.deepcopy(context)
    mutate(changed)
    with pytest.raises(Refused) as caught:
        await service.release(
            body(
                context=changed,
                release_claim=helpers.release_claim(launch_key, changed, OWNER),
            )
        )
    assert caught.value.code == "context_refused" and not calls


@pytest.mark.asyncio
async def test_a_context_that_is_not_canonical_json_is_refused(setup):
    service, body, context, recipient, blob, calls = setup
    changed = dict(context, geometry={"size_gb": float("nan")})
    with pytest.raises(Refused) as caught:
        await service.release(body(context=changed))
    assert caught.value.code == "context_refused" and not calls


def test_vault_context_is_the_validator_fields_plus_three_guest_assertions():
    assert {"recipient_key", "image_digest", "ssh_key_sha256"} <= CONTEXT_FIELDS
    assert len(CONTEXT_FIELDS) == 18


@pytest.mark.asyncio
async def test_owner_mismatch_is_refused(setup, helpers, launch_key):
    service, body, context, recipient, blob, calls = setup
    for field in ("volume_owner", "job_owner", "chute_owner"):
        token = helpers.release_claim(launch_key, context, OWNER, **{field: "user-2"})
        with pytest.raises(Refused) as caught:
            await service.release(body(release_claim=token))
        assert caught.value.code == "owner_mismatch"
    token = helpers.release_claim(launch_key, context, "user-2")
    with pytest.raises(Refused) as caught:
        await service.release(body(release_claim=token))
    assert caught.value.code == "owner_mismatch" and not calls


@pytest.mark.asyncio
async def test_claim_for_another_context_or_run_is_refused(setup, helpers, launch_key):
    service, body, context, recipient, blob, calls = setup
    other = dict(context, job_id="job-2")
    with pytest.raises(Refused) as caught:
        await service.release(
            body(release_claim=helpers.release_claim(launch_key, other, OWNER))
        )
    assert caught.value.code == "claim_refused"
    for field in ("server_id", "config_id", "job_id", "volume_id"):
        token = helpers.release_claim(launch_key, context, OWNER, **{field: "x"})
        with pytest.raises(Refused) as caught:
            await service.release(body(release_claim=token))
        assert caught.value.code == "claim_refused"


@pytest.mark.asyncio
async def test_claim_not_signed_by_the_launch_key_is_refused(setup, helpers):
    from cryptography.hazmat.primitives.asymmetric import ec

    service, body, context, recipient, blob, calls = setup
    token = helpers.release_claim(
        ec.generate_private_key(ec.SECP256R1()), context, OWNER
    )
    with pytest.raises(Refused) as caught:
        await service.release(body(release_claim=token))
    assert caught.value.code == "claim_refused" and not calls


@pytest.mark.asyncio
async def test_request_shape_refusals(setup):
    service, body, context, recipient, blob, calls = setup
    with pytest.raises(Refused) as caught:
        await service.release({"blob": blob})
    assert caught.value.code == "request_invalid"
    with pytest.raises(Refused) as caught:
        await service.release(body(nonce="ZZ"))
    assert caught.value.code == "request_invalid"


@pytest.mark.asyncio
async def test_evidence_refusal_and_outage_pass_through(setup):
    service, body, context, recipient, blob, calls = setup
    with pytest.raises(Refused) as caught:
        await service.release(body(evidence={"tee_type": "tdx", "quote": "refuse"}))
    assert (caught.value.status, caught.value.code) == (409, "measurement_not_listed")
    with pytest.raises(Refused) as caught:
        await service.release(body(evidence={"tee_type": "tdx", "quote": "outage"}))
    assert (caught.value.status, caught.value.code) == (503, "verifier_unavailable")


@pytest.mark.asyncio
async def test_no_catalog_no_release(keys, launch_key, publisher, helpers, setup):
    from chutes_key_vault.catalog import CatalogStore

    _service, body, *_ = setup
    service = ReleaseService(
        keys=keys,
        launch_key=launch_key.public_key(),
        catalog=CatalogStore(helpers.catalog_config(publisher)),
        container_projects=frozenset({"123"}),
        store=_service.store,
    )
    with pytest.raises(Refused) as caught:
        await service.release(body())
    assert (caught.value.status, caught.value.code) == (503, "catalog_unavailable")


# The real evidence verifier, on the paths decided before any network request.


def _entries(store):
    return store.current()[1]


@pytest.mark.asyncio
async def test_tdx_quote_not_bound_to_this_open_is_refused(store, publisher, helpers):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    meas = helpers.measurements(1)
    store.offer(
        helpers.envelope(
            publisher, [helpers.catalog_entry(helpers.tdx_manifest(meas), manifest_key)]
        )
    )
    quote = helpers.synthetic_tdx_quote(meas, b"\x01" * 64)
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(
            {"tee_type": "tdx", "quote": base64.b64encode(quote).decode()},
            slot="aa" * 32,
            spki_sha256="bb" * 32,
            server_id="srv-1",
            entries=_entries(store),
            container_projects=frozenset({"1"}),
        )
    assert caught.value.code == "evidence_invalid"


@pytest.mark.asyncio
async def test_tdx_wrong_measurement_is_refused(store, publisher, helpers):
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
    slot, spki = "aa" * 32, "bb" * 32
    quote = helpers.synthetic_tdx_quote(
        helpers.measurements(9), bytes.fromhex(slot + spki)
    )
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(
            {"tee_type": "tdx", "quote": base64.b64encode(quote).decode()},
            slot=slot,
            spki_sha256=spki,
            server_id="srv-1",
            entries=_entries(store),
            container_projects=frozenset({"1"}),
        )
    assert caught.value.code == "measurement_not_listed"


@pytest.mark.asyncio
async def test_measurements_of_an_unflagged_entry_are_refused(
    store, publisher, helpers
):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    meas = helpers.measurements(1)
    store.offer(
        helpers.envelope(
            publisher,
            [
                helpers.catalog_entry(
                    helpers.tdx_manifest(meas), manifest_key, release=False
                )
            ],
        )
    )
    slot, spki = "aa" * 32, "bb" * 32
    quote = helpers.synthetic_tdx_quote(meas, bytes.fromhex(slot + spki))
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(
            {"tee_type": "tdx", "quote": base64.b64encode(quote).decode()},
            slot=slot,
            spki_sha256=spki,
            server_id="srv-1",
            entries=_entries(store),
            container_projects=frozenset({"1"}),
        )
    assert caught.value.code == "measurement_not_listed"


@pytest.mark.parametrize(
    "evidence",
    [
        None,
        {},
        {"tee_type": "sgx", "quote": "AA=="},
        {"tee_type": "tdx", "quote": "not base64!"},
        {"tee_type": "tdx", "quote": base64.b64encode(b"short").decode()},
        {"tee_type": "tdx", "quote": "AA==", "surprise": 1},
    ],
)
@pytest.mark.asyncio
async def test_unattested_callers_are_refused(evidence):
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(
            evidence,
            slot="aa" * 32,
            spki_sha256="bb" * 32,
            server_id="s",
            entries=[],
            container_projects=frozenset({"1"}),
        )
    assert caught.value.code == "evidence_invalid"


def _snp_report(slot_hex: str, spki_hex: str, *, policy: int = 0x30000) -> str:
    report = bytearray(1184)
    report[0:4] = (3).to_bytes(4, "little")
    report[8:16] = policy.to_bytes(8, "little")
    report[0x50:0x90] = bytes.fromhex(slot_hex + spki_hex)
    return base64.b64encode(bytes(report)).decode()


_IDENTITY = {
    "project_number": "185239551393",
    "zone": "us-central1-a",
    "instance_id": "42",
}
_VTPM = {"ak_cert": "AA==", "quote_msg": "AA==", "quote_sig": "AA==", "pcrs": {}}


async def _snp(evidence, projects=frozenset({"185239551393"})):
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(
            evidence,
            slot="aa" * 32,
            spki_sha256="bb" * 32,
            server_id="s",
            entries=[],
            container_projects=projects,
        )
    return caught.value.code


@pytest.mark.asyncio
async def test_snp_evidence_refusals_before_any_network():
    bound = _snp_report("aa" * 32, "bb" * 32)
    assert (
        await _snp(
            {
                "tee_type": "sev-snp",
                "quote": _snp_report("cc" * 32, "bb" * 32),
                "gcp_identity": _IDENTITY,
                "vtpm_quote": _VTPM,
            }
        )
        == "evidence_invalid"
    )
    debug = _snp_report("aa" * 32, "bb" * 32, policy=0x30000 | (1 << 19))
    assert (
        await _snp(
            {
                "tee_type": "sev-snp",
                "quote": debug,
                "gcp_identity": _IDENTITY,
                "vtpm_quote": _VTPM,
            }
        )
        == "evidence_invalid"
    )
    assert (
        await _snp({"tee_type": "sev-snp", "quote": bound, "vtpm_quote": _VTPM})
        == "evidence_invalid"
    )
    assert (
        await _snp(
            {
                "tee_type": "sev-snp",
                "quote": bound,
                "gcp_identity": _IDENTITY,
                "vtpm_quote": _VTPM,
            },
            projects=frozenset({"1"}),
        )
        == "identity_refused"
    )
    assert (
        await _snp({"tee_type": "sev-snp", "quote": bound, "gcp_identity": _IDENTITY})
        == "evidence_invalid"
    )
    # No admitted SEV-SNP entry: nothing to verify against.
    assert (
        await _snp(
            {
                "tee_type": "sev-snp",
                "quote": bound,
                "gcp_identity": _IDENTITY,
                "vtpm_quote": _VTPM,
            }
        )
        == "measurement_not_listed"
    )
