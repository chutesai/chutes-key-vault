"""Runtime events (chutes-runtime-events/v1) in a release's evidence: the catalog entry's block,
the replay against RTMR3 (Intel TDX) and PCR15 (AMD SEV-SNP on Google Cloud), the protocol's rules,
and the placement the release is for. Intel, AMD, Google and the instance identity token are
stubbed to pass, so each test decides on the runtime events alone."""

from __future__ import annotations

import base64
import copy
from types import SimpleNamespace

import pytest
from chutes_guest_common import runtime_events as rt
from chutes_key_vault import client, crypto
from chutes_key_vault import evidence as evidence_mod
from chutes_key_vault import runtime_events_policy as events_mod
from chutes_key_vault.catalog import CatalogStore
from chutes_key_vault.policy import Refused, ReleaseService
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

OWNER = "user-1"
SLOT = "aa" * 32
SPKI = "ab" * 32
BLOCK = {"protocol": "chutes-runtime-events/v1"}
IMAGE = "sha256:" + "1" * 64


def ready(spki=SPKI):
    return (rt.AGENT_READY, {"boot_id": "b-1", "server_id": "srv-1", "agent_spki_sha256": spki})


def placement(**changes):
    """The placement of conftest's open context: cfg-1 on srv-1, job-1, generations 1 and 1."""
    body = {
        "config_id": "cfg-1",
        "server_id": "srv-1",
        "owner": OWNER,
        "job_id": "job-1",
        "chute_id": "chute-1",
        "container_repository": "org/image",
        "container_manifest_digest": IMAGE,
        "code_sha256": None,
        "launch_token_sha256": "01" * 32,
        "enrollment_generation": 1,
        "placement_generation": 1,
        "storage_mode": "member_volume",
        "isolation": {
            "isolated_netuid": None,
            "container_root": False,
            "endpoint_callers_sha256": None,
            "ssh_enabled": False,
        },
        "image_key": None,
        "volumes": [{"kind": "member", "id": "vol-1", "custody": "chutes_vault"}],
    }
    body.update(changes)
    return (rt.PLACEMENT, body)


def key_release():
    return (
        rt.KEY_RELEASE,
        {"config_id": "cfg-1", "kind": "volume-key", "volume_id": "vol-1", "path": "key-vault"},
    )


def guest_ops():
    return (
        rt.GUEST_OPS,
        {
            "boot_id": "b-1",
            "server_id": "srv-1",
            "enrollment_generation": 1,
            "jti_sha256": "02" * 32,
            "ssh_key_sha256": None,
            "secrets": True,
        },
    )


def log(events, register="rtmr3", baseline=None):
    """``(document, register value)`` of ``events`` over ``baseline``."""
    algorithm = rt.REGISTERS[register][0]
    baseline = baseline if baseline is not None else rt.default_baseline(register)
    entries = []
    for label, body in events:
        raw = rt.canonical(body)
        entries.append((label, raw, rt.event_digest(label, raw, algorithm)))
    value = rt.replay(bytes.fromhex(baseline), (d for _l, _r, d in entries), algorithm).hex()
    return rt.build_document(register, baseline, entries), value


def catalog_entries(helpers, manifests):
    key = ed25519.Ed25519PrivateKey.generate()
    return [helpers.catalog_entry(m, key) for m in manifests]


def entries_of(publisher, helpers, manifests):
    store = CatalogStore(helpers.catalog_config(publisher))
    store.offer(helpers.envelope(publisher, catalog_entries(helpers, manifests)))
    return store.current()[1]


def expectation(helpers, **changes):
    context = helpers.open_context("vol-1", b"\x09" * 32, spki=SPKI)
    context.update(changes)
    return events_mod.expectation(context, OWNER)


# --- the image and the catalog entry's block --------------------------------------------------


def test_the_image_copies_every_shared_module_the_service_imports():
    import re
    from pathlib import Path

    repo = Path(__file__).resolve().parents[3]
    dockerfile = (repo / "images" / "key-vault" / "Dockerfile").read_text()
    copied = set(re.findall(r"chutes_guest_common/(\w+)\.py", dockerfile))
    pattern = re.compile(
        r"from chutes_guest_common\.(\w+) import|from chutes_guest_common import (\w+)"
    )
    imported = set()
    for path in (repo / "src" / "chutes-key-vault" / "chutes_key_vault").glob("*.py"):
        for module, name in pattern.findall(path.read_text()):
            imported.add(module or name)
    assert {"runtime_events", "custody_crypto", "report_data_tags"} <= imported
    assert imported <= copied


def test_the_block_is_exactly_v1():
    assert events_mod.required({}) is False
    assert events_mod.required({"runtime_events": None}) is False
    assert events_mod.required({"runtime_events": dict(BLOCK)}) is True
    for other in (
        {"protocol": "chutes-runtime-events/v2"},
        dict(BLOCK, extra=1),
        {},
        "chutes-runtime-events/v1",
        [BLOCK],
    ):
        with pytest.raises(ValueError):
            events_mod.required({"runtime_events": other})


def test_the_expectation_is_the_context_and_the_blobs_owner(helpers):
    context = helpers.open_context("vol-1", b"\x09" * 32, spki=SPKI)
    expected = events_mod.expectation(context, "owner-9")
    assert expected.volume_id == "vol-1"
    assert expected.placement == {
        "config_id": "cfg-1",
        "server_id": "srv-1",
        "job_id": "job-1",
        "enrollment_generation": 1,
        "placement_generation": 1,
        "owner": "owner-9",
        "container_manifest_digest": IMAGE,
    }


def test_no_log_and_no_expectation_refuse():
    document, value = log([ready(), placement()], baseline="11" * 48)
    arguments = dict(register="rtmr3", baseline="11" * 48, quoted=value, agent_spki_sha256=SPKI)
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        events_mod.verify(None, expected=None, **arguments)
    assert refused.value.code == "event_log_missing"
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        events_mod.verify(document, expected=None, **arguments)
    assert refused.value.code == "placement_missing"


# --- Intel TDX: RTMR3 ---------------------------------------------------------------------------


@pytest.fixture
def genuine_tdx(monkeypatch):
    """Intel's verdict, the identity token and Google's provenance pass; ``reached`` records
    each quote that got past the catalog entries to Intel."""
    from chutes_attest import gcp_tdx_provenance, model_a_identity, tdx_verify, verifier
    from chutes_attest.quote import parse_quote

    reached = []

    async def intel(raw, now=None):
        reached.append(raw)
        return SimpleNamespace(
            status="UpToDate", checks=[], td10={"report_data": parse_quote(raw).report_data}
        )

    async def provenance(raw, instance, now=None):
        return SimpleNamespace(detail=lambda: "provenance (test)")

    monkeypatch.setattr(tdx_verify, "verify_tdx_quote_bytes", intel)
    monkeypatch.setattr(verifier, "dcap_measurements_match", lambda td10, measured: True)
    monkeypatch.setattr(verifier, "dcap_identity_match", lambda td10, parsed: True)
    monkeypatch.setattr(
        model_a_identity,
        "verify_token",
        lambda token, key_ids: SimpleNamespace(
            project_number="1", zone="us-central1-a", instance_id="7"
        ),
    )
    monkeypatch.setattr(model_a_identity, "binding_problems", lambda identity, **kw: [])
    monkeypatch.setattr(gcp_tdx_provenance, "verify", provenance)
    monkeypatch.setattr(gcp_tdx_provenance, "instance", lambda *parts: parts)
    return reached


class Tdx:
    """A TDX catalog entry (``block``: its runtime_events, None for none) and quotes for it."""

    def __init__(self, publisher, helpers, block=BLOCK):
        self.helpers = helpers
        self.meas = helpers.measurements(1)
        manifest = helpers.tdx_manifest(self.meas)
        if block is not None:
            manifest["runtime_events"] = copy.deepcopy(block)
        self.catalog_entries = catalog_entries(helpers, [manifest])
        store = CatalogStore(helpers.catalog_config(publisher))
        store.offer(helpers.envelope(publisher, self.catalog_entries))
        self.entries = store.current()[1]
        self.boot = self.meas["rtmr3"].lower()

    def log(self, events, baseline=None):
        return log(events, "rtmr3", baseline or self.boot)

    async def verify(self, rtmr3, document, *, expected=None, spki=SPKI, **changes):
        meas = dict(self.meas, rtmr3=rtmr3.upper(), **changes)
        quote = self.helpers.synthetic_tdx_quote(meas, bytes.fromhex(SLOT + spki))
        evidence = {
            "tee_type": "tdx",
            "quote": base64.b64encode(quote).decode(),
            "model_a_identity": "token",
        }
        if document is not None:
            evidence["runtime_events"] = document
        return await evidence_mod.verify(
            evidence,
            slot=SLOT,
            spki_sha256=spki,
            server_id="srv-1",
            entries=self.entries,
            container_projects=frozenset({"1"}),
            expected=expected if expected is not None else expectation(self.helpers),
        )


async def _refused(call) -> str:
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await call
    return caught.value.code


@pytest.mark.asyncio
async def test_tdx_admits_a_log_that_replays_to_rtmr3(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers)
    document, value = tdx.log([ready(), placement()])
    admission = await tdx.verify(value, document)
    assert admission.entry == "chutes-cpu-tdx-test-m" and genuine_tdx
    document, value = tdx.log([ready(), placement(), key_release()])
    assert (await tdx.verify(value, document)).tee_type == "tdx"


@pytest.mark.asyncio
async def test_tdx_requires_the_log_no_silent_downgrade(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers)
    _document, value = tdx.log([ready(), placement()])
    # Without a log: neither the extended register nor the bare boot value admits.
    assert await _refused(tdx.verify(value, None)) == "event_log_missing"
    assert await _refused(tdx.verify(tdx.boot, None)) == "event_log_missing"
    # The boot value with an empty log: nothing ran, no agent-ready.
    empty, _ = tdx.log([])
    assert await _refused(tdx.verify(tdx.boot, empty)) == "agent_ready_missing"
    assert not genuine_tdx


@pytest.mark.asyncio
async def test_tdx_refuses_a_guest_login(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers)
    for events in (
        [ready(), guest_ops(), placement()],
        [ready(), placement(), guest_ops()],
        [guest_ops(), ready(), placement()],
    ):
        document, value = tdx.log(events)
        assert await _refused(tdx.verify(value, document)) == "guest_ops_seen"
    # A log that hides the login does not replay to the register that holds it.
    hidden, _ = tdx.log([ready(), placement()])
    _, holding = tdx.log([ready(), placement(), guest_ops()])
    assert await _refused(tdx.verify(holding, hidden)) == "event_log_mismatch"
    assert not genuine_tdx


@pytest.mark.asyncio
async def test_tdx_order_and_key_arrival(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers)
    cases = [
        ([placement(), ready()], "agent_ready_missing"),
        ([ready(), placement(config_id="cfg-0"), placement()], "placement_not_closed"),
        ([ready(), key_release(), placement()], "key_release_foreign"),
        ([ready(), placement(volumes=[]), key_release()], "key_release_foreign"),
        ([ready(), placement(), ready()], "placement_missing"),
        ([ready(SPKI), placement(), ready("cd" * 32)], "agent_key_mismatch"),
    ]
    for events, code in cases:
        document, value = tdx.log(events)
        assert await _refused(tdx.verify(value, document)) == code, code
    assert not genuine_tdx


@pytest.mark.parametrize(
    "changes,owner",
    [
        ({"config_id": "cfg-2"}, OWNER),
        ({"server_id": "srv-2"}, OWNER),
        ({"job_id": "job-2"}, OWNER),
        ({"enrollment_generation": 2}, OWNER),
        ({"placement_generation": 2}, OWNER),
        ({"image_digest": "sha256:" + "2" * 64}, OWNER),
        ({"storage_uuid": "vol-2"}, OWNER),
        ({}, "user-2"),
    ],
)
@pytest.mark.asyncio
async def test_tdx_the_open_placement_is_this_release(
    publisher, helpers, genuine_tdx, changes, owner
):
    tdx = Tdx(publisher, helpers)
    document, value = tdx.log([ready(), placement()])
    context = helpers.open_context("vol-1", b"\x09" * 32, spki=SPKI)
    context.update(changes)
    expected = events_mod.expectation(context, owner)
    assert await _refused(tdx.verify(value, document, expected=expected)) == (
        "placement_mismatch"
    )
    assert not genuine_tdx


@pytest.mark.asyncio
async def test_tdx_the_baseline_is_the_entrys(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers)
    document, value = tdx.log([ready(), placement()], baseline="22" * 48)
    assert await _refused(tdx.verify(value, document)) == "event_log_baseline"
    pcr15, value = log([ready(), placement()], "pcr15")
    assert await _refused(tdx.verify(value + "00" * 16, pcr15)) == "event_log_invalid"


@pytest.mark.asyncio
async def test_tdx_the_other_registers_stay_pinned(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers)
    document, value = tdx.log([ready(), placement()])
    other = helpers.measurements(7)
    for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2"):
        code = await _refused(tdx.verify(value, document, **{name: other[name]}))
        assert code == "measurement_not_listed", name
    assert not genuine_tdx


@pytest.mark.asyncio
async def test_tdx_an_entry_without_the_block_keeps_the_exact_compare(
    publisher, helpers, genuine_tdx
):
    tdx = Tdx(publisher, helpers, block=None)
    document, value = tdx.log([ready(), guest_ops()])
    # The log is not read: the pinned RTMR3 admits, an extended one does not.
    assert (await tdx.verify(tdx.boot, document)).entry == "chutes-cpu-tdx-test-m"
    assert (await tdx.verify(tdx.boot, None)).entry == "chutes-cpu-tdx-test-m"
    assert await _refused(tdx.verify(value, document)) == "measurement_not_listed"


@pytest.mark.asyncio
async def test_tdx_an_entry_with_another_block_admits_nothing(publisher, helpers, genuine_tdx):
    tdx = Tdx(publisher, helpers, block={"protocol": "chutes-runtime-events/v2"})
    document, value = tdx.log([ready(), placement()])
    assert await _refused(tdx.verify(value, document)) == "measurement_not_listed"
    assert await _refused(tdx.verify(tdx.boot, None)) == "measurement_not_listed"
    assert not genuine_tdx


@pytest.mark.parametrize("value", ["log", [], 1, True])
@pytest.mark.asyncio
async def test_a_log_that_is_not_an_object_is_invalid(publisher, helpers, genuine_tdx, value):
    tdx = Tdx(publisher, helpers)
    _document, extended = tdx.log([ready(), placement()])
    assert await _refused(tdx.verify(extended, value)) == "evidence_invalid"
    assert not genuine_tdx


# --- AMD SEV-SNP on Google Cloud: PCR15 ---------------------------------------------------------


@pytest.fixture
def genuine_snp(monkeypatch):
    """AMD's verdict, the manifest constraints and the vTPM quote pass; the vTPM quote's PCRs
    are ``pcrs``."""
    from chutes_attest import gcp_vtpm, snp_verify, verifier

    quoted = {"pcrs": {}}

    async def amd(parsed, model, timeout, cert_chain):
        return SimpleNamespace(valid=True, errors=[], revocation_status={})

    async def vtpm(ak_cert, quote_msg, quote_sig, pcrs, qualifying, **kwargs):
        return gcp_vtpm.GcpVtpmResult(pcrs=dict(quoted["pcrs"]), status="VALID")

    monkeypatch.setattr(verifier, "snp_report_names_model", lambda parsed, model: True)
    monkeypatch.setattr(snp_verify, "verify_snp_report", amd)
    monkeypatch.setattr(
        verifier, "verify_snp_manifest_constraints", lambda parsed, manifest, verification: []
    )
    monkeypatch.setattr(gcp_vtpm, "verify_vtpm_quote", vtpm)
    return quoted


def snp_manifest(block=BLOCK) -> dict:
    document = {
        "schema_version": 1,
        "image": "chutes-cpu-snp-test",
        "image_version": "1.0-test",
        "provider": "gcp",
        "tee_type": "sev-snp",
        "measurement_name": "chutes-cpu-snp-test-m",
        "snp": {
            "measurement": "AA" * 48,
            "policy": 196608,
            "processor_model": "Milan",
            "min_tcb": {"bootloader": 4, "microcode": 222, "snp": 29, "tee": 0},
            "expected_vmpl": 0,
            "id_key_digest": None,
            "vtpm_pcrs": {str(i): ("%02d" % i) * 32 for i in (4, 7, 8, 9)},
            "vtpm_security_flags": {"2": True, "3": False, "4": False, "5": False},
        },
    }
    if block is not None:
        document["runtime_events"] = copy.deepcopy(block)
    return document


async def snp_verify(
    publisher, helpers, document, pcr15, *, quoted, block=BLOCK, pcr4="04" * 32, **kw
):
    from test_policy import _IDENTITY, _VTPM, _snp_report

    pcrs = {str(i): ("%02d" % i) * 32 for i in (7, 8, 9)}
    pcrs["4"] = pcr4
    if pcr15 is not None:
        pcrs["15"] = pcr15.upper()
    quoted["pcrs"] = {index: value.upper() for index, value in pcrs.items()}
    evidence = {
        "tee_type": "sev-snp",
        "quote": _snp_report(SLOT, SPKI),
        "gcp_identity": _IDENTITY,
        "vtpm_quote": _VTPM,
    }
    if document is not None:
        evidence["runtime_events"] = document
    return await evidence_mod.verify(
        evidence,
        slot=SLOT,
        spki_sha256=SPKI,
        server_id="srv-1",
        entries=entries_of(publisher, helpers, [snp_manifest(block)]),
        container_projects=frozenset({_IDENTITY["project_number"]}),
        expected=kw.get("expected", expectation(helpers)),
    )


@pytest.mark.asyncio
async def test_snp_admits_a_log_that_replays_to_pcr15(publisher, helpers, genuine_snp):
    document, value = log([ready(), placement()], "pcr15")
    admission = await snp_verify(publisher, helpers, document, value, quoted=genuine_snp)
    assert admission.entry == "chutes-cpu-snp-test-m" and admission.tee_type == "sev-snp"


@pytest.mark.asyncio
async def test_snp_refusals(publisher, helpers, genuine_snp):
    document, value = log([ready(), placement()], "pcr15")

    async def code(document, pcr15, **kw):
        return await _refused(
            snp_verify(publisher, helpers, document, pcr15, quoted=genuine_snp, **kw)
        )

    assert await code(None, value) == "event_log_missing"
    # PCR15 not in the quote, or still zero: the log does not replay.
    assert await code(document, None) == "event_log_mismatch"
    assert await code(document, "00" * 32) == "event_log_mismatch"
    login, login_value = log([ready(), guest_ops(), placement()], "pcr15")
    assert await code(login, login_value) == "guest_ops_seen"
    assert await code(document, value, expected=expectation(helpers, job_id="job-2")) == (
        "placement_mismatch"
    )
    tdx_log, _ = log([ready(), placement()], "rtmr3", "11" * 48)
    assert await code(tdx_log, value) == "event_log_invalid"
    # PCR15 starts at zero: a log over another baseline is refused even where it replays.
    shifted, shifted_value = log([ready(), placement()], "pcr15", "22" * 32)
    assert await code(shifted, shifted_value) == "event_log_baseline"


@pytest.mark.asyncio
async def test_snp_an_entry_without_the_block_ignores_pcr15(publisher, helpers, genuine_snp):
    admission = await snp_verify(
        publisher, helpers, None, "ff" * 32, block=None, quoted=genuine_snp
    )
    assert admission.entry == "chutes-cpu-snp-test-m"


@pytest.mark.asyncio
async def test_snp_the_pinned_pcrs_decide_first(publisher, helpers, genuine_snp):
    document, value = log([ready(), placement()], "pcr15")
    call = snp_verify(publisher, helpers, document, value, quoted=genuine_snp, pcr4="05" * 32)
    assert await _refused(call) == "measurement_not_listed"


# --- the release ------------------------------------------------------------------------------


@pytest.fixture
def release_setup(keys, launch_key, publisher, helpers, approval_key, approval_store):
    tdx = Tdx(publisher, helpers)
    store = CatalogStore(helpers.catalog_config(publisher))
    store.offer(helpers.envelope(publisher, tdx.catalog_entries))
    service = ReleaseService(
        keys=keys,
        launch_key=launch_key.public_key(),
        catalog=store,
        container_projects=frozenset({"1"}),
        store=approval_store,
    )
    blob = crypto.wrap(keys, "vol-1", OWNER, helpers.approval_b64(approval_key))
    approval = helpers.signed_approval(approval_key, "vol-1", OWNER)
    service.approve({"blob": blob, "approval": approval})
    recipient = x25519.X25519PrivateKey.generate()
    context = helpers.open_context("vol-1", recipient.public_key().public_bytes_raw(), spki=SPKI)

    def body(events):
        from chutes_guest_common.custody_crypto import canonical_sha256
        from chutes_guest_common.report_data_tags import report_data_nonce

        document, value = tdx.log(events)
        slot = report_data_nonce("luks", "0" * 64, canonical_sha256(context))
        meas = dict(tdx.meas, rtmr3=value.upper())
        quote = helpers.synthetic_tdx_quote(meas, bytes.fromhex(slot + SPKI))
        return {
            "blob": blob,
            "nonce": "0" * 64,
            "context": context,
            "evidence": {
                "tee_type": "tdx",
                "quote": base64.b64encode(quote).decode(),
                "model_a_identity": "token",
                "runtime_events": document,
            },
            "release_claim": helpers.release_claim(launch_key, context, OWNER),
            "approval": approval,
        }

    return service, body, context, recipient, blob


@pytest.mark.asyncio
async def test_a_release_on_a_runtime_events_entry_is_sealed_to_the_guest(
    release_setup, keys, genuine_tdx
):
    from chutes_guest_common.custody_crypto import canonical_sha256

    service, body, context, recipient, blob = release_setup
    answer = await service.release(body([ready(), placement()]))
    assert answer["entry"] == "chutes-cpu-tdx-test-m"
    released = client.open_release(
        answer,
        recipient_private_key=recipient,
        vault_public_b64url=keys.public_b64url,
        context_sha256=canonical_sha256(context),
        volume_id="vol-1",
        image_digest=context["image_digest"],
        ssh_key_sha256=None,
    )
    assert released.volume_key == crypto.unwrap(keys, blob).volume_key


@pytest.mark.parametrize(
    "events,code",
    [
        ([ready(), placement(owner="user-2")], "placement_mismatch"),
        ([ready(), placement(job_id="job-2")], "placement_mismatch"),
        ([ready(), placement(container_manifest_digest="sha256:" + "3" * 64)],
         "placement_mismatch"),
        ([ready(), placement(volumes=[])], "placement_mismatch"),
        ([ready(), placement(), guest_ops()], "guest_ops_seen"),
        ([ready()], "placement_missing"),
    ],
)
@pytest.mark.asyncio
async def test_a_release_refuses_a_log_of_another_placement(
    release_setup, genuine_tdx, events, code
):
    service, body, *_ = release_setup
    with pytest.raises(Refused) as caught:
        await service.release(body(events))
    assert (caught.value.status, caught.value.code) == (409, code)
    assert not genuine_tdx
