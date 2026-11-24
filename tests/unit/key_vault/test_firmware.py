"""firmware_floor in the key service: the pinned regions, the in-memory index, admission and
substitution, and the evidence path's floor codes."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import re
from pathlib import Path

import pytest
from chutes_key_vault import evidence as evidence_mod
from chutes_key_vault import firmware
from chutes_key_vault import container_firmware as cf
from chutes_key_vault import firmware_builds as fw
from cryptography.hazmat.primitives.asymmetric import ed25519
from firmware_support import (  # noqa: E402 - the test directory is on sys.path
    NOW,
    SNP_FLOOR,
    TDX_FLOOR,
    Bucket,
    gce_pki,
    snp_blob,
    synthetic_tdvf,
    tdx_blob,
)

REPO = Path(__file__).resolve().parents[3]
PACKAGE = REPO / "src" / "chutes-key-vault" / "chutes_key_vault"
# sha256 of each region's text: a change to these rules updates its pin here.
REGION_SHA256 = {
    "builds": "d53531c10fbdd6d9e14deebe56dda019a6aa73c58202da4a12211779bb21a3a2",
    "build-of": "7f0b5c8115fa316029a1eb9dda868d1e58232f838ce4baf50b974d38620d7d0b",
    "binary-cfv": "4229cc4770a90e6d4589d5f4e936ec9f00f4379606a7f9da0104ec722f0fae79",
    "select-rtmr0": "51f8ecb6ad65b238b4acf6d3969c72b0b9f2f06cc8587bfc257446f3cd59bb5d",
    "constants": "5286f5f12e1da8af866b6629ba0465fb53dad9ed0f0c35af5dc95113fe0b4c6e",
    "floor": "667a2a054b6ae01b5b3543abd11e720020c894d5ccaaf1650256624b10925132",
    "gce-pcr0": "ed789b16459cbc9016d8b12d857ce6b427dbb8040e6648d42c2525f50755d6fe",
    "admission": "f4f61ebdc90cf102aa7e794ccbc0fbb964b6c7c07b36d6bedd416722cfccf6fb",
    "substitute": "647a4c3aa22e1b6676e5f2923f1cf7dfb3c18644f4e2e326fc95cb0b9329374f",
}
# chutes-attest's endorsement verifier (gce_endorsement from ``class GceEndorsementError`` to the
# end), pinned so a copy of chutes-attest that changes it is explicit.
ENDORSEMENT_VERIFIER_SHA256 = (
    "93040fc4aaf5fa57f20d12315f31915f889b568a67a0a54fa2c40e459491d425"
)
_MARKER = re.compile(
    r"# >>> region (?P<name>[a-z0-9-]+)\n(?P<body>.*?)# <<< region (?P=name)\n",
    re.S,
)
BASE = {
    "profile_id": "tdx-c3-standard-4",
    "profile_sha256": "ab" * 32,
    "before_cfv": "11" * 48,
    "after_cfv": ["12" * 48, "13" * 48],
}
ACPI3 = dict(BASE, profile_id="tdx-c3-standard-4-acpi3", before_cfv="21" * 48)


def _regions():
    found = {}
    for name in ("firmware_builds.py", "container_firmware.py"):
        for match in _MARKER.finditer((PACKAGE / name).read_text()):
            found[match["name"]] = match
    return found


def test_the_regions_are_pinned():
    found = _regions()
    assert set(found) == set(REGION_SHA256)
    for name, match in found.items():
        digest = hashlib.sha256(match["body"].encode()).hexdigest()
        assert digest == REGION_SHA256[name], name


def test_chutes_attests_endorsement_verifier_is_the_pinned_text():
    text = (REPO / "src/chutes-attest/chutes_attest/gce_endorsement.py").read_text()
    region = text[text.index("class GceEndorsementError") :].rstrip() + "\n"
    assert hashlib.sha256(region.encode()).hexdigest() == ENDORSEMENT_VERIFIER_SHA256


# --- manifests ---------------------------------------------------------------------------------


def snp_document(*, vcpus=4, floor_changes=None, pcrs=None) -> dict:
    floor = {
        "schema": cf.FLOOR_SCHEMA,
        "min_cl_spec": SNP_FLOOR,
        "min_svn": 2,
        "denied_builds": [],
        "reference_uefi_sha384": "a315a017" + "0" * 88,
        "vcpus": vcpus,
    }
    floor.update(floor_changes or {})
    return {
        "schema_version": 1,
        "image": f"chutes-cpu-snp-cpu-gcp-snp-milan-1.14.0+vms7-{vcpus}vcpu",
        "image_version": "1.14.0+vms7-snp",
        "provider": "gcp",
        "tee_type": "sev-snp",
        "measurement_name": f"cpu-gcp-snp-milan-1.14.0+vms7-{vcpus}vcpu",
        "snp": {
            "measurement": "AA" * 48,
            "policy": 196608,
            "processor_model": "Milan",
            "min_tcb": {"bootloader": 4, "microcode": 222, "snp": 29, "tee": 0},
            "expected_vmpl": 0,
            "id_key_digest": None,
            "vtpm_pcrs": dict(pcrs or {"4": "04" * 32, "7": "07" * 32}),
            "vtpm_security_flags": {"2": True, "3": False, "4": False, "5": False},
        },
        cf.FLOOR_KEY: floor,
    }


def tdx_document(meas: dict, *, floor_changes=None) -> dict:
    floor = {
        "schema": cf.FLOOR_SCHEMA,
        "min_cl_spec": TDX_FLOOR,
        "min_svn": 2,
        "denied_builds": [],
        "reference_uefi_sha384": "624ac419" + "0" * 88,
        "rtmr0_template": BASE,
        "rtmr0_alternatives": [ACPI3],
    }
    floor.update(floor_changes or {})
    return {
        "schema_version": 1,
        "image": "chutes-cpu-tdx-test",
        "image_version": "1.0-test",
        "provider": "gcp",
        "tee_type": "tdx",
        "measurement_name": "chutes-cpu-tdx-test-m",
        "measurements": {
            "mrtd": "F2" * 48,
            "rtmr0": "E9" * 48,
            "rtmr1": meas["rtmr1"],
            "rtmr2": meas["rtmr2"],
            "rtmr3": meas["rtmr3"],
            "td_identity": {"mr_owner_binding": "model-a-identity"},
        },
        "gcp_tdx": {"identity_key_ids": ["a" * 64]},
        cf.FLOOR_KEY: floor,
    }


@pytest.fixture
def bucket():
    return Bucket()


@pytest.fixture
def index(bucket):
    clock = {"t": 1_000_000.0}
    made = firmware.FirmwareIndex(
        fetch=bucket, clock=lambda: clock["t"], trusted_root_der=gce_pki()["root_der"]
    )
    made.clock = clock
    return made


def _admit(document, index, value, observed_rtmr0=None, tee=None):
    return firmware.effective_document(
        document,
        tee=tee or document["tee_type"],
        value=value,
        observed_rtmr0=observed_rtmr0,
        index=index,
        now=NOW,
    )


# --- SEV-SNP -------------------------------------------------------------------------------------


def test_snp_admission_substitutes_the_measurement_and_pcr0(bucket, index):
    value = "aa" * 48
    blob, uefi = snp_blob({4: value, 8: "bb" * 48})
    bucket.snp(value, blob)
    document = snp_document()
    effective = _admit(document, index, value.upper())
    assert effective["snp"]["measurement"] == value.upper()
    assert effective["snp"]["vtpm_pcrs"]["0"] == cf.gce_pcr0(2, "sev-snp")
    changed = copy.deepcopy(effective)
    changed["snp"]["measurement"] = document["snp"]["measurement"]
    del changed["snp"]["vtpm_pcrs"]["0"]
    assert changed == document  # nothing else changed
    assert document["snp"]["measurement"] == "AA" * 48  # the signed copy is untouched


def test_snp_refusal_codes(bucket, index):
    value = "aa" * 48
    blob, uefi = snp_blob({4: value, 8: "bb" * 48})
    bucket.snp(value, blob)
    bucket.snp("bb" * 48, blob)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(snp_document(), index, "bb" * 48)
    assert caught.value.code == "firmware_vcpu_mismatch"
    denied = snp_document(floor_changes={"denied_builds": [uefi]})
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(denied, index, value)
    assert caught.value.code == "firmware_denied"
    old, _ = snp_blob({4: "cc" * 48}, cl_spec=919307640, when=NOW)
    bucket.snp("cc" * 48, old)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(snp_document(), index, "cc" * 48)
    assert caught.value.code == "firmware_below_floor"
    raised = snp_document(floor_changes={"min_cl_spec": 972529507})
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(raised, index, value)
    assert caught.value.code == "firmware_below_floor"
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(snp_document(), index, "dd" * 48)  # Google publishes nothing
    assert caught.value.code == "firmware_unendorsed"


def test_a_signed_pcr0_is_never_overwritten(bucket, index):
    value = "aa" * 48
    bucket.snp(value, snp_blob({4: value})[0])
    document = snp_document(pcrs={"0": "00" * 32, "4": "04" * 32})
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(document, index, value)
    assert caught.value.code == "firmware_pcr0_pinned"


def test_an_endorsement_not_under_the_pinned_root_is_unendorsed(bucket):
    value = "aa" * 48
    bucket.snp(value, snp_blob({4: value})[0])
    embedded = firmware.FirmwareIndex(fetch=bucket)  # Google's real root
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(snp_document(), embedded, value)
    assert caught.value.code == "firmware_unendorsed"


def test_googles_real_june_build_under_the_embedded_root(bucket):
    """Google's own endorsement of build a315a017 (2-vCPU MEASUREMENT 0e017d2f…), checked under
    the embedded GCE root: admitted at its changelist, refused under a higher changelist floor.
    """
    value = "0e017d2fba7c4964575fdd8c770061abf07f0753148d030f94e969a2d1fa5a5747ba0ced9174f2d44b5f6663fa2de00f"
    bucket.snp(value, (REPO / "tests/assets/gce" / f"{value}.binarypb").read_bytes())
    index = firmware.FirmwareIndex(fetch=bucket)
    effective = _admit(snp_document(vcpus=2), index, value.upper())
    assert effective["snp"]["measurement"] == value.upper()
    site = snp_document(vcpus=2, floor_changes={"min_cl_spec": 972529506})
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(site, index, value)
    assert caught.value.code == "firmware_below_floor"
    assert len(bucket.calls) == 1  # the second lookup came from the cache


# --- TDX -----------------------------------------------------------------------------------------


def _tdx_build(bucket, mrtd, fill=b"\xc4", **kwargs):
    binary = synthetic_tdvf(fill * 0x2000)
    blob, uefi = tdx_blob([(0, False, mrtd)], binary=binary, **kwargs)
    bucket.tdx(mrtd, blob, binary)
    return hashlib.sha384(fill * 0x2000).hexdigest(), uefi


def test_tdx_admission_uses_ram_independent_mrtds_and_the_binarys_cfv(bucket, index):
    mrtd = "85" * 48
    cfv, uefi = _tdx_build(bucket, mrtd)
    meas = {"rtmr1": "01" * 48, "rtmr2": "02" * 48, "rtmr3": "03" * 48}
    observed = fw.evaluate_rtmr0_template(ACPI3, cfv)
    effective = _admit(tdx_document(meas), index, mrtd.upper(), observed)
    assert effective["measurements"]["mrtd"] == mrtd.upper()
    assert effective["measurements"]["rtmr0"] == fw.evaluate_rtmr0_template(BASE, cfv)
    assert effective["measurements"]["rtmr0_alternatives"] == [observed]
    ram = "86" * 48
    binary = synthetic_tdvf(b"\xc5" * 0x2000)
    blob, _ = tdx_blob([(16, False, ram)], binary=binary)
    bucket.tdx(ram, blob, binary)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(tdx_document(meas), index, ram)
    assert caught.value.code == "firmware_unendorsed"
    below = "87" * 48
    _tdx_build(bucket, below, b"\xc6", cl_spec=SNP_FLOOR)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(tdx_document(meas), index, below)
    assert caught.value.code == "firmware_below_floor"


def test_tdx_without_googles_binary_is_unendorsed(bucket, index):
    mrtd = "88" * 48
    _cfv, uefi = _tdx_build(bucket, mrtd, b"\xc7")
    del bucket.objects[fw.gce_firmware_binary_object_name(uefi)]
    meas = {"rtmr1": "01" * 48, "rtmr2": "02" * 48, "rtmr3": "03" * 48}
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(tdx_document(meas), index, mrtd)
    assert caught.value.code == "firmware_unendorsed"
    # a binary that is not the endorsed build is no better
    bucket.objects[fw.gce_firmware_binary_object_name(uefi)] = synthetic_tdvf(
        b"\xc8" * 0x2000
    )
    index.clock["t"] += firmware.MISS_SECONDS + 1
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        _admit(tdx_document(meas), index, mrtd)
    assert caught.value.code == "firmware_unendorsed"


def test_no_floor_is_the_literal_document(index):
    document = {"tee_type": "tdx", "provider": "gcp"}
    assert _admit(document, index, "00" * 48) is document


def test_misses_are_cached_for_ten_minutes_and_outages_are_not(bucket, index):
    value = "aa" * 48
    with pytest.raises(cf.ContainerFirmwareRefusal):
        _admit(snp_document(), index, value)
    bucket.snp(value, snp_blob({4: value})[0])
    with pytest.raises(cf.ContainerFirmwareRefusal):
        _admit(snp_document(), index, value)  # still the cached miss
    assert len(bucket.calls) == 1
    index.clock["t"] += firmware.MISS_SECONDS + 1
    assert _admit(snp_document(), index, value)["snp"]["measurement"] == value.upper()
    bucket.down = True
    with pytest.raises(firmware.FirmwareUnavailable):
        _admit(snp_document(), index, "ee" * 48)
    assert _admit(snp_document(), index, value)  # cached build, no fetch


def test_an_expired_signer_is_fetched_again(bucket, index):
    value = "aa" * 48
    bucket.snp(value, snp_blob({4: value})[0])
    _admit(snp_document(), index, value)
    later = dt.datetime(2032, 1, 1, tzinfo=dt.timezone.utc)
    with pytest.raises(cf.ContainerFirmwareRefusal) as caught:
        firmware.effective_document(
            snp_document(),
            tee="sev-snp",
            value=value,
            observed_rtmr0=None,
            index=index,
            now=later,
        )
    assert caught.value.code == "firmware_unendorsed"  # the signer has expired
    assert len(bucket.calls) == 2


def test_the_cache_is_bounded(bucket, index):
    for number in range(firmware.CACHE_VALUES + 5):
        value = f"{number:096x}"
        bucket.snp(value, snp_blob({4: value})[0])
        _admit(snp_document(), index, value)
    assert len(index._builds) == firmware.CACHE_VALUES


def test_fetch_url_maps_statuses(monkeypatch):
    import urllib.error

    class Opener:
        def __init__(self, exc=None, data=b"x"):
            self.exc, self.data = exc, data

        def open(self, request, timeout):
            if self.exc:
                raise self.exc
            outer = self

            class Response:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def read(self, n):
                    return outer.data[:n]

            return Response()

    def use(opener):
        monkeypatch.setattr(firmware.urllib.request, "build_opener", lambda *a: opener)

    use(Opener(urllib.error.HTTPError("u", 404, "nf", {}, None)))
    assert firmware.fetch_url("https://x/y", 10) is None
    use(Opener(urllib.error.HTTPError("u", 500, "e", {}, None)))
    with pytest.raises(firmware.FirmwareUnavailable):
        firmware.fetch_url("https://x/y", 10)
    use(Opener(urllib.error.URLError("dns")))
    with pytest.raises(firmware.FirmwareUnavailable):
        firmware.fetch_url("https://x/y", 10)
    use(Opener(data=b"0123456789ABC"))
    with pytest.raises(firmware.FirmwareUnavailable):
        firmware.fetch_url("https://x/y", 10)
    use(Opener(data=b"ok"))
    assert firmware.fetch_url("https://x/y", 10) == b"ok"


# --- the evidence path ---------------------------------------------------------------------------


def _store_with(store, publisher, helpers, documents):
    from chutes_key_vault.catalog import CatalogStore

    store = CatalogStore(helpers.catalog_config(publisher))
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    store.offer(
        helpers.envelope(
            publisher, [helpers.catalog_entry(d, manifest_key) for d in documents]
        )
    )
    return store.current()[1]


@pytest.mark.asyncio
async def test_tdx_floor_entry_admits_the_endorsed_firmware_then_intel_decides(
    store, publisher, helpers, bucket, index, monkeypatch
):
    from chutes_attest import tdx_verify

    mrtd = "85" * 48
    cfv, _ = _tdx_build(bucket, mrtd)
    meas = helpers.measurements(1)
    meas["mrtd"] = mrtd.upper()
    meas["rtmr0"] = fw.evaluate_rtmr0_template(BASE, cfv)
    entries = _store_with(store, publisher, helpers, [tdx_document(meas)])
    slot, spki = "aa" * 32, "bb" * 32
    quote = helpers.synthetic_tdx_quote(meas, bytes.fromhex(slot + spki))
    reached = []

    async def intel(raw, now=None):
        reached.append(raw)
        raise tdx_verify.TdxQuoteRejected("synthetic quote")

    monkeypatch.setattr(tdx_verify, "verify_tdx_quote_bytes", intel)
    evidence = {"tee_type": "tdx", "quote": base64.b64encode(quote).decode()}
    arguments = dict(
        slot=slot,
        spki_sha256=spki,
        server_id="srv-1",
        entries=entries,
        container_projects=frozenset({"1"}),
        now=int(NOW.timestamp()),
        firmware=index,
    )
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(evidence, **arguments)
    assert caught.value.code == "evidence_invalid" and reached  # admitted, then Intel
    # The same entry without an index cannot admit: never a literal pass of a floor entry.
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(evidence, **dict(arguments, firmware=None))
    assert caught.value.code == "measurement_not_listed"
    # A raised floor answers with the floor's code, before Intel.
    reached.clear()
    raised = tdx_document(meas, floor_changes={"min_cl_spec": 999999999})
    entries = _store_with(store, publisher, helpers, [raised])
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(evidence, **dict(arguments, entries=entries))
    assert caught.value.code == "firmware_below_floor" and not reached
    # Google unreachable for an unknown value: retryable.
    bucket.down = True
    other = dict(meas, mrtd="99" * 48)
    quote = helpers.synthetic_tdx_quote(other, bytes.fromhex(slot + spki))
    with pytest.raises(evidence_mod.EvidenceUnavailable):
        await evidence_mod.verify(
            {"tee_type": "tdx", "quote": base64.b64encode(quote).decode()},
            **dict(arguments, entries=entries),
        )


@pytest.mark.asyncio
async def test_tdx_floor_entry_with_another_rtmr0_is_not_listed(
    store, publisher, helpers, bucket, index
):
    mrtd = "85" * 48
    _tdx_build(bucket, mrtd)
    meas = helpers.measurements(1)
    meas["mrtd"] = mrtd.upper()  # RTMR0 is not the template's value at the CFV
    entries = _store_with(store, publisher, helpers, [tdx_document(meas)])
    slot, spki = "aa" * 32, "bb" * 32
    quote = helpers.synthetic_tdx_quote(meas, bytes.fromhex(slot + spki))
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(
            {"tee_type": "tdx", "quote": base64.b64encode(quote).decode()},
            slot=slot,
            spki_sha256=spki,
            server_id="srv-1",
            entries=entries,
            container_projects=frozenset({"1"}),
            now=int(NOW.timestamp()),
            firmware=index,
        )
    assert caught.value.code == "measurement_not_listed"


@pytest.mark.asyncio
async def test_snp_floor_codes_reach_the_answer(
    store, publisher, helpers, bucket, index
):
    from test_policy import _IDENTITY, _VTPM, _snp_report

    entries = _store_with(
        store, publisher, helpers, [snp_document(vcpus=4), snp_document(vcpus=8)]
    )
    report = _snp_report("aa" * 32, "bb" * 32)  # MEASUREMENT 00…: Google lists nothing
    evidence = {
        "tee_type": "sev-snp",
        "quote": report,
        "gcp_identity": _IDENTITY,
        "vtpm_quote": _VTPM,
    }
    arguments = dict(
        slot="aa" * 32,
        spki_sha256="bb" * 32,
        server_id="s",
        entries=entries,
        container_projects=frozenset({"185239551393"}),
        now=int(NOW.timestamp()),
        firmware=index,
    )
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(evidence, **arguments)
    assert caught.value.code == "firmware_unendorsed"
    zero = "00" * 48
    bucket.snp(zero, snp_blob({2: zero})[0])
    index.clock["t"] += firmware.MISS_SECONDS + 1
    with pytest.raises(evidence_mod.EvidenceRefused) as caught:
        await evidence_mod.verify(evidence, **arguments)
    assert caught.value.code == "firmware_vcpu_mismatch"
