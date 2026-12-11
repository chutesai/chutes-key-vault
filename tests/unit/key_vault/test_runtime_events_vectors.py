"""The shared runtime-events vectors (tests/fixtures/runtime_events_vectors.json) match the
generator's output, the protocol module is the shared copy, and the key service's verifier
decides every case as recorded.

The guest, chutes-attest (``chutes_attest/runtime_events.py``) and the Chutes validator carry the
same protocol module byte for byte and decide a log with the same steps, so every verifier can test
against this file.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from chutes_guest_common import runtime_events as rt
from chutes_key_vault import runtime_events_policy as events_mod

REPO = Path(__file__).resolve().parents[3]
VECTORS = REPO / "tests" / "fixtures" / "runtime_events_vectors.json"
MODULE = REPO / "src" / "chutes-guest-common" / "chutes_guest_common" / "runtime_events.py"
# sha256 of chutes-runtime-events/v1's module, the same bytes in the guest, chutes-attest 0.9.0
# and the validator: a change to the protocol changes this pin in every copy.
MODULE_SHA256 = "102d15966118f60083705fe26a4ecb12a4f62c7603f011776e8638276262563a"
DOCUMENT = json.loads(VECTORS.read_text())


def _generator():
    spec = importlib.util.spec_from_file_location(
        "generate_runtime_events_vectors",
        REPO / "tests" / "fixtures" / "generate_runtime_events_vectors.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_file_is_the_generators_output():
    assert VECTORS.read_bytes() == _generator().render()


def test_the_protocol_module_is_the_shared_copy():
    assert hashlib.sha256(MODULE.read_bytes()).hexdigest() == MODULE_SHA256
    assert DOCUMENT["protocol"] == rt.PROTOCOL == events_mod.BLOCK["protocol"]


def test_event_bodies_and_digests():
    assert DOCUMENT["events"]
    for item in DOCUMENT["events"].values():
        raw = rt.canonical(item["body"])
        assert raw.decode("ascii") == item["canonical"]
        assert base64.b64encode(raw).decode("ascii") == item["body_b64"]
        rt.validate_body(item["label"], item["body"])
        assert rt.event_digest(item["label"], raw, "sha384").hex() == item["sha384"]
        assert rt.event_digest(item["label"], raw, "sha256").hex() == item["sha256"]


def test_the_cases_cover_every_verdict():
    codes = {case["result"]["code"] for case in DOCUMENT["cases"]}
    assert codes == {
        None,
        "event_log_invalid",
        "event_log_baseline",
        "event_log_mismatch",
        "guest_ops_seen",
        "agent_ready_missing",
        "agent_key_mismatch",
        "placement_not_closed",
        "key_release_foreign",
        "teardown_unmatched",
        "placement_missing",
        "placement_mismatch",
    }
    assert {case["register"] for case in DOCUMENT["cases"]} == {"rtmr3", "pcr15"}


@pytest.mark.parametrize("case", DOCUMENT["cases"], ids=[c["name"] for c in DOCUMENT["cases"]])
def test_the_key_service_decides_each_case_as_recorded(case):
    result = case["result"]
    expected = events_mod.Expected(
        placement=case["expected"]["placement"], volume_id=case["expected"]["volume_id"]
    )
    try:
        state = events_mod.verify(
            case["log"],
            register=case["register"],
            baseline=case["baseline"],
            quoted=case["quoted"],
            agent_spki_sha256=case["agent_spki_sha256"],
            expected=expected,
        )
    except rt.RuntimeEventsRefused as refused:
        assert refused.code == result["code"]
    else:
        assert result["code"] is None
        assert state.current["config_id"] == result["placement"]
    if result["events"] is not None:
        events = rt.parse_log(case["log"], register=case["register"], baseline=case["baseline"])
        assert len(events) == result["events"]
        assert rt.register_value(events, case["register"], case["baseline"]) == (
            result["register_value"]
        )
