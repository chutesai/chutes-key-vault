"""Write tests/fixtures/runtime_events_vectors.json.

The shared vectors of chutes-runtime-events/v1 (``chutes_guest_common.runtime_events``): each
event's canonical body and its SHA-384 (RTMR3) and SHA-256 (PCR15) digests, and logs with the
verdict every verifier must reach for them. A case is decided by the protocol's steps in order:

  events = parse_log(log, register, baseline)      # shape, the verifier's baseline, digests
  require_replay(events, register, baseline, quoted)
  state = evaluate(events, agent_spki_sha256=...)  # guest-ops, order, key releases, teardowns
  check_placement(state, expected["placement"], volume_id=expected["volume_id"])

``result.code`` is the ``RuntimeEventsRefused`` code of the first step that refuses, or null when
all pass (then ``result.placement`` is the open placement's ``config_id``). Each case declares its
code here; the generator refuses to write a file whose computed verdicts differ.
``tests/unit/key_vault/test_runtime_events_vectors.py`` holds the file to this generator and to the
key service's verifier, so other implementations of the protocol can test against the same file.

  python tests/fixtures/generate_runtime_events_vectors.py [--check]
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_PATH = str(REPO / "src" / "chutes-guest-common")
if _PATH not in sys.path:
    sys.path.insert(0, _PATH)

from chutes_guest_common import runtime_events as rt  # noqa: E402

OUT = Path(__file__).with_name("runtime_events_vectors.json")
SCHEMA = "chutes-runtime-events-vectors/v1"
BOOT_ID = "0b6d3c1e-5f2a-4c8e-9a71-2d4f6b8e0c13"
SERVER_ID = "5e7a9c1b-3d2f-4a6e-8b0c-1f3e5a7c9d24"
OWNER_ID = "b8e4d1c2-7a3f-4e5b-9d6c-0f1a2b3c4d5e"
VOLUME_ID = "3f0c9a52-6d1e-4b7a-9c2f-8e5d1a7b4c60"
OTHER_VOLUME_ID = "9a1c3e5f-7b2d-4f6a-8c0e-2b4d6f8a0c35"
CONFIG_ID = "c4f2a8e6-1b3d-4e5f-a7c9-0d2e4f6a8b17"
EARLIER_CONFIG_ID = "e1a3c5f7-9b2d-4c6e-8f0a-3b5d7f9a1c28"
JOB_ID = "f7d9b1a3-5c2e-4a8f-9e0b-4c6d8f0a2e39"
AGENT_SPKI = hashlib.sha256(b"vector agent key").hexdigest()
OTHER_SPKI = hashlib.sha256(b"vector other agent key").hexdigest()
IMAGE = "sha256:" + hashlib.sha256(b"vector image a").hexdigest()
CODE = hashlib.sha256(b"vector code").hexdigest()
BASELINES = {
    "rtmr3": hashlib.sha384(b"vector boot rtmr3").hexdigest(),
    "pcr15": rt.default_baseline("pcr15"),
}


def _ready(spki=AGENT_SPKI) -> tuple:
    body = {"boot_id": BOOT_ID, "server_id": SERVER_ID, "agent_spki_sha256": spki}
    return (rt.AGENT_READY, body)


def _placement(config_id=CONFIG_ID, generation=4) -> tuple:
    return (
        rt.PLACEMENT,
        {
            "config_id": config_id,
            "server_id": SERVER_ID,
            "owner": OWNER_ID,
            "job_id": JOB_ID,
            "chute_id": "a2c4e6f8-0b1d-4f3a-9c5e-7d9f1b3a5c46",
            "container_repository": "vector/image",
            "container_manifest_digest": IMAGE,
            "code_sha256": CODE,
            "launch_token_sha256": hashlib.sha256(config_id.encode()).hexdigest(),
            "enrollment_generation": 2,
            "placement_generation": generation,
            "storage_mode": "member_volume",
            "isolation": {
                "isolated_netuid": None,
                "container_root": False,
                "endpoint_callers_sha256": None,
                "ssh_enabled": True,
            },
            "image_key": None,
            "volumes": [{"kind": "member", "id": VOLUME_ID, "custody": "chutes_vault"}],
        },
    )


def _key_release(kind="volume-key", volume_id=VOLUME_ID, config_id=CONFIG_ID) -> tuple:
    return (
        rt.KEY_RELEASE,
        {"config_id": config_id, "kind": kind, "volume_id": volume_id, "path": "key-vault"},
    )


def _teardown(config_id=CONFIG_ID, generation=4, reason="stop") -> tuple:
    return (
        rt.TEARDOWN,
        {"config_id": config_id, "placement_generation": generation, "reason": reason},
    )


def _guest_ops() -> tuple:
    return (
        rt.GUEST_OPS,
        {
            "boot_id": BOOT_ID,
            "server_id": SERVER_ID,
            "enrollment_generation": 2,
            "jti_sha256": hashlib.sha256(b"vector guest-ops token").hexdigest(),
            "ssh_key_sha256": hashlib.sha256(b"vector operator ssh key").hexdigest(),
            "secrets": False,
        },
    )


EVENTS = {
    "agent-ready": _ready(),
    "agent-ready-other-key": _ready(OTHER_SPKI),
    "guest-ops": _guest_ops(),
    "placement": _placement(),
    "placement-earlier": _placement(EARLIER_CONFIG_ID, 3),
    "key-release-volume": _key_release(),
    "key-release-image": _key_release("image-key", None),
    "key-release-other-volume": _key_release(volume_id=OTHER_VOLUME_ID),
    "teardown-earlier-stop": _teardown(EARLIER_CONFIG_ID, 3),
    "teardown-earlier-restart": _teardown(EARLIER_CONFIG_ID, 3, "restart"),
    "teardown-stop": _teardown(),
    "teardown-other-generation": _teardown(generation=5),
}

EXPECTED = {
    "placement": {
        "config_id": CONFIG_ID,
        "server_id": SERVER_ID,
        "job_id": JOB_ID,
        "enrollment_generation": 2,
        "placement_generation": 4,
        "owner": OWNER_ID,
        "container_manifest_digest": IMAGE,
    },
    "volume_id": VOLUME_ID,
}


def _entries(names, register):
    algorithm = rt.REGISTERS[register][0]
    out = []
    for name in names:
        label, body = EVENTS[name]
        raw = rt.canonical(body)
        out.append((label, raw, rt.event_digest(label, raw, algorithm)))
    return out


def _log(names, register="rtmr3", baseline=None):
    baseline = BASELINES[register] if baseline is None else baseline
    entries = _entries(names, register)
    algorithm = rt.REGISTERS[register][0]
    value = rt.replay(bytes.fromhex(baseline), (d for _l, _r, d in entries), algorithm).hex()
    return rt.build_document(register, baseline, entries), value


def _flip(value: str) -> str:
    raw = bytearray(bytes.fromhex(value))
    raw[-1] ^= 1
    return raw.hex()


def _case(name, why, code, names, *, register="rtmr3", quoted_names=None, mutate=None,
          quoted=None, log_baseline=None, expected=None, agent=AGENT_SPKI, log_register=None):
    document, value = _log(names, log_register or register, log_baseline)
    if quoted_names is not None:
        _, value = _log(quoted_names, register)
    if quoted is not None:
        value = quoted(value)
    if mutate is not None:
        mutate(document)
    return {
        "name": name,
        "why": why,
        "register": register,
        "baseline": BASELINES[register],
        "quoted": value,
        "agent_spki_sha256": agent,
        "log": document,
        "expected": expected if expected is not None else copy.deepcopy(EXPECTED),
        "declared": code,
    }


def _expected(**changes):
    expected = copy.deepcopy(EXPECTED)
    volume = changes.pop("volume_id", VOLUME_ID)
    expected["placement"].update(changes)
    expected["volume_id"] = volume
    return expected


def _rewrite_body(document):
    body = dict(EVENTS["agent-ready"][1], boot_id="another-boot")
    document["events"][1]["body_b64"] = base64.b64encode(rt.canonical(body)).decode()
    document["events"][1]["label"] = rt.AGENT_READY


def _swap(document):
    events = document["events"]
    events[1], events[2] = events[2], events[1]


def _non_canonical(document):
    document["events"][0]["body_b64"] = base64.b64encode(
        json.dumps(EVENTS["agent-ready"][1], sort_keys=False, indent=1).encode()
    ).decode()


CASES = [
    # Logs that pass: the open placement is the one expected.
    _case("open-placement", "agent-ready, then the expected placement", None,
          ["agent-ready", "placement"]),
    _case("open-placement-with-its-key", "the placement's volume key arrived earlier", None,
          ["agent-ready", "placement", "key-release-volume"]),
    _case("after-a-closed-placement", "an earlier placement was torn down first", None,
          ["agent-ready", "placement-earlier", "teardown-earlier-stop", "placement"]),
    _case("after-a-restart", "a restart interrupted the earlier placement; the restarted agent "
          "retired it", None,
          ["agent-ready", "placement-earlier", "agent-ready", "teardown-earlier-restart",
           "placement"]),
    _case("pcr15-open-placement", "the same log on Google Cloud SEV-SNP's PCR15, over zero",
          None, ["agent-ready", "placement"], register="pcr15"),
    # An operator guest login anywhere in the boot.
    _case("guest-ops-idle", "a guest login on an idle guest", "guest_ops_seen",
          ["agent-ready", "guest-ops"]),
    _case("guest-ops-before-placement", "a guest login, then a placement", "guest_ops_seen",
          ["agent-ready", "guest-ops", "placement"]),
    _case("guest-ops-after-placement", "a guest login during the placement", "guest_ops_seen",
          ["agent-ready", "placement", "guest-ops"]),
    _case("guest-ops-after-teardown", "a guest login between two placements", "guest_ops_seen",
          ["agent-ready", "placement-earlier", "teardown-earlier-stop", "guest-ops",
           "placement"]),
    _case("guest-ops-first", "a guest login before the agent's first start: checked before "
          "the order", "guest_ops_seen", ["guest-ops", "agent-ready", "placement"]),
    _case("pcr15-guest-ops", "a guest login on Google Cloud SEV-SNP", "guest_ops_seen",
          ["agent-ready", "guest-ops", "placement"], register="pcr15"),
    # A log that is not the register's.
    _case("replay-mismatch", "the quoted register differs in one bit", "event_log_mismatch",
          ["agent-ready", "placement"], quoted=_flip),
    _case("truncated", "the guest login after the placement is cut from the log",
          "event_log_mismatch", ["agent-ready", "placement"],
          quoted_names=["agent-ready", "placement", "guest-ops"]),
    _case("omitted", "the guest login before the placement is left out of the log",
          "event_log_mismatch", ["agent-ready", "placement"],
          quoted_names=["agent-ready", "guest-ops", "placement"]),
    _case("reordered", "two events swapped", "event_log_mismatch",
          ["agent-ready", "placement", "key-release-volume"], mutate=_swap),
    _case("pcr15-zero", "a PCR15 still at zero against a log of events", "event_log_mismatch",
          ["agent-ready", "placement"], register="pcr15", quoted=lambda _v: "00" * 32),
    _case("rewritten-body", "the guest login's body replaced by another agent-ready",
          "event_log_invalid", ["agent-ready", "guest-ops", "placement"],
          mutate=_rewrite_body),
    _case("log-baseline", "the log states its own baseline", "event_log_baseline",
          ["agent-ready", "placement"], log_baseline=hashlib.sha384(b"other").hexdigest()),
    _case("other-register", "a PCR15 log presented for RTMR3", "event_log_invalid",
          ["agent-ready", "placement"], log_register="pcr15"),
    _case("non-canonical-body", "a body that is not canonical JSON", "event_log_invalid",
          ["agent-ready", "placement"], mutate=_non_canonical),
    _case("unknown-label", "a label outside the protocol", "event_log_invalid",
          ["agent-ready", "placement"],
          mutate=lambda d: d["events"][0].update(label="chutes-owner-vm/v1/ownership-event")),
    _case("upper-case-digest", "a digest in upper case", "event_log_invalid",
          ["agent-ready", "placement"],
          mutate=lambda d: d["events"][0].update(digest=d["events"][0]["digest"].upper())),
    _case("extra-key", "a log with a key outside its shape", "event_log_invalid",
          ["agent-ready", "placement"], mutate=lambda d: d.update(note="x")),
    # The order.
    _case("empty", "the register at its boot value and no event", "agent_ready_missing", []),
    _case("placement-first", "a placement before agent-ready", "agent_ready_missing",
          ["placement", "agent-ready"]),
    _case("agent-key", "agent-ready names another agent key than the evidence's",
          "agent_key_mismatch", ["agent-ready-other-key", "placement"]),
    _case("last-agent-key", "the last agent-ready names another agent key",
          "agent_key_mismatch",
          ["agent-ready", "placement-earlier", "teardown-earlier-stop",
           "agent-ready-other-key", "placement"]),
    _case("placement-not-closed", "a placement while another is open", "placement_not_closed",
          ["agent-ready", "placement-earlier", "placement"]),
    _case("placement-while-interrupted", "a placement while a restart's interrupted placement "
          "is not torn down", "placement_not_closed",
          ["agent-ready", "placement-earlier", "agent-ready", "placement"]),
    _case("key-release-idle", "a key release with no open placement", "key_release_foreign",
          ["agent-ready", "key-release-volume"]),
    _case("key-release-other-volume", "a key release for a volume the placement does not "
          "declare", "key_release_foreign",
          ["agent-ready", "placement", "key-release-other-volume"]),
    _case("key-release-image-key", "an image key release for a placement with no image key",
          "key_release_foreign", ["agent-ready", "placement", "key-release-image"]),
    _case("key-release-interrupted", "a key release after a restart interrupted the placement",
          "key_release_foreign", ["agent-ready", "placement", "agent-ready",
                                  "key-release-volume"]),
    _case("teardown-unmatched", "a teardown of no placement", "teardown_unmatched",
          ["agent-ready", "teardown-stop"]),
    _case("teardown-other-generation", "a teardown of another placement generation",
          "teardown_unmatched", ["agent-ready", "placement", "teardown-other-generation"]),
    # The placement this release is for.
    _case("idle", "no placement is open", "placement_missing", ["agent-ready"]),
    _case("interrupted", "a restart interrupted the placement", "placement_missing",
          ["agent-ready", "placement", "agent-ready"]),
    _case("closed", "the placement was torn down", "placement_missing",
          ["agent-ready", "placement", "teardown-stop"]),
    _case("earlier-placement-open", "another placement is open", "placement_mismatch",
          ["agent-ready", "placement-earlier"]),
    _case("other-owner", "the placement is another account's", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(owner="another-owner")),
    _case("other-job", "the placement is another job's", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(job_id="another-job")),
    _case("other-config", "the placement is another launch's", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(config_id="another-config")),
    _case("other-server", "the placement names another server", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(server_id="another-server")),
    _case("other-enrollment", "another enrollment generation", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(enrollment_generation=3)),
    _case("other-placement-generation", "another placement generation", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(placement_generation=5)),
    _case("other-image", "another container image", "placement_mismatch",
          ["agent-ready", "placement"],
          expected=_expected(container_manifest_digest="sha256:" + "0" * 64)),
    _case("other-volume", "a volume the placement does not declare", "placement_mismatch",
          ["agent-ready", "placement"], expected=_expected(volume_id=OTHER_VOLUME_ID)),
]


def decide(case: dict) -> dict:
    """The protocol's steps on one case: ``{code, register_value, events, placement}``."""
    register, baseline = case["register"], case["baseline"]
    result = {"code": None, "register_value": None, "events": None, "placement": None}
    try:
        events = rt.parse_log(case["log"], register=register, baseline=baseline)
        result["events"] = len(events)
        result["register_value"] = rt.register_value(events, register, baseline)
        rt.require_replay(events, register, baseline, case["quoted"])
        state = rt.evaluate(events, agent_spki_sha256=case["agent_spki_sha256"])
        expected = case["expected"]
        current = rt.check_placement(
            state, expected["placement"], volume_id=expected["volume_id"]
        )
        result["placement"] = current["config_id"]
    except rt.RuntimeEventsRefused as refused:
        result["code"] = refused.code
    return result


def build() -> dict:
    events = {}
    for name, (label, body) in sorted(EVENTS.items()):
        raw = rt.canonical(body)
        events[name] = {
            "label": label,
            "body": body,
            "canonical": raw.decode("ascii"),
            "body_b64": base64.b64encode(raw).decode("ascii"),
            "sha384": rt.event_digest(label, raw, "sha384").hex(),
            "sha256": rt.event_digest(label, raw, "sha256").hex(),
        }
    cases = []
    for declared_case in CASES:
        case = {key: value for key, value in declared_case.items() if key != "declared"}
        declared = declared_case["declared"]
        result = decide(case)
        if result["code"] != declared:
            raise SystemExit(f"{case['name']}: decided {result['code']}, declared {declared}")
        cases.append(dict(case, result=result))
    return {
        "schema": SCHEMA,
        "protocol": rt.PROTOCOL,
        "note": "generated by tests/fixtures/generate_runtime_events_vectors.py; a case's verdict "
        "is the first refusal of parse_log, require_replay, evaluate(agent_spki_sha256) and "
        "check_placement(expected), or null",
        "events": events,
        "cases": cases,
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
