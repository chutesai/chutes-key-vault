"""chutes-runtime-events/v1: what a managed guest records in its runtime register, and the replay.

The measured agent and chutes-provision extend one event per step into the guest's runtime
register before the step takes effect, and keep the events in a log. A verifier recomputes the
register from the log and the boot-time baseline it already trusts, compares the result with the
register value in the hardware evidence, then reads the events.

This module is byte-identical in the guest image (``chutes_guest_common/runtime_events.py``), in
chutes-attest (``chutes_attest/runtime_events.py``) and in the Chutes validator
(``api/server/runtime_events.py``). It uses the standard library only.

**Registers.** Intel TDX: RTMR3 (SHA-384), over the boot-time value the release's measurement pin
states (``runtime_rtmr3``). Google Cloud SEV-SNP: the GCE vTPM's PCR15 (SHA-256 bank), over zero.
Bare-metal SEV-SNP has no runtime register: ``report-data`` mode keeps the same log with no
baseline, and the only binding is the attested agent's signed statement, which carries the log and
whose digest is in the report's REPORT_DATA.

**Events.** ``digest = H(label || 0x00 || canonical(body))``, H the register's hash, and
``register = H(register || digest)``. Labels start with ``chutes-runtime-events/v1/``, so no event
can equal one of stage 0's (``chutes-owner-vm/v1/...``), which use the same construction on owner
VMs. Bodies are canonical JSON (sorted keys, no spaces, ASCII) with an exact key set per label and
carry no key material:

- ``agent-ready``: the agent started in this boot (``boot_id``, ``server_id``,
  ``agent_spki_sha256``), before it registers or takes a placement. Every agent start extends one.
- ``guest-ops``: chutes-provision accepted an operator ``guest_ops`` token for the guest login,
  before it writes any SSH key or secret (``boot_id``, ``server_id``, ``enrollment_generation``,
  ``jti_sha256``, ``ssh_key_sha256``, ``secrets``).
- ``placement``: the agent accepted a signed launch, before any key wait, pull or volume
  (``PLACEMENT_KEYS``).
- ``key-release``: a key for the open placement arrived, before the agent uses it (``config_id``,
  ``kind`` image-key or volume-key, ``volume_id``, ``path``).
- ``teardown``: the placement ended (``config_id``, ``placement_generation``, ``reason``).

**Rules** (``evaluate``): a ``guest-ops`` event anywhere in the boot refuses (unless the caller
only records it, ``allow_guest_ops``); the first event is ``agent-ready``; a placement opens only
when none is open or interrupted; an ``agent-ready`` while a placement is open interrupts it (the
restarted agent retires it and records its teardown); a key release names the open placement and
something it declares (its image key, one of its volumes); a teardown names the open or the
interrupted placement and its generation. ``check_placement`` then compares the open placement
with what the caller expects; an interrupted placement is no open placement.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Optional

PROTOCOL = "chutes-runtime-events/v1"
PREFIX = PROTOCOL + "/"
LOG_SCHEMA = PREFIX + "event-log"
AGENT_READY = PREFIX + "agent-ready"
GUEST_OPS = PREFIX + "guest-ops"
PLACEMENT = PREFIX + "placement"
KEY_RELEASE = PREFIX + "key-release"
TEARDOWN = PREFIX + "teardown"
LABELS = (AGENT_READY, GUEST_OPS, PLACEMENT, KEY_RELEASE, TEARDOWN)

# register name -> (hash, digest bytes)
REGISTERS = {"rtmr3": ("sha384", 48), "pcr15": ("sha256", 32), "report-data": ("sha256", 32)}
LOG_KEYS = frozenset({"schema", "register", "algorithm", "baseline", "events"})
EVENT_KEYS = frozenset({"label", "digest", "body_b64"})
# A boot that fills the log takes no further placement (its guest is recycled).
MAX_EVENTS = 512
MAX_BODY_BYTES = 4096
MAX_LOG_BYTES = 512 * 1024

PLACEMENT_KEYS = frozenset(
    {
        "config_id",
        "server_id",
        "owner",
        "job_id",
        "chute_id",
        "container_repository",
        "container_manifest_digest",
        "code_sha256",
        "launch_token_sha256",
        "enrollment_generation",
        "placement_generation",
        "storage_mode",
        "isolation",
        "image_key",
        "volumes",
    }
)
ISOLATION_KEYS = frozenset(
    {"isolated_netuid", "container_root", "endpoint_callers_sha256", "ssh_enabled"}
)
IMAGE_KEY_KEYS = frozenset({"config_digest", "recipient_spki_sha256"})
VOLUME_KEYS = frozenset({"kind", "id", "custody"})
BODY_KEYS = {
    AGENT_READY: frozenset({"boot_id", "server_id", "agent_spki_sha256"}),
    GUEST_OPS: frozenset(
        {
            "boot_id",
            "server_id",
            "enrollment_generation",
            "jti_sha256",
            "ssh_key_sha256",
            "secrets",
        }
    ),
    PLACEMENT: PLACEMENT_KEYS,
    KEY_RELEASE: frozenset({"config_id", "kind", "volume_id", "path"}),
    TEARDOWN: frozenset({"config_id", "placement_generation", "reason"}),
}
KEY_RELEASE_KINDS = ("image-key", "volume-key")
KEY_RELEASE_PATHS = ("owner-post", "owner-prompt", "validator", "key-vault")
TEARDOWN_REASONS = ("stop", "abandon", "restart")

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


class RuntimeEventsRefused(ValueError):
    """A log that does not verify, or events a verifier refuses. ``code`` is one fixed word."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def event_digest(label: str, body: bytes, algorithm: str) -> bytes:
    return hashlib.new(algorithm, label.encode("ascii") + b"\0" + body).digest()


def replay(baseline: bytes, digests, algorithm: str) -> bytes:
    value = bytes(baseline)
    for digest in digests:
        value = hashlib.new(algorithm, value + bytes(digest)).digest()
    return value


def platform_register(tee_type: str, provider: str) -> str:
    """The register a managed guest uses: ``rtmr3`` (TDX), ``pcr15`` (GCP SEV-SNP) or
    ``report-data`` (bare-metal SEV-SNP)."""
    if tee_type == "tdx":
        return "rtmr3"
    if tee_type in ("sev-snp", "snp", "amd-snp"):
        return "pcr15" if provider == "gcp" else "report-data"
    raise RuntimeEventsRefused("event_log_invalid", f"no runtime register for {tee_type!r}")


def default_baseline(register: str) -> Optional[str]:
    """PCR15's boot value is zero; RTMR3's comes from the measurement pin; report-data has none."""
    if register == "pcr15":
        return "0" * 64
    return None


@dataclass(frozen=True)
class Event:
    label: str
    body: dict
    raw: bytes
    digest: bytes


@dataclass
class State:
    """The log read by ``evaluate``. ``current`` is the open placement's body (or None);
    ``interrupted`` a placement an agent restart interrupted and no teardown closed yet;
    ``guest_ops`` the guest-ops bodies (only ever non-empty under ``allow_guest_ops``)."""

    events: list
    agent_spki_sha256: Optional[str] = None
    current: Optional[dict] = None
    key_releases: list = field(default_factory=list)
    earlier_placements: int = 0
    interrupted: Optional[dict] = None
    guest_ops: list = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "protocol": PROTOCOL,
            "events": len(self.events),
            "agent_spki_sha256": self.agent_spki_sha256,
            "placement": self.current,
            "key_releases": list(self.key_releases),
            "earlier_placements": self.earlier_placements,
            "interrupted": self.interrupted,
        }


def _invalid(detail: str) -> RuntimeEventsRefused:
    return RuntimeEventsRefused("event_log_invalid", detail)


def _str(value, what: str, pattern=None, nullable=False) -> None:
    if value is None and nullable:
        return
    if not isinstance(value, str) or not value or len(value) > 255:
        raise _invalid(f"{what} is not a string")
    if pattern is not None and pattern.fullmatch(value) is None:
        raise _invalid(f"{what} is malformed")


def _int(value, what: str, nullable=True) -> None:
    if value is None and nullable:
        return
    if type(value) is not int or value < 0:
        raise _invalid(f"{what} is not a non-negative integer")


def _bool(value, what: str) -> None:
    if type(value) is not bool:
        raise _invalid(f"{what} is not a boolean")


def _exact(value, keys, what: str) -> None:
    if not isinstance(value, dict) or set(value) != keys:
        raise _invalid(f"{what} does not have exactly its keys")


def validate_body(label: str, body) -> None:
    """The exact shape of one event's body; ``event_log_invalid`` otherwise."""
    _exact(body, BODY_KEYS[label], label.rsplit("/", 1)[-1])
    if label == AGENT_READY:
        _str(body["boot_id"], "agent-ready boot_id")
        _str(body["server_id"], "agent-ready server_id")
        _str(body["agent_spki_sha256"], "agent-ready agent_spki_sha256", _HEX64)
    elif label == GUEST_OPS:
        _str(body["boot_id"], "guest-ops boot_id")
        _str(body["server_id"], "guest-ops server_id")
        _int(body["enrollment_generation"], "guest-ops enrollment_generation")
        _str(body["jti_sha256"], "guest-ops jti_sha256", _HEX64)
        _str(body["ssh_key_sha256"], "guest-ops ssh_key_sha256", _HEX64, nullable=True)
        _bool(body["secrets"], "guest-ops secrets")
    elif label == PLACEMENT:
        _str(body["config_id"], "placement config_id", _ID)
        _str(body["server_id"], "placement server_id")
        _str(body["owner"], "placement owner")
        _str(body["job_id"], "placement job_id", nullable=True)
        _str(body["chute_id"], "placement chute_id")
        _str(body["container_repository"], "placement container_repository")
        _str(body["container_manifest_digest"], "placement image digest", _DIGEST)
        _str(body["code_sha256"], "placement code_sha256", _HEX64, nullable=True)
        _str(body["launch_token_sha256"], "placement launch_token_sha256", _HEX64)
        _int(body["enrollment_generation"], "placement enrollment_generation")
        _int(body["placement_generation"], "placement placement_generation")
        _str(body["storage_mode"], "placement storage_mode")
        isolation = body["isolation"]
        _exact(isolation, ISOLATION_KEYS, "placement isolation")
        _int(isolation["isolated_netuid"], "isolation isolated_netuid")
        _bool(isolation["container_root"], "isolation container_root")
        _str(
            isolation["endpoint_callers_sha256"],
            "isolation endpoint_callers_sha256",
            _HEX64,
            nullable=True,
        )
        _bool(isolation["ssh_enabled"], "isolation ssh_enabled")
        image_key = body["image_key"]
        if image_key is not None:
            _exact(image_key, IMAGE_KEY_KEYS, "placement image_key")
            _str(image_key["config_digest"], "image_key config_digest", _DIGEST)
            _str(
                image_key["recipient_spki_sha256"],
                "image_key recipient_spki_sha256",
                _HEX64,
            )
        volumes = body["volumes"]
        if not isinstance(volumes, list) or len(volumes) > 16:
            raise _invalid("placement volumes is not a list of at most 16")
        for volume in volumes:
            _exact(volume, VOLUME_KEYS, "placement volume")
            _str(volume["kind"], "volume kind")
            _str(volume["id"], "volume id")
            _str(volume["custody"], "volume custody", nullable=True)
        if volumes != sorted(volumes, key=lambda item: (item["kind"], item["id"])):
            raise _invalid("placement volumes are not sorted by kind and id")
    elif label == KEY_RELEASE:
        _str(body["config_id"], "key-release config_id", _ID)
        if body["kind"] not in KEY_RELEASE_KINDS:
            raise _invalid("key-release kind is unknown")
        _str(body["volume_id"], "key-release volume_id", nullable=True)
        if body["path"] not in KEY_RELEASE_PATHS:
            raise _invalid("key-release path is unknown")
        if (body["kind"] == "volume-key") != (body["volume_id"] is not None):
            raise _invalid("key-release names a volume exactly for a volume key")
    elif label == TEARDOWN:
        _str(body["config_id"], "teardown config_id", _ID)
        _int(body["placement_generation"], "teardown placement_generation")
        if body["reason"] not in TEARDOWN_REASONS:
            raise _invalid("teardown reason is unknown")


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def parse_log(document, *, register: str, baseline: Optional[str]) -> list:
    """Every event of a served log, checked: the exact document and event shapes, this platform's
    register and hash, the caller's own ``baseline`` (never the log's), at most ``MAX_EVENTS``
    events, canonical bodies of the label's exact shape, and each digest recomputed."""
    if register not in REGISTERS:
        raise _invalid(f"unknown register {register!r}")
    algorithm, size = REGISTERS[register]
    if not isinstance(document, dict) or set(document) != LOG_KEYS:
        raise _invalid("the log does not have exactly its keys")
    try:
        size_of_log = len(canonical(document))
    except (TypeError, ValueError, RecursionError):
        raise _invalid("the log is not canonical JSON") from None
    if size_of_log > MAX_LOG_BYTES:
        raise _invalid("the log is larger than 512 KiB")
    if document["schema"] != LOG_SCHEMA:
        raise _invalid("the log is not a chutes-runtime-events/v1 log")
    if document["register"] != register or document["algorithm"] != algorithm:
        raise _invalid(f"the log is not for this platform's {register}")
    if register == "report-data":
        if document["baseline"] is not None:
            raise _invalid("a report-data log has no baseline")
    else:
        expected = (baseline or "").lower()
        if not re.fullmatch(f"[0-9a-f]{{{2 * size}}}", expected):
            raise _invalid("the verifier has no baseline for this register")
        if not isinstance(document["baseline"], str) or document["baseline"].lower() != expected:
            raise RuntimeEventsRefused(
                "event_log_baseline",
                "the log's baseline is not the boot-time value the measurement pin states",
            )
    events = document["events"]
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise _invalid(f"the log has no event list of at most {MAX_EVENTS}")
    parsed = []
    for index, item in enumerate(events):
        if not isinstance(item, dict) or set(item) != EVENT_KEYS:
            raise _invalid(f"event {index} does not have exactly its keys")
        label = item["label"]
        if label not in LABELS:
            raise _invalid(f"event {index} has an unknown label")
        try:
            raw = base64.b64decode(item["body_b64"], validate=True)
        except (binascii.Error, TypeError, ValueError):
            raise _invalid(f"event {index} body is not base64") from None
        if len(raw) > MAX_BODY_BYTES:
            raise _invalid(f"event {index} body is larger than {MAX_BODY_BYTES} bytes")
        try:
            body = json.loads(raw.decode("ascii"), parse_constant=_no_constant)
            canonical_body = canonical(body)
        except (UnicodeDecodeError, TypeError, ValueError, RecursionError):
            raise _invalid(f"event {index} body is not canonical JSON") from None
        if canonical_body != raw:
            raise _invalid(f"event {index} body is not canonical")
        validate_body(label, body)
        digest = event_digest(label, raw, algorithm)
        if not isinstance(item["digest"], str) or item["digest"] != digest.hex():
            raise _invalid(f"event {index} digest is not H(label, body)")
        parsed.append(Event(label, body, raw, digest))
    return parsed


def register_value(events, register: str, baseline: Optional[str]) -> Optional[str]:
    """The register value the events replay to over ``baseline`` (lowercase hex); None in
    report-data mode."""
    if register == "report-data":
        return None
    algorithm, _size = REGISTERS[register]
    return replay(
        bytes.fromhex(baseline), (event.digest for event in events), algorithm
    ).hex()


def require_replay(events, register: str, baseline: Optional[str], quoted: Optional[str]) -> None:
    """``event_log_mismatch`` unless the events replay over ``baseline`` to the quoted register."""
    if register == "report-data":
        return
    expected = register_value(events, register, baseline)
    if not isinstance(quoted, str) or quoted.lower() != expected:
        raise RuntimeEventsRefused(
            "event_log_mismatch",
            f"the log does not replay to the quoted {register}",
        )


def matching_prefix(events, register: str, baseline: str, quoted: str) -> Optional[int]:
    """The number of leading events that replay to ``quoted`` (a log fetched after the quote may
    hold later events), or None when no prefix does."""
    algorithm, _size = REGISTERS[register]
    value = bytes.fromhex(baseline)
    target = (quoted or "").lower()
    if value.hex() == target:
        return 0
    for index, event in enumerate(events, start=1):
        value = hashlib.new(algorithm, value + event.digest).digest()
        if value.hex() == target:
            return index
    return None


def guest_ops_events(events) -> list:
    """The ``guest-ops`` bodies of a parsed log (for a caller that records them before refusing)."""
    return [event.body for event in events if event.label == GUEST_OPS]


def evaluate(
    events, *, agent_spki_sha256: Optional[str] = None, allow_guest_ops: bool = False
) -> State:
    """The log's rules; ``RuntimeEventsRefused`` with the first one broken.

    ``agent_spki_sha256`` (the attested agent key of the evidence) must equal the last
    ``agent-ready`` event's. ``allow_guest_ops`` (a caller that records guest access rather than
    refuse it at this step) collects the guest-ops events in ``State.guest_ops`` instead of
    refusing; every other rule holds.
    """
    state = State(events=list(events))
    state.guest_ops = guest_ops_events(events)
    if state.guest_ops and not allow_guest_ops:
        raise RuntimeEventsRefused(
            "guest_ops_seen",
            "an operator guest login (guest_ops) was granted in this boot",
        )
    if not events or events[0].label != AGENT_READY:
        raise RuntimeEventsRefused(
            "agent_ready_missing", "the log does not start with the agent's agent-ready event"
        )
    for event in events:
        body = event.body
        if event.label == AGENT_READY:
            state.agent_spki_sha256 = body["agent_spki_sha256"]
            if state.current is not None:
                # The restarted agent retires the placement and records its teardown.
                state.interrupted, state.current, state.key_releases = state.current, None, []
        elif event.label == PLACEMENT:
            if state.current is not None or state.interrupted is not None:
                raise RuntimeEventsRefused(
                    "placement_not_closed",
                    "a placement began while another was open",
                )
            state.current = body
            state.key_releases = []
        elif event.label == KEY_RELEASE:
            current = state.current
            if current is None or body["config_id"] != current["config_id"]:
                raise RuntimeEventsRefused(
                    "key_release_foreign",
                    "a key release names no open placement",
                )
            declared = (
                current["image_key"] is not None
                if body["kind"] == "image-key"
                else body["volume_id"] in {volume["id"] for volume in current["volumes"]}
            )
            if not declared:
                raise RuntimeEventsRefused(
                    "key_release_foreign",
                    "a key release names a key the open placement does not declare",
                )
            state.key_releases.append(body)
        elif event.label == TEARDOWN:
            closing = next(
                (
                    item
                    for item in (state.current, state.interrupted)
                    if item is not None and item["config_id"] == body["config_id"]
                ),
                None,
            )
            if closing is None or closing["placement_generation"] != body["placement_generation"]:
                raise RuntimeEventsRefused(
                    "teardown_unmatched", "a teardown names no open placement"
                )
            if closing is state.current:
                state.current, state.key_releases = None, []
            else:
                state.interrupted = None
            state.earlier_placements += 1
    if agent_spki_sha256 is not None and state.agent_spki_sha256 != agent_spki_sha256:
        raise RuntimeEventsRefused(
            "agent_key_mismatch",
            "the last agent-ready event names another agent key than the evidence's",
        )
    return state


# The placement fields a caller may require, by the key it passes.
PLACEMENT_EXPECTATIONS = (
    "config_id",
    "server_id",
    "owner",
    "job_id",
    "chute_id",
    "container_repository",
    "container_manifest_digest",
    "code_sha256",
    "placement_generation",
    "enrollment_generation",
)


def check_placement(state: State, expected: dict, *, volume_id: Optional[str] = None) -> dict:
    """The open placement, which must equal ``expected`` on every key it names
    (``PLACEMENT_EXPECTATIONS``, plus ``isolated_netuid``, ``container_root`` and
    ``image_config_digest``), and name ``volume_id`` among its volumes when given."""
    current = state.current
    if current is None:
        raise RuntimeEventsRefused(
            "placement_missing", "the log records no open placement"
        )
    if state.guest_ops:
        # A caller that collected guest access never matches a placement under it.
        raise RuntimeEventsRefused(
            "guest_ops_seen", "an operator guest login (guest_ops) was granted in this boot"
        )
    unknown = set(expected) - set(PLACEMENT_EXPECTATIONS) - {
        "isolated_netuid",
        "container_root",
        "image_config_digest",
    }
    if unknown:
        raise ValueError(f"unknown placement expectations: {sorted(unknown)}")
    differs = []
    for name, value in sorted(expected.items()):
        if name == "isolated_netuid":
            actual = current["isolation"]["isolated_netuid"]
        elif name == "container_root":
            actual = current["isolation"]["container_root"]
        elif name == "image_config_digest":
            actual = (current["image_key"] or {}).get("config_digest")
        else:
            actual = current[name]
        if actual != value:
            differs.append(name)
    if volume_id is not None and volume_id not in {
        volume["id"] for volume in current["volumes"]
    }:
        differs.append("volume")
    if differs:
        raise RuntimeEventsRefused(
            "placement_mismatch",
            "the recorded placement differs in " + ", ".join(differs),
        )
    return current


def verify_log(
    document,
    *,
    register: str,
    baseline: Optional[str],
    quoted: Optional[str],
    agent_spki_sha256: Optional[str] = None,
    allow_guest_ops: bool = False,
) -> State:
    """``parse_log``, ``require_replay`` and ``evaluate`` in one call."""
    events = parse_log(document, register=register, baseline=baseline)
    require_replay(events, register, baseline, quoted)
    return evaluate(
        events, agent_spki_sha256=agent_spki_sha256, allow_guest_ops=allow_guest_ops
    )


def verified_prefix(
    document,
    *,
    register: str,
    baseline: str,
    quoted: Optional[str],
    agent_spki_sha256: Optional[str] = None,
    allow_guest_ops: bool = False,
):
    """For a log read after the quote (it may hold later events): ``(events, state)`` of the
    prefix that replays to ``quoted``; ``event_log_mismatch`` when none does."""
    events = parse_log(document, register=register, baseline=baseline)
    count = matching_prefix(events, register, baseline, quoted or "")
    if count is None:
        raise RuntimeEventsRefused(
            "event_log_mismatch", f"no prefix of the log replays to the quoted {register}"
        )
    events = events[:count]
    return events, evaluate(
        events, agent_spki_sha256=agent_spki_sha256, allow_guest_ops=allow_guest_ops
    )


def build_document(register: str, baseline: Optional[str], events) -> dict:
    """The served log: ``events`` are ``(label, raw body, digest)``."""
    algorithm, _size = REGISTERS[register]
    return {
        "schema": LOG_SCHEMA,
        "register": register,
        "algorithm": algorithm,
        "baseline": baseline,
        "events": [
            {
                "label": label,
                "digest": bytes(digest).hex(),
                "body_b64": base64.b64encode(raw).decode("ascii"),
            }
            for label, raw, digest in events
        ],
    }
