"""Runtime events (``chutes-runtime-events/v1``) in a release's evidence.

A guest image that records runtime events extends one event into its runtime register before each
step takes effect: the agent's start (``agent-ready``), an operator guest login (``guest-ops``), a
container placement, each key's arrival (``key-release``) and the placement's end (``teardown``).
The protocol, its log format and its rules are ``chutes_guest_common.runtime_events``, byte for
byte the module the guest, chutes-attest and the validator use.

A catalog entry names the capability in its signed manifest, ``"runtime_events": {"protocol":
"chutes-runtime-events/v1"}`` (``required``). Its pinned RTMR3 is then the register's boot-time
value. For such an entry the release's evidence must carry the guest's log
(``evidence.runtime_events``, taken with the quote), and ``verify`` holds it to:

1. the log: its exact shape, this platform's register and hash, the entry's boot-time value (never
   the log's own), known labels, canonical bodies of each label's exact shape, every digest
   recomputed;
2. the register in the hardware evidence: RTMR3 of the TD quote, replayed over the entry's RTMR3
   (Intel TDX), or PCR15 of the Google-signed vTPM quote, replayed over zero (AMD SEV-SNP on
   Google Cloud);
3. the order: no ``guest-ops`` event anywhere in this boot; the first event is ``agent-ready`` and
   the last one names the key the quote binds; a placement opens only when none is open or
   interrupted; key releases and teardowns name the open placement;
4. the placement: the open placement is the one this release is for (``expectation``): the
   context's config, server, job, enrollment and placement generations and image digest, the
   blob's owner, and the released volume among its volumes.

An entry without the block keeps the exact comparison of every register, and a log beside its
evidence is not read. An entry whose block is anything else admits nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from chutes_guest_common import runtime_events as rt

FIELD = "runtime_events"
BLOCK = {"protocol": rt.PROTOCOL}
# Intel TDX: RTMR3, over the entry's pinned (boot-time) RTMR3. AMD SEV-SNP on Google Cloud: the
# vTPM's PCR15 (SHA-256 bank), over zero.
TDX_REGISTER = "rtmr3"
SNP_REGISTER = "pcr15"


@dataclass(frozen=True)
class Expected:
    """What the log's open placement must record for this release: ``placement`` (fields named
    by ``rt.PLACEMENT_EXPECTATIONS``) and the volume whose key is released."""

    placement: dict
    volume_id: str


def required(document: dict) -> bool:
    """Whether a catalog entry's signed manifest names runtime events: absent or null, no; exactly
    ``{"protocol": "chutes-runtime-events/v1"}``, yes; anything else ``ValueError``."""
    value = document.get(FIELD)
    if value is None:
        return False
    if not isinstance(value, dict) or value != BLOCK:
        raise ValueError(f"{FIELD} is not {BLOCK}")
    return True


def expectation(context: dict, owner_id: str) -> Expected:
    """The placement this release is for: the validator's open context (config, server, job,
    enrollment and placement generations), the image digest the guest asserts, the owner sealed
    in the blob (the claim names it as the volume's, job's and chute's owner) and the volume."""
    return Expected(
        placement={
            "config_id": context["config_id"],
            "server_id": context["server_id"],
            "job_id": context["job_id"],
            "enrollment_generation": context["enrollment_generation"],
            "placement_generation": context["placement_generation"],
            "owner": owner_id,
            "container_manifest_digest": context["image_digest"],
        },
        volume_id=context["storage_uuid"],
    )


def verify(
    document,
    *,
    register: str,
    baseline: str,
    quoted: Optional[str],
    agent_spki_sha256: str,
    expected: Optional[Expected],
) -> rt.State:
    """The guest's log against the quoted register and this release; ``rt.RuntimeEventsRefused``
    with the protocol's code otherwise (``event_log_missing`` without a log, ``placement_missing``
    without an expectation)."""
    if document is None:
        raise rt.RuntimeEventsRefused(
            "event_log_missing",
            "the catalog entry records runtime events; the evidence carries no event log",
        )
    state = rt.verify_log(
        document,
        register=register,
        baseline=baseline,
        quoted=quoted,
        agent_spki_sha256=agent_spki_sha256,
    )
    if expected is None:
        raise rt.RuntimeEventsRefused(
            "placement_missing", "no release placement to compare the log with"
        )
    rt.check_placement(state, expected.placement, volume_id=expected.volume_id)
    return state
