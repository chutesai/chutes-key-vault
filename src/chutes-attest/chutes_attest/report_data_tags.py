"""Domain tags for the nonce slot of a hardware quote's report_data.

``report_data[0:32]`` must never be attacker-chosen bytes. Each network-reachable quote route
hashes the caller's value under its own tag and every internal protocol derives its slot under a
distinct tag, so a slot a public route can produce (``sha256(PUBLIC || x)`` for caller-chosen
``x``) never equals an internal one without a SHA-256 preimage. ``report_data[32:64]`` is
``sha256(SPKI)`` everywhere, the channel binding every verifier checks.

The Chutes guest agent derives report_data with these tags, so this table is part of the
protocol; the vectors in ``tests/fixtures/report_data_tags_v1.json`` pin it.
"""

from __future__ import annotations

import hashlib
import re

REPORT_DATA_TAG_VERSION = 1

# ASCII with a trailing NUL; the label is the tag without the NUL.
TAG_LABEL_GRAMMAR = "chutes-report-data/{protocol}-v1"
TAG_GRAMMAR = "chutes-report-data/{protocol}-v1\0"

# Every protocol that derives a report_data slot. All tag bytes are fixed now, including the
# reserved ones, so no two protocols can share a slot.
PROTOCOLS = (
    "public-quote",  # guest network-reachable quote routes (/tdx/quote, /snp/report, /vtpm/quote)
    "runtime-cpu",  # CPU runtime re-attestation (agent -> API)
    "runtime-gpu",  # GPU runtime re-attestation, commitment = nonce-context canonical sha256
    "registration",  # reservation-bound registration, commitment = sha256(canonical(commitment))
    "custody-release",  # key-release proofs: release, requester, broker
    # retired: no producer or verifier; the tag stays so no protocol reuses the slot
    "e2e-binding",
    "runtime-statement",  # signed runtime statement quote, commitment = sha256(statement - binding)
    "luks",  # LUKS attest
    "provision",  # provisioning quote
    "boot",  # boot attestation (reserved)
    "storage-key",  # per-volume key release quote
    "gpu-boot-gate",  # in-guest GPU boot gate producer/verifier pair (reserved)
)

# Protocols whose producer and verifier both derive the tagged slot.
APPLIED = frozenset(
    {
        "public-quote",
        "runtime-cpu",
        "runtime-gpu",
        "registration",
        "luks",
        "provision",
        "storage-key",
        # Verified by statement.statement_report_data_nonce.
        "runtime-statement",
        # Key-release proofs (release, requester capability, metadata broker); tagged slot only.
        "custody-release",
    }
)
# Defined but not applied end to end: none.
DEFINED = frozenset()
RESERVED = frozenset(PROTOCOLS) - APPLIED - DEFINED

# Purpose tags outside this table's grammar; their producers and verifiers use these bytes
# directly (the runtime NVIDIA statement nonce and the GPU owner-evidence nonce in ``gpu_verify``).
LEGACY_TAGS = {
    "runtime-nvidia": b"chutes-runtime-nvidia-v1\0",
    "gpu-owner": b"chutes-gpu-owner-v1\0",
}

# Reserved signature-domain grammar for new signers; no current protocol uses it.
SIGNATURE_DOMAIN_GRAMMAR = "chutes-sig-v1\0{protocol}\0"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def tag_label(protocol: str) -> str:
    """The audit label ``chutes-report-data/<protocol>-v1`` (no NUL); KeyError on unknown."""
    if protocol not in PROTOCOLS:
        raise KeyError(protocol)
    return TAG_LABEL_GRAMMAR.format(protocol=protocol)


def tag(protocol: str) -> bytes:
    """The tag bytes ``b"chutes-report-data/<protocol>-v1\\0"``; KeyError on unknown."""
    if protocol not in PROTOCOLS:
        raise KeyError(protocol)
    return TAG_GRAMMAR.format(protocol=protocol).encode("ascii")


def signature_domain(protocol: str) -> bytes:
    """The reserved signature-domain prefix for ``protocol`` (grammar only; not applied)."""
    if not protocol or not re.fullmatch(r"[a-z0-9-]+", protocol):
        raise ValueError(
            "signature domain protocol must be a lowercase kebab-case name"
        )
    return SIGNATURE_DOMAIN_GRAMMAR.format(protocol=protocol).encode("ascii")


def _hex64(value: str, what: str) -> bytes:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"{what} must be exactly 64 lowercase hex characters")
    return bytes.fromhex(value)


def report_data_nonce(
    protocol: str, nonce_hex: str, commitment_sha256_hex: str | None = None
) -> str:
    """``sha256(tag(protocol) || nonce || [commitment_sha256]).hexdigest()``.

    ``nonce_hex`` is the 32-byte nonce the verifier issued (64 lowercase hex);
    ``commitment_sha256_hex`` is the protocol's own canonical commitment digest (64 lowercase
    hex) when the construction binds one, else None. Unknown protocols raise KeyError; malformed
    hex raises ValueError.
    """
    material = tag(protocol) + _hex64(nonce_hex, "nonce")
    if commitment_sha256_hex is not None:
        material += _hex64(commitment_sha256_hex, "commitment digest")
    return hashlib.sha256(material).hexdigest()


PUBLIC_QUOTE_TAG = tag("public-quote")
