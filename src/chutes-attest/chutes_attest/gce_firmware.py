"""GCE firmware derivations for offline verification.

- ``derive_cfv_sha384``: the SHA-384 of the TDX configuration volume (CFV) of a Google OVMF binary;
- ``evaluate_rtmr0_template``: RTMR0 from a template and a CFV digest;
- ``gce_pcr0``: the GCE vTPM PCR0 for a firmware SVN and confidential technology.

The vectors in ``tests/fixtures/gcp_measurement_rules_vectors_v1.json`` pin these derivations.
Standard library only; nothing here fetches.
"""

from __future__ import annotations

import hashlib
import struct
import uuid
from typing import Mapping

__all__ = [
    "GCE_PCR0_TECHNOLOGIES",
    "GceFirmwareError",
    "derive_cfv_sha384",
    "evaluate_rtmr0_template",
    "gce_pcr0",
]


class GceFirmwareError(ValueError):
    """A firmware binary whose TDVF metadata cannot yield exactly one CFV section."""


# --- the CFV derivation -------------------------------------------------------------------------

# OVMF GUIDed table footer and the TDX metadata entry (QEMU hw/i386/pc_sysfw_ovmf.c).  The table
# ends 32 bytes before the end of the binary.
_TABLE_FOOTER_GUID = uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d").bytes_le
_TDX_METADATA_GUID = uuid.UUID("e47a6535-984a-4798-865e-4685a7bf8ec2").bytes_le
_BYTES_AFTER_TABLE_FOOTER = 32
_TDVF_SECTION_TD_CFV = 0x01


def _le(fmt: str, buf: bytes, offset: int, what: str) -> tuple:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(buf):
        raise GceFirmwareError(f"TDVF metadata: {what} lies outside the binary")
    return struct.unpack_from(fmt, buf, offset)


def derive_cfv_sha384(binary: bytes) -> str:
    """SHA-384 (lower-case hex) of the one TDVF section of type 1 (the CFV) of an OVMF binary."""
    size = len(binary)
    footer_end = size - _BYTES_AFTER_TABLE_FOOTER
    if footer_end < 18 or binary[footer_end - 16 : footer_end] != _TABLE_FOOTER_GUID:
        raise GceFirmwareError("TDVF metadata: the OVMF table footer GUID is absent")
    (footer_length,) = _le("<H", binary, footer_end - 18, "the table footer length")
    table_length = footer_length - 18
    table_end = footer_end - 18
    if table_length < 0 or table_length > table_end:
        raise GceFirmwareError("TDVF metadata: invalid OVMF table length")
    table = binary[table_end - table_length : table_end]
    position = len(table)
    entry_data = None
    while position >= 18:
        (entry_length,) = _le("<H", table, position - 18, "an OVMF table entry")
        if entry_length < 18 or entry_length > position:
            raise GceFirmwareError("TDVF metadata: invalid OVMF table entry length")
        if table[position - 16 : position] == _TDX_METADATA_GUID:
            entry_data = table[position - entry_length : position - 18]
            break
        position -= entry_length
    if entry_data is None or len(entry_data) < 4:
        raise GceFirmwareError("TDVF metadata: the TDX metadata offset entry is absent")
    (offset_from_end,) = struct.unpack_from("<I", entry_data, len(entry_data) - 4)
    descriptor = size - offset_from_end
    (signature, _length, version, sections) = _le(
        "<4sIII", binary, descriptor, "the descriptor"
    )
    if signature != b"TDVF":
        raise GceFirmwareError("TDVF metadata: invalid TDVF descriptor")
    if version != 1:
        raise GceFirmwareError("TDVF metadata: unsupported TDVF version")
    if sections == 0 or sections > 64:
        raise GceFirmwareError("TDVF metadata: implausible section count")
    cfv = []
    for index in range(sections):
        data_offset, raw_size, _address, _memory_size, kind, _attributes = _le(
            "<IIQQII", binary, descriptor + 16 + 32 * index, f"section {index}"
        )
        if kind == _TDVF_SECTION_TD_CFV:
            cfv.append((data_offset, raw_size))
    if len(cfv) != 1:
        raise GceFirmwareError(
            f"TDVF metadata: {len(cfv)} CFV sections, exactly one expected"
        )
    data_offset, raw_size = cfv[0]
    if raw_size == 0 or data_offset + raw_size > size:
        raise GceFirmwareError("TDVF metadata: the CFV section lies outside the binary")
    return hashlib.sha384(binary[data_offset : data_offset + raw_size]).hexdigest()


# --- the RTMR0 template ---------------------------------------------------------------------------


def evaluate_rtmr0_template(template: Mapping, cfv_sha384: str) -> str:
    """``RTMR0 = fold(sha384(before_cfv || cfv), after_cfv)`` (upper-case hex), where
    ``before_cfv`` is the register after the TD HOB event and ``after_cfv`` the ordered event
    digests that follow the configuration-volume event."""
    register = hashlib.sha384(
        bytes.fromhex(template["before_cfv"]) + bytes.fromhex(cfv_sha384)
    ).digest()
    for digest in template["after_cfv"]:
        register = hashlib.sha384(register + bytes.fromhex(digest)).digest()
    return register.hex().upper()


# --- the GCE vTPM PCR0 statement ------------------------------------------------------------------

# The GCE NonHostInfo technology byte (go-tpm-tools ``proto/attest``: SEV 1, SEV-ES 2, TDX 3,
# SEV-SNP 4) and the S-CRTM version string of the GCE firmware (``server/policy_constants.go``).
GCE_PCR0_TECHNOLOGIES: dict[str, int] = {"sev": 1, "sev-es": 2, "tdx": 3, "sev-snp": 4}
_GCE_SCRTM_VERSION_PREFIX = "GCE Virtual Firmware v"
_GCE_NONHOST_INFO_SIGNATURE = b"GCE NonHostInfo\x00"


def gce_pcr0(svn: int, technology: str) -> str:
    """GCE vTPM PCR0 (64 uppercase hex) for firmware SVN ``svn`` and confidential ``technology``.

    The sha256 fold, from 32 zero bytes, of the digests of the three events the GCE firmware
    extends into PCR0: ``EV_S_CRTM_VERSION`` (UTF-16LE ``"GCE Virtual Firmware v<svn>"`` with its
    NUL), ``EV_NONHOST_INFO`` (``"GCE NonHostInfo\\0"``, the technology byte, 15 zero bytes) and the
    separator (four zero bytes).
    """
    if type(svn) is not int or not 0 <= svn <= 0xFFFFFFFF:
        raise ValueError(f"gce_pcr0: svn must be a uint32, got {svn!r}")
    if technology not in GCE_PCR0_TECHNOLOGIES:
        raise ValueError(
            f"gce_pcr0: technology must be one of {sorted(GCE_PCR0_TECHNOLOGIES)}, "
            f"got {technology!r}"
        )
    events = (
        f"{_GCE_SCRTM_VERSION_PREFIX}{svn}\0".encode("utf-16-le"),
        _GCE_NONHOST_INFO_SIGNATURE
        + bytes([GCE_PCR0_TECHNOLOGIES[technology]])
        + bytes(15),
        bytes(4),
    )
    register = bytes(32)
    for event in events:
        register = hashlib.sha256(register + hashlib.sha256(event).digest()).digest()
    return register.hex().upper()
