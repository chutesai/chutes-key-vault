"""Dependency-free AMD SEV-SNP attestation report parser (1184-byte report, versions 2, 3 and 5).

The signed body is decoded by the SNP policy module (``snp_policy.extract_report_fields``), so
this parser and the policy read the same fields. Only the layouts in ``SUPPORTED_REPORT_VERSIONS``
(AMD SEV-SNP ABI specification 56860, rev 1.59) are parsed; any other version is refused rather
than read as a known layout.
"""

import struct
from dataclasses import dataclass
from typing import Optional

from chutes_attest.quote import QuoteParseError

from .snp_policy import (
    SUPPORTED_REPORT_VERSIONS,
    SnpReportFields,
    extract_report_fields,
)

SNP_REPORT_SIZE = 1184
_OFF_VERSION = 0x00
_OFF_POLICY = 0x08
_OFF_VMPL = 0x30
_OFF_REPORT_DATA = 0x50
_OFF_MEASUREMENT = 0x90
_OFF_HOST_DATA = 0xC0
_OFF_ID_KEY_DIGEST = 0xE0
_OFF_REPORTED_TCB = 0x180
_OFF_CHIP_ID = 0x1A0
_OFF_SIGNATURE = (
    0x2A0  # R(72) || S(72) || reserved; ECDSA-P384, components little-endian
)
_SIGNED_END = _OFF_SIGNATURE  # signature covers report[0x00:0x2A0]
_POLICY_DEBUG_BIT = 19


@dataclass(frozen=True)
class ParsedSnpReport:
    version: int
    policy: int
    vmpl: int
    reported_tcb: int
    report_data: str  # 128 hex chars (64 bytes)
    measurement: str  # 96 hex chars (48 bytes), uppercase
    host_data: str
    id_key_digest: str
    chip_id: str
    signature_r: bytes
    signature_s: bytes
    signed_data: bytes
    # The whole signed body as snp_policy parses it (None only for hand-built objects).
    fields: Optional[SnpReportFields] = None

    @property
    def nonce(self) -> str:
        """report_data[0:32] as hex: the tagged slot bound to the caller's nonce.

        REPORTDATA = slot (32 bytes) || sha256(server certificate public key), as on TDX.
        """
        return self.report_data[:64].lower()

    @property
    def cert_hash(self) -> str:
        return self.report_data[64:128].lower()

    @property
    def debug_enabled(self) -> bool:
        return bool(self.policy & (1 << _POLICY_DEBUG_BIT))

    @property
    def reported_tcb_parts(self) -> dict[str, int]:
        return {
            "bootloader": self.reported_tcb & 0xFF,
            "tee": (self.reported_tcb >> 8) & 0xFF,
            "snp": (self.reported_tcb >> 48) & 0xFF,
            "microcode": (self.reported_tcb >> 56) & 0xFF,
        }


def parse_snp_report(report_bytes: bytes) -> ParsedSnpReport:
    """Parse a raw SNP attestation report. Raises QuoteParseError on any structural problem."""
    if len(report_bytes) < SNP_REPORT_SIZE:
        raise QuoteParseError(
            f"SNP report too short: {len(report_bytes)} bytes (need >= {SNP_REPORT_SIZE})"
        )
    try:
        fields = extract_report_fields(report_bytes)
        version = struct.unpack_from("<I", report_bytes, _OFF_VERSION)[0]
        policy = struct.unpack_from("<Q", report_bytes, _OFF_POLICY)[0]
        vmpl = struct.unpack_from("<I", report_bytes, _OFF_VMPL)[0]
        reported_tcb = struct.unpack_from("<Q", report_bytes, _OFF_REPORTED_TCB)[0]
    except (
        ValueError,
        struct.error,
    ) as exc:  # pragma: no cover - guarded by length check
        raise QuoteParseError(f"Failed to parse SNP report header: {exc}") from exc
    # Only the known layouts are parsed; the policy's report_version row is the second gate.
    if version not in SUPPORTED_REPORT_VERSIONS:
        raise QuoteParseError(
            f"Unsupported SNP report version {version} "
            f"(accepted versions: {sorted(SUPPORTED_REPORT_VERSIONS)})"
        )

    sig = report_bytes[_OFF_SIGNATURE : _OFF_SIGNATURE + 512]
    return ParsedSnpReport(
        version=version,
        policy=policy,
        vmpl=vmpl,
        reported_tcb=reported_tcb,
        report_data=report_bytes[_OFF_REPORT_DATA : _OFF_REPORT_DATA + 64]
        .hex()
        .upper(),
        measurement=report_bytes[_OFF_MEASUREMENT : _OFF_MEASUREMENT + 48]
        .hex()
        .upper(),
        host_data=report_bytes[_OFF_HOST_DATA : _OFF_HOST_DATA + 32].hex().upper(),
        id_key_digest=report_bytes[_OFF_ID_KEY_DIGEST : _OFF_ID_KEY_DIGEST + 48]
        .hex()
        .upper(),
        chip_id=report_bytes[_OFF_CHIP_ID : _OFF_CHIP_ID + 64].hex().upper(),
        signature_r=sig[0:72],
        signature_s=sig[72:144],
        signed_data=report_bytes[0:_SIGNED_END],
        fields=fields,
    )
