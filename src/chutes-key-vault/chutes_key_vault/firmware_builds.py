"""The GCP firmware build model: the builds a verified Google launch endorsement names.

The build records (``SnpBuild``, ``TdxBuild``), the TDX binary's CFV check and the RTMR0 template
selection sit between ``# >>> region`` and ``# <<< region`` markers, and
``tests/unit/key_vault/test_firmware.py`` pins each region's sha256, so any change to these rules
is explicit. The endorsement verifier is chutes-attest's ``gce_endorsement`` (the same test pins its
text), and the CFV derivation and template evaluation are chutes-attest's ``gce_firmware``.
``firmware.FirmwareIndex`` keeps the verified builds in memory.
"""

# fmt: off
# isort: skip_file
from __future__ import annotations

import datetime as dt  # noqa: F401
import hashlib  # noqa: F401
from dataclasses import dataclass
from typing import Optional

from chutes_attest.gce_endorsement import (  # noqa: F401
    GCE_FIRMWARE_SVN_CODE_FLOOR,
    GCE_UEFI_FAMILY_ID,
    GceEndorsementError,
    VerifiedGceEndorsement,
    gce_endorsement_object_name,
    gce_firmware_binary_object_name,
    verify_launch_endorsement,
)
from chutes_attest.gce_firmware import (  # noqa: F401
    GceFirmwareError as GceFirmwareBundleError,
    derive_cfv_sha384,
    evaluate_rtmr0_template,
)


# >>> region builds
class FirmwareRefusal(ValueError):
    """A build Google lists that cannot be used (a malformed listing, or a binary that is not the
    build), with its code ``firmware_index_invalid``."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"GCP firmware refused ({code}): {text}")


@dataclass(frozen=True)
class SnpBuild:
    """One verified Google build (its SEV-SNP members)."""

    uefi_sha384: str
    endorsement_sha256: str
    endorsed_at: dt.datetime
    signer_not_after: dt.datetime
    svn: int
    # launch-VMSA (vCPU) count -> lower-case MEASUREMENT hex, GCE family, counts of at least 2
    measurements: tuple[tuple[int, str], ...]
    # The build's changelist number (0: none named), which the firmware floor compares.
    cl_spec: int = 0


@dataclass(frozen=True)
class SnpAdmission:
    build: SnpBuild
    vcpus: int

    def display(self) -> str:
        """The build's display line."""
        return (
            f"Google firmware {self.build.uefi_sha384}, endorsed "
            f"{self.build.endorsed_at.strftime('%Y-%m-%d')}"
        )


@dataclass(frozen=True)
class TdxBuild:
    """One verified Google build (its TDX members): the MRTDs Google endorses for any RAM size
    (``ram_gib`` 0) or one RAM size, never an early-accept entry, and the CFV derived from Google's
    binary of that build (None until the binary is verified: never admitted then)."""

    uefi_sha384: str
    endorsement_sha256: str
    endorsed_at: dt.datetime
    signer_not_after: dt.datetime
    svn: int
    mrtds: tuple[tuple[int, str], ...]  # (ram_gib, lower-case MRTD hex)
    cfv_sha384: Optional[str]
    cl_spec: int = 0


@dataclass(frozen=True)
class TdxAdmission:
    build: TdxBuild
    mrtd: str

    def display(self) -> str:
        return (
            f"Google firmware {self.build.uefi_sha384}, endorsed "
            f"{self.build.endorsed_at.strftime('%Y-%m-%d')} (TDX MRTD {self.mrtd[:16]}…)"
        )
# <<< region builds


# >>> region build-of
def _snp_build(verified: VerifiedGceEndorsement) -> Optional[SnpBuild]:
    snp = verified.snp
    if snp is None or snp.family_id != GCE_UEFI_FAMILY_ID:
        return None
    rows, seen = [], {}
    for vcpus, value in snp.measurements:
        if vcpus < 2:  # key 1 selects Google's SVSM value; key 0 none
            continue
        if value in seen:
            raise FirmwareRefusal(
                "firmware_index_invalid",
                f"build {verified.uefi_sha384} lists one measurement under two vCPU keys",
            )
        seen[value] = vcpus
        rows.append((vcpus, value))
    if not rows:
        return None
    return SnpBuild(
        uefi_sha384=verified.uefi_sha384,
        endorsement_sha256=verified.endorsement_sha256,
        endorsed_at=verified.timestamp,
        signer_not_after=verified.signer_not_after,
        svn=snp.svn,
        measurements=tuple(rows),
        cl_spec=verified.cl_spec,
    )


def _tdx_build(verified: VerifiedGceEndorsement, cfv_sha384: Optional[str]) -> Optional[TdxBuild]:
    tdx = verified.tdx
    if tdx is None:
        return None
    rows = []
    for entry in tdx.measurements:
        if entry.early_accept:  # an early-accept MRTD is never admitted
            continue
        row = (entry.ram_gib, entry.mrtd)
        if row in rows:
            raise FirmwareRefusal(
                "firmware_index_invalid", f"build {verified.uefi_sha384} lists one TDX MRTD twice"
            )
        rows.append(row)
    if not rows:
        return None
    return TdxBuild(
        uefi_sha384=verified.uefi_sha384,
        endorsement_sha256=verified.endorsement_sha256,
        endorsed_at=verified.timestamp,
        signer_not_after=verified.signer_not_after,
        svn=tdx.svn,
        mrtds=tuple(rows),
        cfv_sha384=cfv_sha384,
        cl_spec=verified.cl_spec,
    )
# <<< region build-of


# >>> region binary-cfv
def binary_cfv(binary: bytes, uefi_sha384: str) -> str:
    """The CFV of Google's binary of build ``uefi_sha384``: the binary must hash (SHA-384) to the
    endorsed digest; its TDVF layout then names exactly one CFV section."""
    if hashlib.sha384(binary).hexdigest() != uefi_sha384:
        raise FirmwareRefusal("firmware_index_invalid", f"the binary is not build {uefi_sha384[:16]}…")
    try:
        return derive_cfv_sha384(binary)
    except GceFirmwareBundleError as exc:
        raise FirmwareRefusal("firmware_index_invalid", f"build {uefi_sha384[:16]}…: {exc}") from None
# <<< region binary-cfv


# >>> region select-rtmr0
@dataclass(frozen=True)
class Rtmr0Selection:
    """The admitted build and the RTMR0 values accepted on it: ``values[0]`` is the base
    template's, ``values[n]`` the n-th signed ACPI-variant alternative's, each at that build's CFV;
    ``matched`` is the index the observed RTMR0 equals, or None."""

    admission: TdxAdmission
    values: tuple
    matched: Optional[int]


def select_rtmr0(admissions, templates, observed_rtmr0: Optional[str]) -> Rtmr0Selection:
    """The admitted build and template whose value equals the observed RTMR0 (builds that share an
    MRTD differ in the CFV only; ``templates`` = [the base template, *its signed ACPI-variant
    alternatives]), else the newest build with no match: the verifier's exact RTMR0 compare then
    decides. Values are exact, one per signed template: no pattern."""
    observed = str(observed_rtmr0 or "").upper()
    selections = []
    for admission in admissions:
        values = tuple(evaluate_rtmr0_template(template, admission.build.cfv_sha384) for template in templates)
        matched = values.index(observed) if observed in values else None
        selections.append(Rtmr0Selection(admission, values, matched))
    return next((item for item in selections if item.matched is not None), selections[0])
# <<< region select-rtmr0
