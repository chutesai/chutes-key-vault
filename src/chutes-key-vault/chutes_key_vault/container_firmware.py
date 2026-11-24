"""The GCP container firmware floor: its grammar, its code floors and the manifest substitution.

``Floor``, ``parse_floor``, the code floors, ``gce_pcr0``, ``Admission``, ``_eligible`` and
``substitute`` sit between ``# >>> region`` and ``# <<< region`` markers, and
``tests/unit/key_vault/test_firmware.py`` pins each region's sha256, so any change to these rules
is explicit. ``fw`` is the build model (``firmware_builds``); ``firmware.py`` runs the
admission over the service's in-memory index.
"""

# fmt: off
# isort: skip_file
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import re
from dataclasses import dataclass
from typing import Optional

from chutes_key_vault import firmware_builds as fw


# >>> region constants
FLOOR_KEY = "firmware_floor"
FLOOR_SCHEMA = "chutes.gcp-firmware-floor.v1"
SUBSTITUTION_SCHEMA = "chutes.container-firmware-substitution.v1"
# The code floors: Google's build 53c558fe, endorsed 2026-05-21, changelist 919307640.
CL_SPEC_CODE_FLOOR = 919307640
ENDORSED_AT_CODE_FLOOR = dt.datetime(2026, 5, 21, tzinfo=dt.timezone.utc)
MAX_DENIED_BUILDS = 256
_COMMON_KEYS = frozenset({"schema", "min_cl_spec", "min_svn", "denied_builds", "reference_uefi_sha384"})
_SNP_KEYS = _COMMON_KEYS | {"vcpus"}
_TDX_KEYS = _COMMON_KEYS | {"rtmr0_template"}
_TDX_OPTIONAL = frozenset({"rtmr0_alternatives"})
_TEMPLATE_KEYS = frozenset({"profile_id", "profile_sha256", "before_cfv", "after_cfv"})
_HEX96 = re.compile(r"[0-9a-f]{96}")
_HEX96_ANY = re.compile(r"[0-9a-fA-F]{96}")
_HEX64_ANY = re.compile(r"[0-9a-fA-F]{64}")
_VCPU_NAME = re.compile(r"-([1-9][0-9]*)vcpu(?:-|$)")
_UINT32_MAX = 0xFFFFFFFF
_UINT64_MAX = (1 << 64) - 1
MAX_TEMPLATE_EVENTS = 32
MAX_RTMR0_ALTERNATIVES = 8
# GCE's PCR0 statement: the sha256 fold of EV_S_CRTM_VERSION "GCE Virtual Firmware v<svn>",
# EV_NONHOST_INFO "GCE NonHostInfo\0" + the technology byte + 15 zero bytes, and the separator.
_GCE_SCRTM_VERSION_PREFIX = "GCE Virtual Firmware v"
_GCE_NONHOST_INFO_SIGNATURE = b"GCE NonHostInfo\x00"
# The NonHostInfo technology byte (go-tpm-tools proto/attest: SEV 1, SEV-ES 2, TDX 3, SEV-SNP 4).
_GCE_PCR0_TECHNOLOGY = {"sev": 1, "sev-es": 2, "tdx": 3, "sev-snp": 4}
# <<< region constants


# >>> region floor
class ContainerFirmwareRefusal(ValueError):
    """A refusal of the firmware floor path with its code: ``firmware_unendorsed``,
    ``firmware_vcpu_mismatch``, ``firmware_below_floor``, ``firmware_denied``,
    ``firmware_floor_invalid`` or ``firmware_pcr0_pinned``."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"GCP firmware refused ({code}): {text}")


def _invalid(text: str) -> ContainerFirmwareRefusal:
    return ContainerFirmwareRefusal("firmware_floor_invalid", text)


@dataclass(frozen=True)
class Floor:
    """One signed ``firmware_floor`` block."""

    tee: str
    min_cl_spec: int
    min_svn: int
    denied_builds: frozenset
    reference_uefi_sha384: str
    vcpus: Optional[int] = None
    templates: tuple = ()  # TDX: (the base template, *its alternatives)

    def raised_by(self, current: "Floor") -> "Floor":
        """The larger changelist and SVN floors and the union of the denied builds; the vCPU
        count, the templates and the reference build stay this floor's."""
        return Floor(
            tee=self.tee,
            min_cl_spec=max(self.min_cl_spec, current.min_cl_spec),
            min_svn=max(self.min_svn, current.min_svn),
            denied_builds=self.denied_builds | current.denied_builds,
            reference_uefi_sha384=self.reference_uefi_sha384,
            vcpus=self.vcpus,
            templates=self.templates,
        )

    def document(self) -> dict:
        return {"min_cl_spec": self.min_cl_spec, "min_svn": self.min_svn,
                "denied_builds": sorted(self.denied_builds)}

    def refusal(self, build) -> Optional[str]:
        """``firmware_denied``, ``firmware_below_floor`` or None for an index build."""
        if build.uefi_sha384 in self.denied_builds:
            return "firmware_denied"
        cl_spec = getattr(build, "cl_spec", 0)
        if (
            type(cl_spec) is not int
            or cl_spec <= 0
            or cl_spec < max(CL_SPEC_CODE_FLOOR, self.min_cl_spec)
            or build.svn < max(fw.GCE_FIRMWARE_SVN_CODE_FLOOR, self.min_svn)
            or build.endorsed_at < ENDORSED_AT_CODE_FLOOR
        ):
            return "firmware_below_floor"
        return None


def _uint(value, name: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _invalid(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _template(value, name: str) -> dict:
    if (
        not isinstance(value, dict)
        or set(value) != _TEMPLATE_KEYS
        or not isinstance(value["profile_id"], str)
        or not 1 <= len(value["profile_id"]) <= 128
        or not isinstance(value["profile_sha256"], str)
        or not _HEX64_ANY.fullmatch(value["profile_sha256"])
        or not isinstance(value["before_cfv"], str)
        or not _HEX96_ANY.fullmatch(value["before_cfv"])
        or not isinstance(value["after_cfv"], list)
        or not 1 <= len(value["after_cfv"]) <= MAX_TEMPLATE_EVENTS
        or any(not isinstance(item, str) or not _HEX96_ANY.fullmatch(item) for item in value["after_cfv"])
    ):
        raise _invalid(f"{name} is not an RTMR0 template {{profile_id, profile_sha256, before_cfv, after_cfv}}")
    return value


def _template_key(template) -> tuple:
    return (template["before_cfv"].upper(), tuple(item.upper() for item in template["after_cfv"]))


def parse_floor(document) -> Optional[Floor]:
    """The signed manifest document's ``firmware_floor`` (None when absent), checked against the
    rest of the document: a ``provider: gcp`` manifest of the block's TEE; on SEV-SNP the vCPU count
    is the served pin's (``exact_pin.gcp_firmware.vcpus``) and the image's ``-<n>vcpu``; on
    TDX the templates are the served pin's when it names them. ``firmware_floor_invalid``
    otherwise."""
    if not isinstance(document, dict) or FLOOR_KEY not in document:
        return None
    block = document[FLOOR_KEY]
    tee = document.get("tee_type")
    if document.get("provider") != "gcp" or tee not in ("sev-snp", "tdx"):
        raise _invalid("a firmware floor is valid only in a provider gcp SEV-SNP or TDX manifest")
    if document.get("gpu") is not None:
        raise _invalid("a GPU manifest takes no firmware floor")
    if not isinstance(block, dict):
        raise _invalid("firmware_floor is not an object")
    required = _SNP_KEYS if tee == "sev-snp" else _TDX_KEYS
    optional = frozenset() if tee == "sev-snp" else _TDX_OPTIONAL
    if not required <= set(block) or set(block) - required - optional:
        raise _invalid(f"firmware_floor carries exactly {sorted(required)}"
                       + (f" and optionally {sorted(optional)}" if optional else ""))
    if block["schema"] != FLOOR_SCHEMA:
        raise _invalid(f"firmware_floor.schema is not {FLOOR_SCHEMA}")
    min_cl_spec = _uint(block["min_cl_spec"], "firmware_floor.min_cl_spec", minimum=1, maximum=_UINT64_MAX)
    min_svn = _uint(block["min_svn"], "firmware_floor.min_svn", minimum=fw.GCE_FIRMWARE_SVN_CODE_FLOOR,
                    maximum=_UINT32_MAX)
    denied = block["denied_builds"]
    if (
        not isinstance(denied, list)
        or len(denied) > MAX_DENIED_BUILDS
        or any(not isinstance(item, str) or not _HEX96.fullmatch(item) for item in denied)
        or len(set(denied)) != len(denied)
    ):
        raise _invalid("firmware_floor.denied_builds lists distinct lower-case 96-hex UEFI digests")
    reference = block["reference_uefi_sha384"]
    if not isinstance(reference, str) or not _HEX96.fullmatch(reference):
        raise _invalid("firmware_floor.reference_uefi_sha384 is a lower-case 96-hex UEFI digest")
    pin = document.get("exact_pin") if isinstance(document.get("exact_pin"), dict) else {}
    served = pin.get("gcp_firmware") if isinstance(pin.get("gcp_firmware"), dict) else {}
    if tee == "sev-snp":
        vcpus = _uint(block["vcpus"], "firmware_floor.vcpus", minimum=2, maximum=1024)
        if "vcpus" in served and served["vcpus"] != vcpus:
            raise _invalid("firmware_floor.vcpus is not the served pin's vCPU count")
        names = [document.get(key) for key in ("image", "measurement_name")]
        counts = {int(match.group(1)) for name in names if isinstance(name, str)
                  for match in [_VCPU_NAME.search(name)] if match}
        if counts and counts != {vcpus}:
            raise _invalid("firmware_floor.vcpus is not the image's vCPU count")
        if served.get("acceptance") not in (None, "endorsed"):
            raise _invalid("a firmware floor rides only on an endorsed served pin")
        return Floor(tee, min_cl_spec, min_svn, frozenset(denied), reference, vcpus=vcpus)
    template = _template(block["rtmr0_template"], "firmware_floor.rtmr0_template")
    alternatives = block.get("rtmr0_alternatives", None)
    if alternatives is not None:
        if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= MAX_RTMR0_ALTERNATIVES:
            raise _invalid(f"firmware_floor.rtmr0_alternatives lists 1 to {MAX_RTMR0_ALTERNATIVES} templates")
        alternatives = [_template(item, "firmware_floor.rtmr0_alternatives[]") for item in alternatives]
    templates = (template, *(alternatives or []))
    keys = [_template_key(item) for item in templates]
    if len(set(keys)) != len(keys):
        raise _invalid("firmware_floor repeats an RTMR0 template")
    if "gcp_rtmr0_template" in pin:
        served_keys = [_template_key(pin["gcp_rtmr0_template"]),
                       *(_template_key(item) for item in pin.get("gcp_rtmr0_alternatives") or [])]
        if served_keys != keys:
            raise _invalid("firmware_floor's RTMR0 templates are not the served pin's")
    return Floor(tee, min_cl_spec, min_svn, frozenset(denied), reference, templates=templates)
# <<< region floor


# >>> region gce-pcr0
def gce_pcr0(svn: int, technology: str) -> str:
    """GCE vTPM PCR0 (64 upper hex) for firmware SVN ``svn``."""
    if type(svn) is not int or not 0 <= svn <= _UINT32_MAX or technology not in _GCE_PCR0_TECHNOLOGY:
        raise ValueError("gce_pcr0 takes a uint32 SVN and a GCE technology")
    events = (
        f"{_GCE_SCRTM_VERSION_PREFIX}{svn}\0".encode("utf-16-le"),
        _GCE_NONHOST_INFO_SIGNATURE + bytes([_GCE_PCR0_TECHNOLOGY[technology]]) + bytes(15),
        bytes(4),
    )
    register = bytes(32)
    for event in events:
        register = hashlib.sha256(register + hashlib.sha256(event).digest()).digest()
    return register.hex().upper()
# <<< region gce-pcr0


# >>> region admission
@dataclass(frozen=True)
class Admission:
    """The admitted build and the values substituted into the manifest."""

    tee: str
    build: object  # fw.SnpBuild or fw.TdxBuild
    value: str  # the admitted MEASUREMENT or MRTD (lower hex)
    endorsement: bytes
    floor: Floor
    rtmr0_values: tuple = ()

    def display(self) -> str:
        return (
            f"Google firmware {self.build.uefi_sha384[:16]}…, endorsed "
            f"{self.build.endorsed_at.strftime('%Y-%m-%d')} (SVN {self.build.svn}, changelist "
            f"{self.build.cl_spec}): accepted by the firmware floor (changelist >= "
            f"{max(CL_SPEC_CODE_FLOOR, self.floor.min_cl_spec)}, SVN >= "
            f"{max(fw.GCE_FIRMWARE_SVN_CODE_FLOOR, self.floor.min_svn)})"
        )


def _eligible(floor: Floor, builds):
    reasons = {}
    for build in builds:
        reasons[build] = floor.refusal(build)
    allowed = [build for build in builds if reasons[build] is None]
    if allowed:
        return sorted(allowed, key=lambda build: build.cl_spec, reverse=True)
    code = "firmware_denied" if "firmware_denied" in reasons.values() else "firmware_below_floor"
    raise ContainerFirmwareRefusal(code, f"Google endorses this firmware only below the floor or as a "
                                         f"denied build ({', '.join(b.uefi_sha384[:16] for b in builds)})")
# <<< region admission


# >>> region substitute
def substitute(document: dict, admission: Admission) -> dict:
    """The signed manifest with the admitted firmware values (only those keys change)."""
    effective = copy.deepcopy(document)
    if admission.tee == "sev-snp":
        snp = effective["snp"]
        pcrs = snp.setdefault("vtpm_pcrs", {})
        if "0" in pcrs:
            # The signed manifest's own PCR0 is never overwritten.
            raise ContainerFirmwareRefusal("firmware_pcr0_pinned",
                                           "the signed manifest pins PCR0 itself; refusing to substitute")
        snp["measurement"] = admission.value.upper()
        pcrs["0"] = gce_pcr0(admission.build.svn, "sev-snp")
    else:
        measurements = effective["measurements"]
        measurements["mrtd"] = admission.value.upper()
        measurements["rtmr0"] = admission.rtmr0_values[0]
        if len(admission.rtmr0_values) > 1:
            measurements["rtmr0_alternatives"] = list(admission.rtmr0_values[1:])
        else:
            measurements.pop("rtmr0_alternatives", None)
    changed = _changed_paths(document, effective)
    allowed = ({("snp", "measurement"), ("snp", "vtpm_pcrs", "0")} if admission.tee == "sev-snp"
               else {("measurements", "mrtd"), ("measurements", "rtmr0"), ("measurements", "rtmr0_alternatives")})
    if not changed <= allowed:
        raise ContainerFirmwareRefusal("firmware_floor_invalid", f"the substitution changed {sorted(changed)}")
    return effective


def _changed_paths(old, new, prefix=()) -> set:
    if isinstance(old, dict) and isinstance(new, dict):
        paths = set()
        for key in set(old) | set(new):
            if key not in old or key not in new:
                paths.add((*prefix, key))
            else:
                paths |= _changed_paths(old[key], new[key], (*prefix, key))
        return paths
    return set() if old == new else {prefix}
# <<< region substitute
