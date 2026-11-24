"""AMD SEV-SNP verification policy: report parsing and floor checks.

The module imports only the standard library.  Certificates, CRLs and signatures never reach it:
callers pass already-authenticated facts as plain strings (``matched_model``,
``vcek_product_name``) and turn the returned ``PolicyCheck`` results into their own diagnostics.

Report layout (AMD SEV-SNP ABI specification 56860 rev 1.59, Table 27).  Only the signed body
(bytes ``0x000..0x29F``) is parsed; the caller verifies the signature at ``0x2A0``.

    offset  size  field                      version   notes
    0x000   4     VERSION                    all       2, 3 and 5 are accepted (see below)
    0x004   4     GUEST_SVN                  all
    0x008   8     POLICY                     all       bit 19 = DEBUG (never accepted)
    0x030   4     VMPL                       all       0..3 guest-requested; 0xFFFFFFFF host-requested
    0x038   8     CURRENT_TCB                all       TCB_VERSION of the running firmware
    0x040   8     PLATFORM_INFO              all       Table 28 bits (below)
    0x048   4     signing-key word           all       bit0 AUTHOR_KEY_EN, bit1 MASK_CHIP_KEY,
                                                       bits 4:2 SIGNING_KEY (0 VCEK, 1 VLEK,
                                                       2 chip-secret VCEK, 7 none)
    0x050   64    REPORT_DATA                all
    0x090   48    MEASUREMENT                all       SHA-384 launch digest
    0x0C0   32    HOST_DATA                  all       hypervisor-provided at launch
    0x0E0   48    ID_KEY_DIGEST              all
    0x110   48    AUTHOR_KEY_DIGEST          all
    0x180   8     REPORTED_TCB               all       the TCB the signing VCEK was derived for
    0x188   3     CPUID_FAM_ID/MOD_ID/STEP   >= 3      None below version 3
    0x1A0   64    CHIP_ID                    all       zero when MaskChipId is set
    0x1E0   8     COMMITTED_TCB              all
    0x1E8   3     CURRENT build/minor/major  all
    0x1EC   3     COMMITTED build/minor/major all
    0x1F0   8     LAUNCH_TCB                 all       CommittedTcb at launch/import
    0x1F8   8     LAUNCH_MIT_VECTOR          >= 5      None below version 5 ("unavailable evidence")
    0x200   8     CURRENT_MIT_VECTOR         >= 5      None below version 5
    0x220   96    CURRENT/LAUNCH/COMMITTED_ETCB  6     not parsed (version 6 is not accepted)
Report versions.  Only ``SUPPORTED_REPORT_VERSIONS`` (2, 3 and 5) are accepted; version 5 is the
first that carries the mitigation vectors.  Version 4 (56860 rev 1.56/1.57) and version 6 (rev
1.59, extended-TCB fields and the chip-secret VCEK encoding) are refused, so an unknown layout is
never read as a known one.

TCB_VERSION layouts (56860 rev 1.59 section 2.3).  Genoa, Siena and Milan (family 19h, Table 5)
pack ``bootloader`` in byte 0, ``tee`` in byte 1, ``snp`` in byte 6 and ``microcode`` in byte 7:
the four-component floor grammar ``TCB_COMPONENTS``.  Turin (family 1Ah, Table 4) adds an
``fmc`` SPL in byte 0 and moves bootloader/tee/snp to bytes 1/2/3 with microcode in byte 7: the
five-component grammar ``TURIN_TCB_COMPONENTS`` (its VCEK carries the matching fmcSPL extension,
AMD 57230 rev 1.05 Table 11).  The grammar follows the processor model (``tcb_components``): a
Turin pin, baseline row or floor carries exactly the five components and a Genoa, Siena or Milan
one exactly the four.  Venice (Table 3) drops bootloader and microcode from TCB_VERSION entirely;
that three-component layout is not supported, so ``tcb_parts`` returns ``None`` for it and the
``tcb_layout`` check fails closed.

Processor model (AMD 57230 rev 1.05 section 1.5, Table 4).  KDS names the product from CPUID
Family (Extended Family + Family) and Extended Model: family 19h extended model 0h is Milan, 1h
Genoa and Ah Siena, family 1Ah extended model 0h or 1h is Turin.  Report versions 3 and later
carry those values signed at 0x188/0x189 (56860 Table 27: CPUID_FAM_ID is the combined family,
CPUID_MOD_ID the combined Extended Model and Model, so the extended model is its high nibble).
``processor_model_from_cpuid`` maps them to the processor model a pin names and returns ``None``
for every other family or extended model (Venice 1Ah/5h, any unknown family): no layout, root or
floor exists for those.  56860 rev 1.59 Table 4 names "Family 1Ah and Models 90h-AFh and Models
C0h-CFh", which matches no shipping Turin part (EPYC 9005 reports family 1Ah model 02h, Turin Dense
model 11h); the KDS product naming of 57230 is applied and those models are refused.

Siena (EPYC 8004, family 19h models A0h-AFh).  57230 Table 4 names the product "Siena"; its note
2 says Siena "uses the same root keys as the Genoa design and therefore uses Genoa ARK and ASK
certificates to issue VCEK certificates".  AMD KDS serves Siena as Genoa: ``/vcek/v1/Siena/``
answers 404, and a Siena VCEK is served under ``/vcek/v1/Genoa/``, names productName ``Genoa`` and
chains to ARK-Genoa.  ``kds_product_name`` maps Siena to Genoa for the KDS paths, the VCEK
productName and the pinned root; a VCEK naming product ``Siena`` fails closed.  The AMD root and
the VCEK productName do not tell Siena from Genoa; the signed CPUID does.  No signed field tells
Siena from Bergamo (EPYC 97x4): AMD 57926 rev 1.05 Tables 2 and 3 list one CPUID, 00AA0F02h, for
both, so a Siena pin admits any family 19h model A0h-AFh part whose VCEK chains to ARK-Genoa,
Bergamo included.

The ``processor_model`` check requires the family of the VCEK productName to equal the pin
model's KDS product, the matched AMD root to be the pin model's (the root pinned for its KDS
product; both facts authenticated by the caller) and the signed CPUID to agree with the pin's
model (``cpuid_matches_model``): a Turin or Siena pin needs a report of version 3 or later whose
CPUID maps to it; a Genoa pin needs a CPUID that maps to Genoa whenever the report carries one; a
Milan pin needs CPUID family 19h whenever the report carries CPUID (its own root tells it apart).
A version-2 report carries no CPUID and keeps the chain binding alone under a Genoa or Milan pin,
so a Siena chip's version-2 report is not told from a Genoa one there (it then meets Genoa's
floors or fails them); it never satisfies a Siena pin.

Floors.  The effective floor for a pin is the component-wise maximum of the platform baseline the
caller passes (a row of ``SNP_PLATFORM_BASELINES`` or a stricter one) and the pin's own
``min_tcb``.  It is applied component-wise to REPORTED, COMMITTED, CURRENT and LAUNCH TCB
independently: no ordering, equality or packed-integer comparison among the four values is
required, so provisional firmware updates and pending commits pass as long as every value meets
the floor.  Every floor value is an SVN byte in 0..255 with a recorded ``basis``; a 32-bit
microcode patch identifier is never a floor.  The AMD-SB-3020 requirement is expressed only
through the verified mitigation vectors (bit 1, ``MITIGATION_SB_3020 = 0x2``, on family 19h;
the bulletin gives Turin bit 0) that firmware sets after SNP_VERIFY_MITIGATION, never through
``min_tcb.microcode``.  A field a report version does not define is ``None`` and counts as
unavailable evidence: a predicate that needs it fails rather than treating the missing field as
zero.

PLATFORM_INFO (56860 rev 1.59, Table 28): bit 0 SMT_EN, 1 TSME_EN, 2 ECC_EN, 3 RAPL_DIS,
4 CIPHERTEXT_HIDING_DRAM_EN, 5 ALIAS_CHECK_COMPLETE (CVE-2024-21944 mitigation),
6 IOMMU_WRITE_SAFE (CVE-2023-20585 hardware fix), 7 TIO_EN, 63:8 reserved.  The policy is a
pair of masks on the baseline (required bits, forbidden bits); every bit is parsed and
exposed, only the masks are enforced (side channels are outside the threat model).

Host identity.  ``chip_id``, ``host_data``, ``author_key_digest`` and the signing-key flags are
exposed; ``chip_id_binding`` is evaluated only when a caller supplies an expectation.  SNP
evidence therefore attests code identity and policy, not a particular host, as on TDX.

Platform tables.  The SNP launch digest covers OVMF, the vCPU count and type, the kernel, the
initrd and the command line; host-generated ACPI/AML, SMBIOS, e820 and PCI topology reach the guest
over fw_cfg unmeasured, whereas TDX folds them into RTMR0.  ``platform_tables_measured`` states
that per TEE type so no caller claims a measurement that does not exist.
"""

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

SNP_POLICY_MODULE_VERSION = 3
SNP_ABI_DOCUMENT = "AMD 56860"
SNP_ABI_REVISION_RECONCILED: Optional[str] = "1.59"
# The VCEK certificate and KDS interface specification (product naming, VCEK extensions).
SNP_VCEK_DOCUMENT = "AMD 57230"
SNP_VCEK_REVISION_RECONCILED = "1.05"

SNP_REPORT_SIZE = 1184
SNP_SIGNED_REPORT_SIZE = 0x2A0

SUPPORTED_REPORT_VERSIONS: FrozenSet[int] = frozenset({2, 3, 5})
REPORT_VERSION_FIELDS: Dict[int, FrozenSet[str]] = {
    2: frozenset(),
    3: frozenset({"cpuid"}),
    5: frozenset({"cpuid", "mitigation_vectors"}),
}

POLICY_DEBUG_BIT = 19

# PLATFORM_INFO bits (56860 rev 1.59, Table 28).
PLATFORM_INFO_SMT_EN = 1 << 0
PLATFORM_INFO_TSME_EN = 1 << 1
PLATFORM_INFO_ECC_EN = 1 << 2
PLATFORM_INFO_RAPL_DIS = 1 << 3
PLATFORM_INFO_CIPHERTEXT_HIDING_EN = 1 << 4
PLATFORM_INFO_ALIAS_CHECK_COMPLETE = 1 << 5
PLATFORM_INFO_IOMMU_WRITE_SAFE = 1 << 6
PLATFORM_INFO_TIO_EN = 1 << 7
PLATFORM_INFO_BIT_NAMES: Dict[int, str] = {
    PLATFORM_INFO_SMT_EN: "SMT_EN",
    PLATFORM_INFO_TSME_EN: "TSME_EN",
    PLATFORM_INFO_ECC_EN: "ECC_EN",
    PLATFORM_INFO_RAPL_DIS: "RAPL_DIS",
    PLATFORM_INFO_CIPHERTEXT_HIDING_EN: "CIPHERTEXT_HIDING_EN",
    PLATFORM_INFO_ALIAS_CHECK_COMPLETE: "ALIAS_CHECK_COMPLETE",
    PLATFORM_INFO_IOMMU_WRITE_SAFE: "IOMMU_WRITE_SAFE",
    PLATFORM_INFO_TIO_EN: "TIO_EN",
}

# Signing-key word at 0x48 (56860 rev 1.59, Table 27).
AUTHOR_KEY_EN = 1 << 0
MASK_CHIP_KEY = 1 << 1
SIGNING_KEY_SHIFT = 2
SIGNING_KEY_MASK = 0b111
SIGNING_KEY_VCEK = 0
SIGNING_KEY_VLEK = 1
SIGNING_KEY_CSVCEK = 2
SIGNING_KEY_NONE = 7
SIGNING_KEY_NAMES: Dict[int, str] = {
    SIGNING_KEY_VCEK: "VCEK",
    SIGNING_KEY_VLEK: "VLEK",
    SIGNING_KEY_CSVCEK: "CSVCEK",
    SIGNING_KEY_NONE: "NONE",
}

# Mitigation-vector bit that firmware sets once the AMD-SB-3020 mitigation is verified on
# family 19h (Milan/Genoa).  AMD-SB-3020 gives Turin bit 0 (mask 0x1) for the same CVE.
MITIGATION_SB_3020 = 0x2

# The family-19h (Milan/Genoa/Siena) floor grammar; Turin's five-component grammar adds ``fmc``.
TCB_COMPONENTS: Tuple[str, ...] = ("bootloader", "tee", "snp", "microcode")
TURIN_TCB_COMPONENTS: Tuple[str, ...] = ("fmc", "bootloader", "tee", "snp", "microcode")
# Byte positions inside TCB_VERSION per processor model (56860 rev 1.59, section 2.3: Table 5
# for Genoa/Siena/Milan, Table 4 for Turin), in structure order.  Venice (Table 3, three
# components) has no row and fails ``tcb_layout``.
TCB_LAYOUTS: Dict[str, Dict[str, int]] = {
    "Milan": {"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7},
    "Genoa": {"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7},
    "Siena": {"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7},
    "Turin": {"fmc": 0, "bootloader": 1, "tee": 2, "snp": 3, "microcode": 7},
}

# Report CPUID_FAM_ID / high nibble of CPUID_MOD_ID -> processor model (AMD 57230 rev 1.05,
# Table 4; AMD 57926 rev 1.05 Tables 2-3 for Siena and Bergamo).  Venice (1Ah/5h) is absent.
CPUID_FAMILY_19H = 0x19
CPUID_FAMILY_1AH = 0x1A
CPUID_PROCESSOR_MODELS: Dict[Tuple[int, int], str] = {
    (CPUID_FAMILY_19H, 0x0): "Milan",
    (CPUID_FAMILY_19H, 0x1): "Genoa",
    (CPUID_FAMILY_19H, 0xA): "Siena",
    (CPUID_FAMILY_1AH, 0x0): "Turin",
    (CPUID_FAMILY_1AH, 0x1): "Turin",
}
PROCESSOR_MODEL_CPUID_FAMILIES: Dict[str, int] = {
    "Milan": CPUID_FAMILY_19H,
    "Genoa": CPUID_FAMILY_19H,
    "Siena": CPUID_FAMILY_19H,
    "Turin": CPUID_FAMILY_1AH,
}
# The AMD KDS product of a processor model whose VCEKs another product issues (57230: the
# ``/vcek/v1/{product}/`` path, the VCEK productName family and the ARK of the chain); every
# other model is its own product.  AMD KDS serves Siena as Genoa (57230 Table 4 note 2).
KDS_PRODUCT_NAMES: Dict[str, str] = {"Siena": "Genoa"}

SNP_TEE_TYPE_ALIASES: FrozenSet[str] = frozenset({"sev-snp", "snp", "amd-snp"})

POLICY_CHECK_NAMES: Tuple[str, ...] = (
    "report_version",
    "tcb_layout",
    "measurement",
    "not_debug",
    "policy",
    "vmpl",
    "id_key_digest",
    "processor_model",
    "signing_key",
    "baseline_available",
    "reported_tcb_floor",
    "committed_tcb_floor",
    "current_tcb_floor",
    "launch_tcb_floor",
    "mitigation_vectors",
    "platform_info",
    "chip_id_binding",
)

_OFF_VERSION = 0x00
_OFF_GUEST_SVN = 0x04
_OFF_POLICY = 0x08
_OFF_VMPL = 0x30
_OFF_CURRENT_TCB = 0x38
_OFF_PLATFORM_INFO = 0x40
_OFF_SIGNING_KEY_WORD = 0x48
_OFF_REPORT_DATA = 0x50
_OFF_MEASUREMENT = 0x90
_OFF_HOST_DATA = 0xC0
_OFF_ID_KEY_DIGEST = 0xE0
_OFF_AUTHOR_KEY_DIGEST = 0x110
_OFF_REPORTED_TCB = 0x180
_OFF_CPUID = 0x188
_OFF_CHIP_ID = 0x1A0
_OFF_COMMITTED_TCB = 0x1E0
_OFF_CURRENT_FIRMWARE = 0x1E8
_OFF_COMMITTED_FIRMWARE = 0x1EC
_OFF_LAUNCH_TCB = 0x1F0
_OFF_LAUNCH_MIT_VECTOR = 0x1F8
_OFF_CURRENT_MIT_VECTOR = 0x200


@dataclass(frozen=True)
class SnpReportFields:
    """Everything the policy needs, parsed from the signed body of a raw SNP report.

    Hex fields are uppercase.  Fields a report version does not define are ``None``, never
    zero, so a predicate that needs them reports unavailable evidence instead of a vacuous pass.
    """

    version: int
    guest_svn: int
    policy: int
    vmpl: int
    current_tcb: int
    platform_info: int
    signing_key_word: int
    report_data: str
    measurement: str
    host_data: str
    id_key_digest: str
    author_key_digest: str
    reported_tcb: int
    chip_id: str
    committed_tcb: int
    launch_tcb: int
    current_firmware: Tuple[int, int, int]
    committed_firmware: Tuple[int, int, int]
    cpuid_fam_id: Optional[int]
    cpuid_mod_id: Optional[int]
    cpuid_step: Optional[int]
    launch_mit_vector: Optional[int]
    current_mit_vector: Optional[int]
    signed_data: bytes

    @property
    def debug_enabled(self) -> bool:
        return bool(self.policy & (1 << POLICY_DEBUG_BIT))

    @property
    def signing_key(self) -> int:
        return (self.signing_key_word >> SIGNING_KEY_SHIFT) & SIGNING_KEY_MASK

    @property
    def signing_key_name(self) -> str:
        return SIGNING_KEY_NAMES.get(self.signing_key, f"reserved({self.signing_key})")

    @property
    def author_key_en(self) -> bool:
        return bool(self.signing_key_word & AUTHOR_KEY_EN)

    @property
    def mask_chip_key(self) -> bool:
        return bool(self.signing_key_word & MASK_CHIP_KEY)

    @property
    def platform_info_bits(self) -> List[str]:
        return platform_info_bit_names(self.platform_info)


def platform_info_bit_names(value: int) -> List[str]:
    """Return the names of the PLATFORM_INFO bits set in ``value`` (unknown bits as ``bit<n>``)."""
    names: List[str] = []
    for position in range(64):
        bit = 1 << position
        if value & bit:
            names.append(PLATFORM_INFO_BIT_NAMES.get(bit, f"bit{position}"))
    return names


def _firmware_version(report_bytes: bytes, offset: int) -> Tuple[int, int, int]:
    build, minor, major = (
        report_bytes[offset],
        report_bytes[offset + 1],
        report_bytes[offset + 2],
    )
    return (major, minor, build)


def extract_report_fields(report_bytes: bytes) -> SnpReportFields:
    """Parse the signed body of a raw SNP report.  Raises ``ValueError`` only on length."""
    if not isinstance(report_bytes, (bytes, bytearray, memoryview)):
        raise ValueError("SNP report must be bytes")
    report_bytes = bytes(report_bytes)
    if len(report_bytes) < SNP_REPORT_SIZE:
        raise ValueError(
            f"SNP report too short: {len(report_bytes)} bytes (need >= {SNP_REPORT_SIZE})"
        )
    version = struct.unpack_from("<I", report_bytes, _OFF_VERSION)[0]
    has_cpuid = version >= 3
    has_mitigation_vectors = version >= 5
    return SnpReportFields(
        version=version,
        guest_svn=struct.unpack_from("<I", report_bytes, _OFF_GUEST_SVN)[0],
        policy=struct.unpack_from("<Q", report_bytes, _OFF_POLICY)[0],
        vmpl=struct.unpack_from("<I", report_bytes, _OFF_VMPL)[0],
        current_tcb=struct.unpack_from("<Q", report_bytes, _OFF_CURRENT_TCB)[0],
        platform_info=struct.unpack_from("<Q", report_bytes, _OFF_PLATFORM_INFO)[0],
        signing_key_word=struct.unpack_from("<I", report_bytes, _OFF_SIGNING_KEY_WORD)[
            0
        ],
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
        author_key_digest=report_bytes[
            _OFF_AUTHOR_KEY_DIGEST : _OFF_AUTHOR_KEY_DIGEST + 48
        ]
        .hex()
        .upper(),
        reported_tcb=struct.unpack_from("<Q", report_bytes, _OFF_REPORTED_TCB)[0],
        chip_id=report_bytes[_OFF_CHIP_ID : _OFF_CHIP_ID + 64].hex().upper(),
        committed_tcb=struct.unpack_from("<Q", report_bytes, _OFF_COMMITTED_TCB)[0],
        launch_tcb=struct.unpack_from("<Q", report_bytes, _OFF_LAUNCH_TCB)[0],
        current_firmware=_firmware_version(report_bytes, _OFF_CURRENT_FIRMWARE),
        committed_firmware=_firmware_version(report_bytes, _OFF_COMMITTED_FIRMWARE),
        cpuid_fam_id=report_bytes[_OFF_CPUID] if has_cpuid else None,
        cpuid_mod_id=report_bytes[_OFF_CPUID + 1] if has_cpuid else None,
        cpuid_step=report_bytes[_OFF_CPUID + 2] if has_cpuid else None,
        launch_mit_vector=(
            struct.unpack_from("<Q", report_bytes, _OFF_LAUNCH_MIT_VECTOR)[0]
            if has_mitigation_vectors
            else None
        ),
        current_mit_vector=(
            struct.unpack_from("<Q", report_bytes, _OFF_CURRENT_MIT_VECTOR)[0]
            if has_mitigation_vectors
            else None
        ),
        signed_data=report_bytes[:SNP_SIGNED_REPORT_SIZE],
    )


def tcb_components(processor_model: Any) -> Tuple[str, ...]:
    """The floor grammar of a processor model: its TCB_VERSION components in structure order.

    A model without a layout keeps the four-component grammar, so its pins and rows still parse
    and the ``tcb_layout`` check is what refuses it.
    """
    layout = (
        TCB_LAYOUTS.get(processor_model) if isinstance(processor_model, str) else None
    )
    return tuple(layout) if layout is not None else TCB_COMPONENTS


def processor_model_from_cpuid(family: Any, model: Any) -> Optional[str]:
    """The processor model a report's CPUID_FAM_ID/CPUID_MOD_ID names (57230 Table 4; Siena for
    family 19h extended model Ah), else None (its KDS product: ``kds_product_name``)."""
    if not all(
        isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFF
        for value in (family, model)
    ):
        return None
    return CPUID_PROCESSOR_MODELS.get((family, model >> 4))


def kds_product_name(processor_model: Any) -> Optional[str]:
    """The AMD KDS product that issues a processor model's VCEKs: ``Genoa`` for Siena, the model
    itself otherwise (``None`` for a non-string)."""
    if not isinstance(processor_model, str):
        return None
    return KDS_PRODUCT_NAMES.get(processor_model, processor_model)


def cpuid_matches_model(family: Any, model: Any, processor_model: Any) -> bool:
    """Whether a report's signed CPUID agrees with a pinned processor model.

    Turin and Siena require the CPUID (report version 3 or later) to map to them.  Genoa requires
    it to map to Genoa when the report carries CPUID (``family is None`` for version 2): Siena
    shares Genoa's AMD root and VCEK productName, so only the CPUID tells the two apart.  Milan
    requires family 19h when the report carries CPUID and leaves the 19h model to its own AMD root
    and VCEK productName.  Every other model is refused.
    """
    if processor_model in ("Turin", "Siena"):
        return processor_model_from_cpuid(family, model) == processor_model
    if processor_model == "Genoa":
        return family is None or processor_model_from_cpuid(family, model) == "Genoa"
    expected_family = PROCESSOR_MODEL_CPUID_FAMILIES.get(processor_model)
    if expected_family is None:
        return False
    return family is None or family == expected_family


def tcb_parts(tcb: int, processor_model: str) -> Optional[Dict[str, int]]:
    """Decompose a packed TCB_VERSION for a supported family; ``None`` for an unknown layout."""
    layout = TCB_LAYOUTS.get(processor_model)
    if layout is None:
        return None
    return {component: (tcb >> (8 * byte)) & 0xFF for component, byte in layout.items()}


def pack_tcb(parts: Mapping[str, int], processor_model: str) -> int:
    """Pack the model's SVN bytes into a TCB_VERSION (the inverse of tcb_parts)."""
    layout = TCB_LAYOUTS.get(processor_model)
    if layout is None:
        raise ValueError(
            f"no TCB_VERSION layout for processor model {processor_model!r}"
        )
    value = 0
    for component, byte in layout.items():
        svn = _svn_byte(parts, component, f"{component} SVN")
        value |= svn << (8 * byte)
    return value


def _svn_byte(mapping: Mapping[str, Any], key: str, what: str) -> int:
    value = mapping.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 255:
        raise ValueError(f"{what} must be an integer in 0..255 (got {value!r})")
    return value


def _require_min_tcb(
    raw: Any, what: str, components: Tuple[str, ...] = TCB_COMPONENTS
) -> Dict[str, int]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{what} must be a mapping of exactly {list(components)}")
    if set(raw) != set(components):
        missing = sorted(set(components) - set(raw))
        unknown = sorted(repr(key) for key in raw if key not in components)
        raise ValueError(
            f"{what} must carry exactly {list(components)} "
            f"(missing={missing}, unknown={unknown})"
        )
    return {
        component: _svn_byte(raw, component, f"{what}.{component}")
        for component in components
    }


def _require_mask(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(
            f"{what} must be a non-negative integer bit mask (got {value!r})"
        )
    return value


@dataclass(frozen=True)
class SnpPlatformBaseline:
    """The mandatory floor for one processor model: SVN bytes, mitigation bits, PLATFORM_INFO masks.

    ``basis`` documents where each value comes from and never takes part in any fingerprint.
    """

    processor_model: str
    min_tcb: Mapping[str, int]
    required_mitigation_bits: int = 0
    platform_info_required_bits: int = 0
    platform_info_forbidden_bits: int = 0
    basis: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.processor_model, str) or not self.processor_model:
            raise ValueError(
                "platform baseline processor_model must be a non-empty string"
            )
        object.__setattr__(
            self,
            "min_tcb",
            _require_min_tcb(
                self.min_tcb,
                "platform baseline min_tcb",
                tcb_components(self.processor_model),
            ),
        )
        for name in (
            "required_mitigation_bits",
            "platform_info_required_bits",
            "platform_info_forbidden_bits",
        ):
            _require_mask(getattr(self, name), f"platform baseline {name}")
        if self.platform_info_required_bits & self.platform_info_forbidden_bits:
            raise ValueError(
                "platform baseline requires and forbids the same PLATFORM_INFO bit"
            )
        if not isinstance(self.basis, Mapping) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in self.basis.items()
        ):
            raise ValueError("platform baseline basis must map strings to strings")
        object.__setattr__(self, "basis", dict(self.basis))

    def merged_with(self, other: "SnpPlatformBaseline") -> "SnpPlatformBaseline":
        """Return the stricter of two rows: component-wise max, bit-wise OR, basis union."""
        if other.processor_model != self.processor_model:
            raise ValueError(
                "cannot merge platform baselines of different processor models "
                f"({self.processor_model!r} vs {other.processor_model!r})"
            )
        return SnpPlatformBaseline(
            processor_model=self.processor_model,
            min_tcb={
                component: max(self.min_tcb[component], other.min_tcb[component])
                for component in tcb_components(self.processor_model)
            },
            required_mitigation_bits=self.required_mitigation_bits
            | other.required_mitigation_bits,
            platform_info_required_bits=(
                self.platform_info_required_bits | other.platform_info_required_bits
            ),
            platform_info_forbidden_bits=(
                self.platform_info_forbidden_bits | other.platform_info_forbidden_bits
            ),
            basis={**self.basis, **other.basis},
        )

    def components_weaker_than(self, floor: "SnpPlatformBaseline") -> List[str]:
        """Name every value of this row that is weaker than ``floor`` (empty when none is)."""
        components = tcb_components(self.processor_model)
        if tcb_components(floor.processor_model) != components:
            raise ValueError(
                "cannot compare platform baselines of different TCB layouts "
                f"({self.processor_model!r} vs {floor.processor_model!r})"
            )
        weaker = [
            component
            for component in components
            if self.min_tcb[component] < floor.min_tcb[component]
        ]
        for name in (
            "required_mitigation_bits",
            "platform_info_required_bits",
            "platform_info_forbidden_bits",
        ):
            if getattr(floor, name) & ~getattr(self, name):
                weaker.append(name)
        return weaker

    def to_dict(self, *, include_basis: bool = True) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "processor_model": self.processor_model,
            "min_tcb": {
                component: self.min_tcb[component]
                for component in tcb_components(self.processor_model)
            },
            "required_mitigation_bits": self.required_mitigation_bits,
            "platform_info_required_bits": self.platform_info_required_bits,
            "platform_info_forbidden_bits": self.platform_info_forbidden_bits,
        }
        if include_basis:
            payload["basis"] = dict(sorted(self.basis.items()))
        return payload


_GENOA_BASIS = "built-in floor; a manifest's min_tcb or platform_baseline raises it"

# The built-in floor per processor model; a manifest's platform_baseline and its pin's min_tcb
# raise it.  Genoa's row is below the TCB levels in AMD's current bulletins and the Milan, Turin and
# Siena rows are zero, so for those models only the manifest sets a TCB floor.  No row requires a
# mitigation or PLATFORM_INFO bit.  Tests inject synthetic rows the same way they inject a
# synthetic ARK pin.
SNP_PLATFORM_BASELINES: Dict[str, SnpPlatformBaseline] = {
    "Genoa": SnpPlatformBaseline(
        processor_model="Genoa",
        min_tcb={"bootloader": 7, "tee": 0, "snp": 23, "microcode": 72},
        required_mitigation_bits=0,
        platform_info_required_bits=0,
        platform_info_forbidden_bits=0,
        basis={
            "bootloader": f"7: {_GENOA_BASIS}",
            "tee": f"0: {_GENOA_BASIS}",
            "snp": f"23: {_GENOA_BASIS} (below the SNP level AMD's bulletins name)",
            "microcode": f"72: {_GENOA_BASIS} (below the microcode level AMD's bulletins name)",
            "required_mitigation_bits": (
                "0: none built in; a manifest's platform_baseline can require it (AMD-SB-3020 "
                "names mitigation-vector bit 1, mask 0x2)"
            ),
            "platform_info_required_bits": (
                "0: none built in; a manifest's platform_baseline can require it (AMD-SB-3015 "
                "names ALIAS_CHECK_COMPLETE, bit 5)"
            ),
            "platform_info_forbidden_bits": "0: nothing forbidden",
        },
    ),
    "Milan": SnpPlatformBaseline(
        processor_model="Milan",
        min_tcb={"bootloader": 0, "tee": 0, "snp": 0, "microcode": 0},
        basis={"*": "zero row: only the manifest (min_tcb, platform_baseline) sets a Milan floor"},
    ),
    "Turin": SnpPlatformBaseline(
        processor_model="Turin",
        min_tcb={"fmc": 0, "bootloader": 0, "tee": 0, "snp": 0, "microcode": 0},
        basis={
            "*": (
                "zero row: only the manifest (min_tcb, platform_baseline) sets a Turin floor; "
                "TURIN_STRICT_BASELINE_PENDING holds the stricter bulletin values, which a host "
                "below them meets only after a platform firmware update"
            )
        },
    ),
    "Siena": SnpPlatformBaseline(
        processor_model="Siena",
        min_tcb={"bootloader": 0, "tee": 0, "snp": 0, "microcode": 0},
        basis={
            "*": (
                "zero row: only the manifest (min_tcb, platform_baseline) sets a Siena floor; a "
                "Bergamo part (the same CPUID, AMD 57926 Tables 2 and 3) whose VCEK chains to "
                "ARK-Genoa is held to this row too"
            )
        },
    ),
}

# A stricter Genoa row that no verification path applies by itself; a manifest applies stricter
# values through its platform_baseline.  AMD removed the bootloader and snp values its basis cites
# from AMD-SB-3030 and AMD-SB-3034 on 2026-09-24.
GENOA_STRICT_BASELINE_PENDING = SnpPlatformBaseline(
    processor_model="Genoa",
    min_tcb={"bootloader": 12, "tee": 0, "snp": 28, "microcode": 72},
    required_mitigation_bits=MITIGATION_SB_3020,
    platform_info_required_bits=PLATFORM_INFO_ALIAS_CHECK_COMPLETE,
    platform_info_forbidden_bits=0,
    basis={
        "bootloader": "12: AMD-SB-3030 as first published (TCB[BL] >= 0xC)",
        "tee": "0: the built-in Genoa floor",
        "snp": "28: AMD-SB-3034 as first published (TCB[SNP] >= 0x1C)",
        "microcode": "72: the built-in Genoa floor",
        "required_mitigation_bits": "0x2: AMD-SB-3020 (mitigation-vector bit 1)",
        "platform_info_required_bits": "0x20: ALIAS_CHECK_COMPLETE (SB-3015)",
        "platform_info_forbidden_bits": "0: nothing forbidden",
    },
)

# A stricter Turin row that no verification path applies by itself, from the bulletins its basis
# cites (later bulletins name higher values).  The Turin report in the test data is below it (snp
# SPL 1, REPORTED_TCB microcode 0).  One microcode floor cannot fit both Turin Classic (CPUID
# extended model 0h) and Turin Dense (1h), which have separate patch levels.
TURIN_STRICT_BASELINE_PENDING = SnpPlatformBaseline(
    processor_model="Turin",
    min_tcb={"fmc": 0, "bootloader": 0, "tee": 0, "snp": 4, "microcode": 78},
    required_mitigation_bits=0,
    platform_info_required_bits=PLATFORM_INFO_ALIAS_CHECK_COMPLETE,
    platform_info_forbidden_bits=0,
    basis={
        "fmc": "0: no published Turin FMC floor",
        "bootloader": "0: no published Turin bootloader floor",
        "tee": "0: no published Turin tee floor (AMD removed AMD-SB-3030's TCB[TEE] value)",
        "snp": "4: AMD-SB-3023 and AMD-SB-3020 (Turin SEV FW 1.37.41, SPL 0x04)",
        "microcode": (
            "78: AMD-SB-3027 TCB[MICROCODE] >= 0x4E (Turin Dense B0); Turin Classic C1 is "
            "published at >= 0x51 (81), so this one row admits C1 parts at 0x4E-0x50"
        ),
        "required_mitigation_bits": (
            "0: none required (AMD-SB-3020 gives Turin mitigation-vector bit 0 for "
            "CVE-2025-0033; AMD-SB-3023 names Turin bits 1, 2, 4 and 5); a version 4 report "
            "carries no mitigation vectors"
        ),
        "platform_info_required_bits": (
            "0x20: ALIAS_CHECK_COMPLETE (AMD-SB-3033 names PLATFORM_INFO bit 5 for Turin as "
            "defense in depth; SB-3015 does not list Turin)"
        ),
        "platform_info_forbidden_bits": "0: nothing forbidden",
    },
)


def _lookup(source: Any, key: str) -> Any:
    if isinstance(source, Mapping):
        return source.get(key)
    return getattr(source, key, None)


def _require_hex(
    value: Any, length: int, what: str, *, optional: bool = False
) -> Optional[str]:
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a {length}-character hex string")
    normalized = value.strip().upper()
    if len(normalized) != length or any(
        c not in "0123456789ABCDEF" for c in normalized
    ):
        raise ValueError(f"{what} must be a {length}-character hex string")
    return normalized


@dataclass(frozen=True)
class SnpPinPolicy:
    """The policy-relevant part of one SNP pin (a config object, a mapping or a manifest pin)."""

    measurement: str
    policy: int
    min_tcb: Mapping[str, int]
    expected_vmpl: int
    id_key_digest: Optional[str]
    processor_model: str

    @classmethod
    def from_mapping(cls, source: Any) -> "SnpPinPolicy":
        """Build from a mapping or an attribute carrier; ``ValueError`` on any shape violation.

        ``min_tcb`` must carry exactly the pinned model's ``tcb_components`` (the five Turin
        components, otherwise ``TCB_COMPONENTS``) with ``int`` (never ``bool``) values in 0..255,
        so a partial, empty, oversized or non-integer customer floor is rejected instead of
        silently comparing whatever keys it has.
        """
        measurement = _require_hex(
            _lookup(source, "measurement"), 96, "pin measurement"
        )
        raw_policy = _lookup(source, "policy")
        if isinstance(raw_policy, bool) or not isinstance(raw_policy, (int, str)):
            raise ValueError(
                "pin policy must be an integer or an integer string such as '0x30000'"
            )
        try:
            policy = int(raw_policy, 0) if isinstance(raw_policy, str) else raw_policy
        except ValueError as exc:
            raise ValueError(
                "pin policy must be an integer string such as '0x30000'"
            ) from exc
        if policy < 0:
            raise ValueError("pin policy must not be negative")
        min_tcb = _require_min_tcb(
            _lookup(source, "min_tcb"),
            "pin min_tcb",
            tcb_components(_lookup(source, "processor_model")),
        )
        expected_vmpl = _lookup(source, "expected_vmpl")
        if (
            not isinstance(expected_vmpl, int)
            or isinstance(expected_vmpl, bool)
            or expected_vmpl not in range(4)
        ):
            raise ValueError("pin expected_vmpl must be an integer in 0..3")
        id_key_digest = _require_hex(
            _lookup(source, "id_key_digest"), 96, "pin id_key_digest", optional=True
        )
        processor_model = _lookup(source, "processor_model")
        if not isinstance(processor_model, str) or not processor_model:
            raise ValueError("pin processor_model must be a non-empty string")
        return cls(
            measurement=measurement,
            policy=policy,
            min_tcb=min_tcb,
            expected_vmpl=expected_vmpl,
            id_key_digest=id_key_digest,
            processor_model=processor_model,
        )


@dataclass(frozen=True)
class PolicyCheck:
    name: str
    passed: bool
    detail: str


def effective_min_tcb(
    pin_min_tcb: Mapping[str, int],
    baseline: Optional[SnpPlatformBaseline],
    processor_model: Optional[str] = None,
) -> Dict[str, int]:
    """Component-wise maximum of the pin floor and the baseline floor (the baseline may be None).

    The grammar is ``processor_model``'s (default: the baseline's model, else the four
    family-19h components); a baseline of another TCB layout is refused.
    """
    model = (
        processor_model
        if processor_model is not None
        else (baseline.processor_model if baseline is not None else None)
    )
    components = tcb_components(model)
    pin_floor = _require_min_tcb(pin_min_tcb, "pin min_tcb", components)
    if baseline is None:
        return pin_floor
    if tcb_components(baseline.processor_model) != components:
        raise ValueError(
            f"platform baseline for {baseline.processor_model!r} does not share the TCB "
            f"layout of processor model {model!r}"
        )
    return {
        component: max(pin_floor[component], baseline.min_tcb[component])
        for component in components
    }


def _format_parts(parts: Mapping[str, int], components: Tuple[str, ...]) -> str:
    return "/".join(str(parts[component]) for component in components)


def _floor_check(
    name: str,
    value: int,
    processor_model: str,
    floor: Mapping[str, int],
) -> PolicyCheck:
    parts = tcb_parts(value, processor_model)
    if parts is None:
        return PolicyCheck(
            name,
            False,
            f"unknown TCB_VERSION layout for processor model {processor_model!r}",
        )
    components = tcb_components(processor_model)
    below = [
        f"{component} {parts[component]} < {floor[component]}"
        for component in components
        if parts[component] < floor[component]
    ]
    if below:
        return PolicyCheck(name, False, "below floor: " + ", ".join(below))
    return PolicyCheck(
        name,
        True,
        f"{_format_parts(parts, components)} meets floor "
        f"{_format_parts(floor, components)}",
    )


def evaluate_snp_policy(
    fields: SnpReportFields,
    pin: SnpPinPolicy,
    baseline: Optional[SnpPlatformBaseline],
    *,
    matched_model: Optional[str],
    vcek_product_name: Optional[str],
    expected_chip_id: Optional[str] = None,
) -> List[PolicyCheck]:
    """Evaluate every applicable policy check; never short-circuits.

    ``matched_model`` is the processor model whose pinned AMD root the verifier matched (the root
    of its KDS product) and ``vcek_product_name`` the raw VCEK productName value it read; both are
    authenticated facts supplied by the caller.  Consumers fail closed on
    ``not all_passed(checks)``.
    """
    checks: List[PolicyCheck] = []
    model = pin.processor_model

    checks.append(
        PolicyCheck(
            "report_version",
            fields.version in SUPPORTED_REPORT_VERSIONS,
            f"report version {fields.version}; accepted {sorted(SUPPORTED_REPORT_VERSIONS)}",
        )
    )
    checks.append(
        PolicyCheck(
            "tcb_layout",
            model in TCB_LAYOUTS,
            f"TCB_VERSION layout for {model!r} is "
            + ("known" if model in TCB_LAYOUTS else "unknown"),
        )
    )
    checks.append(
        PolicyCheck(
            "measurement",
            fields.measurement == pin.measurement,
            f"report measurement {fields.measurement[:16]}... vs pin {pin.measurement[:16]}...",
        )
    )
    checks.append(
        PolicyCheck(
            "not_debug",
            not fields.debug_enabled,
            "guest policy DEBUG bit is " + ("set" if fields.debug_enabled else "clear"),
        )
    )
    checks.append(
        PolicyCheck(
            "policy",
            fields.policy == pin.policy,
            f"report policy {hex(fields.policy)} vs pin {hex(pin.policy)}",
        )
    )
    checks.append(
        PolicyCheck(
            "vmpl",
            fields.vmpl == pin.expected_vmpl,
            f"report VMPL {fields.vmpl} vs pin {pin.expected_vmpl}",
        )
    )
    if pin.id_key_digest is not None:
        checks.append(
            PolicyCheck(
                "id_key_digest",
                fields.id_key_digest == pin.id_key_digest,
                f"report id_key_digest {fields.id_key_digest[:16]}... vs pin "
                f"{pin.id_key_digest[:16]}...",
            )
        )
    family = (
        vcek_product_family(vcek_product_name)
        if vcek_product_name is not None
        else None
    )
    product = kds_product_name(model)
    cpuid_ok = cpuid_matches_model(fields.cpuid_fam_id, fields.cpuid_mod_id, model)
    cpuid_detail = (
        "none (report version 2)"
        if fields.cpuid_fam_id is None
        else f"family {fields.cpuid_fam_id:#04x} model {fields.cpuid_mod_id:#04x} "
        f"({processor_model_from_cpuid(fields.cpuid_fam_id, fields.cpuid_mod_id)!r})"
    )
    checks.append(
        PolicyCheck(
            "processor_model",
            family is not None
            and family == product
            and matched_model == model
            and cpuid_ok,
            f"pin {model!r} (KDS product {product!r}); matched AMD root {matched_model!r}; "
            f"VCEK product name {vcek_product_name!r} (family {family!r}); report CPUID "
            f"{cpuid_detail}",
        )
    )
    checks.append(
        PolicyCheck(
            "signing_key",
            fields.signing_key == SIGNING_KEY_VCEK,
            f"report signed by {fields.signing_key_name}; only VCEK is accepted",
        )
    )
    baseline_ok = baseline is not None and baseline.processor_model == model
    checks.append(
        PolicyCheck(
            "baseline_available",
            baseline_ok,
            (
                f"platform baseline for {model!r} applied"
                if baseline_ok
                else f"no platform baseline for processor model {model!r}"
            ),
        )
    )
    applied_baseline = baseline if baseline_ok else None
    floor = effective_min_tcb(pin.min_tcb, applied_baseline, model)
    checks.append(_floor_check("reported_tcb_floor", fields.reported_tcb, model, floor))
    checks.append(
        _floor_check("committed_tcb_floor", fields.committed_tcb, model, floor)
    )
    checks.append(_floor_check("current_tcb_floor", fields.current_tcb, model, floor))
    checks.append(_floor_check("launch_tcb_floor", fields.launch_tcb, model, floor))

    required_bits = applied_baseline.required_mitigation_bits if applied_baseline else 0
    if required_bits == 0:
        checks.append(
            PolicyCheck(
                "mitigation_vectors", True, "no mitigation-vector bits are required"
            )
        )
    elif fields.launch_mit_vector is None or fields.current_mit_vector is None:
        checks.append(
            PolicyCheck(
                "mitigation_vectors",
                False,
                f"unavailable evidence (report v{fields.version} carries no mitigation vectors); "
                f"required bits {hex(required_bits)}",
            )
        )
    else:
        launch_ok = fields.launch_mit_vector & required_bits == required_bits
        current_ok = fields.current_mit_vector & required_bits == required_bits
        checks.append(
            PolicyCheck(
                "mitigation_vectors",
                launch_ok and current_ok,
                f"required bits {hex(required_bits)}; launch {hex(fields.launch_mit_vector)}"
                f"{'' if launch_ok else ' (missing)'}, current {hex(fields.current_mit_vector)}"
                f"{'' if current_ok else ' (missing)'}",
            )
        )

    required_info = (
        applied_baseline.platform_info_required_bits if applied_baseline else 0
    )
    forbidden_info = (
        applied_baseline.platform_info_forbidden_bits if applied_baseline else 0
    )
    missing_info = required_info & ~fields.platform_info
    present_forbidden = forbidden_info & fields.platform_info
    checks.append(
        PolicyCheck(
            "platform_info",
            missing_info == 0 and present_forbidden == 0,
            f"PLATFORM_INFO {hex(fields.platform_info)} {fields.platform_info_bits}; "
            f"required {hex(required_info)}, forbidden {hex(forbidden_info)}"
            + (
                f"; missing {platform_info_bit_names(missing_info)}"
                if missing_info
                else ""
            )
            + (
                f"; forbidden present {platform_info_bit_names(present_forbidden)}"
                if present_forbidden
                else ""
            ),
        )
    )

    if expected_chip_id is not None:
        expected = expected_chip_id.strip().upper()
        checks.append(
            PolicyCheck(
                "chip_id_binding",
                fields.chip_id == expected,
                f"report chip_id {fields.chip_id[:16]}... vs expected {expected[:16]}...",
            )
        )
    return checks


def all_passed(checks: List[PolicyCheck]) -> bool:
    return all(check.passed for check in checks)


def failed(checks: List[PolicyCheck]) -> List[PolicyCheck]:
    return [check for check in checks if not check.passed]


def platform_tables_measured(tee_type: str) -> bool:
    """Whether the launch measurement of this TEE type covers the host-generated platform tables.

    ``True`` only for TDX (RTMR0 covers the ACPI/fw_cfg platform files).  ``False`` for every
    SEV-SNP alias regardless of provider: the SNP launch digest covers firmware, vCPU state,
    kernel, initrd and command line only, and on GCP the vTPM pins PCR8/PCR9 while the report
    measures only Google firmware.  Unknown types are ``False`` (fail closed).
    """
    if not isinstance(tee_type, str):
        return False
    normalized = tee_type.strip().lower()
    if normalized == "tdx":
        return True
    return False


def vcek_product_name_from_der_value(value: Optional[bytes]) -> Optional[str]:
    """Decode the VCEK productName extension value (an IA5String, e.g. ``b"\\x16\\x05Genoa"``)."""
    if not isinstance(value, (bytes, bytearray)) or len(value) < 2 or value[0] != 0x16:
        return None
    length = value[1]
    if length & 0x80 or len(value) != 2 + length or length == 0:
        return None
    try:
        text = bytes(value[2:]).decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() else None


def vcek_product_family(product_name: Optional[str]) -> Optional[str]:
    """Reduce a VCEK product name to its family: ``Milan-B0`` -> ``Milan``, ``Genoa`` -> ``Genoa``.

    Grammar: ``<family>`` is one or more ASCII letters/digits; an optional ``-<stepping>``
    suffix is exactly one ASCII uppercase letter followed by one ASCII digit ``0``-``9``
    (``str.isdigit`` would also accept Unicode digits such as superscripts).  Anything else
    is ``None``.
    """
    if not isinstance(product_name, str) or not product_name:
        return None
    family, separator, stepping = product_name.partition("-")
    if not family or not family.isascii() or not family.isalnum():
        return None
    if separator:
        if (
            len(stepping) != 2
            or not stepping[0].isascii()
            or not stepping[0].isupper()
            or not stepping[0].isalpha()
            or stepping[1] not in "0123456789"
        ):
            return None
    return family
