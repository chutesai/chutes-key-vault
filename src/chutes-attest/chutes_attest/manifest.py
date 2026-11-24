"""The signed expected-measurements manifest.

A manifest pins the measurements a genuine instance of one Chutes image must report: MRTD and
RTMR0-3 for Intel TDX, the launch measurement and policy for AMD SEV-SNP (plus vTPM PCRs on GCP).
It is signed with cosign, so a user can check where the expected values came from without
trusting Chutes.

``verify_manifest_signature`` runs the cosign CLI rather than reimplementing sigstore
verification. ``load_verified_manifest`` reads the manifest once: cosign verifies a private copy of
exactly the bytes that are then parsed.
"""

import os
import shutil
import subprocess  # nosec B404 - invokes the trusted cosign binary with fixed args
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Literal, Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)

# The GCE vTPM PCRs every GCP SEV-SNP manifest must pin. Extra indices are allowed and compared.
REQUIRED_VTPM_PCRS = ("4", "7", "8", "9")
# The most ACPI host variants a GCP TDX manifest may accept beside its RTMR0.
MAX_RTMR0_ALTERNATIVES = 8

TD_IDENTITY_KEYS = {
    "xfam": 16,
    "mr_config_id": 96,
    "mr_owner": 96,
    "mr_owner_config": 96,
}
# The ``td_identity`` marker of a GCP TDX manifest that names ``gcp_tdx.identity_key_ids``: its
# MROWNER is the one the instance identity token (``model_a_identity``) binds. A verifier that does
# not know the marker refuses it as an unknown key, so it rejects such a manifest instead of
# ignoring the key ids.
MR_OWNER_BINDING_MODEL_A_IDENTITY = "model-a-identity"


class TdIdentity(BaseModel):
    """TD identity pin: optional XFAM (16 hex) and MRCONFIGID/MROWNER/MROWNERCONFIG (96 hex).

    At least one key; values are upper-cased. An MR* register the pin does not name must be
    all-zero; XFAM without a pin is recorded, not constrained.

    ``mr_owner_binding`` is not a register pin: ``"model-a-identity"`` marks a GCP TDX manifest
    naming ``gcp_tdx.identity_key_ids`` (MeasurementManifest requires the two together) and is
    never part of ``pinned()``.
    """

    model_config = ConfigDict(extra="forbid")
    xfam: Optional[str] = None
    mr_config_id: Optional[str] = None
    mr_owner: Optional[str] = None
    mr_owner_config: Optional[str] = None
    mr_owner_binding: Optional[Literal["model-a-identity"]] = None

    @model_validator(mode="after")
    def _grammar(self):
        pinned = self.pinned()
        if not pinned and self.mr_owner_binding is None:
            raise ValueError("td_identity must pin at least one key")
        for name, value in pinned.items():
            size = TD_IDENTITY_KEYS[name]
            if len(value) != size or any(c not in "0123456789ABCDEF" for c in value):
                raise ValueError(f"td_identity.{name} must be {size} hex characters")
        return self

    def pinned(self) -> dict[str, str]:
        return {
            name: getattr(self, name).upper()
            for name in TD_IDENTITY_KEYS
            if getattr(self, name) is not None
        }


class ExpectedMeasurements(BaseModel):
    mrtd: str
    rtmr0: str
    rtmr1: str
    rtmr2: str
    rtmr3: str
    # Optional TD identity pin; absent -> MR* must be all-zero.
    td_identity: Optional[TdIdentity] = None
    # GCP TDX only: other exact RTMR0 values the manifest accepts, one per ACPI host variant (a
    # Google host generation that serves other ACPI tables, which RTMR0 measures), each predicted
    # from that variant's captured platform profile. Absent: RTMR0 must equal ``rtmr0``.
    rtmr0_alternatives: Optional[list[str]] = None

    @field_validator("rtmr0_alternatives")
    @classmethod
    def _validate_rtmr0_alternatives(
        cls, value: Optional[list[str]]
    ) -> Optional[list[str]]:
        if value is None:
            return None
        normalized = [item.strip().upper() for item in value]
        if (
            not 1 <= len(normalized) <= MAX_RTMR0_ALTERNATIVES
            or len(set(normalized)) != len(normalized)
            or any(
                len(item) != 96 or any(c not in "0123456789ABCDEF" for c in item)
                for item in normalized
            )
        ):
            raise ValueError(
                f"rtmr0_alternatives must list 1..{MAX_RTMR0_ALTERNATIVES} distinct 96-hex "
                "RTMR0 values"
            )
        return normalized

    def as_upper(self) -> dict[str, str]:
        """The five measurement registers (MRTD, RTMR0-3), upper-cased."""
        return {
            name: (getattr(self, name) or "").upper()
            for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
        }

    def rtmr0_match(self, actual: str) -> Optional[int]:
        """Which accepted RTMR0 ``actual`` is: 0 for ``rtmr0``, ``n`` for the n-th ACPI-variant
        alternative (1-based), None for no accepted value. Exact comparisons only."""
        value = (actual or "").upper()
        if value == (self.rtmr0 or "").upper():
            return 0
        alternatives = self.rtmr0_alternatives or []
        return alternatives.index(value) + 1 if value in alternatives else None

    def matches(self, measured: dict[str, str]) -> bool:
        """MRTD and RTMR0-3 of ``measured`` are the manifest's (RTMR0: ``rtmr0`` or an
        alternative)."""
        expected = self.as_upper()
        return all(
            (
                self.rtmr0_match(measured[name]) is not None
                if name == "rtmr0"
                else (measured[name] or "").upper() == expected[name]
            )
            for name in expected
        )


class ExpectedSnpMeasurement(BaseModel):
    """AMD SEV-SNP expected measurement: launch digest, policy and minimum TCB.

    The launch ``measurement`` (OVMF and the per-vCPU VMSAs, plus kernel, initrd and command line
    under direct-kernel boot) can be reproduced offline with sev-snp-measure. ``processor_model``
    (Genoa, Milan, Siena or Turin) selects the AMD KDS product and ARK that verify the report's
    VCEK chain (Siena uses Genoa's). A Siena pin admits any family 19h model A0h-AFh part whose
    VCEK chains to ARK-Genoa, EPYC 8004 and EPYC 97x4 (Bergamo) alike: both report CPUID 00AA0F02h.
    """

    measurement: str
    policy: StrictInt
    processor_model: str
    min_tcb: dict[str, StrictInt]
    expected_vmpl: StrictInt
    id_key_digest: Optional[str] = None
    # GCP only: pinned GCE vTPM PCRs {pcr_index: sha256 hex} (PCR8: grub command line with the
    # verity root hash; PCR9: kernel and initrd). On GCP the SNP report measures only Google's
    # firmware, so the image identity is the vTPM measured boot. Unset for bare-metal SNP.
    vtpm_pcrs: Optional[dict[str, str]] = None
    # Exact values of the four numeric boolean tags in the Google AK extension. Google does not
    # document their meaning, so they carry no semantic names here.
    vtpm_security_flags: Optional[dict[str, StrictBool]] = None
    # Optional, beside the pin: a platform baseline (snp_policy.SnpPlatformBaseline.to_dict()), the
    # SNP policy module version, and whether the launch measurement covers the host platform tables
    # (never, for SEV-SNP). A baseline here can only raise the built-in floor.
    platform_baseline: Optional[dict] = None
    policy_module_version: Optional[StrictInt] = None
    platform_tables_measured: Optional[StrictBool] = None

    def measurement_upper(self) -> str:
        return (self.measurement or "").upper()

    def served_platform_baseline(self):
        """The served ``platform_baseline`` as an ``snp_policy.SnpPlatformBaseline`` (or None)."""
        if self.platform_baseline is None:
            return None
        from chutes_attest.snp_policy import SnpPlatformBaseline

        return SnpPlatformBaseline(**self.platform_baseline)

    @field_validator("measurement", "id_key_digest")
    @classmethod
    def _validate_hex96(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        normalized = value.strip().upper()
        if len(normalized) != 96 or any(
            character not in "0123456789ABCDEF" for character in normalized
        ):
            raise ValueError("expected exactly 96 hexadecimal characters")
        return normalized

    @model_validator(mode="after")
    def _validate_snp_security_fields(self) -> "ExpectedSnpMeasurement":
        from chutes_attest.snp_policy import tcb_components

        # The pinned model's TCB components (snp_policy.tcb_components): the four family-19h
        # ones, plus ``fmc`` for Turin.
        expected_keys = tcb_components(self.processor_model)
        if set(self.min_tcb) != set(expected_keys):
            raise ValueError(
                "min_tcb keys must be exactly lowercase "
                "{" + ",".join(expected_keys) + "} for processor model "
                f"{self.processor_model!r}"
            )
        if any(
            isinstance(value, bool) or not 0 <= value <= 255
            for value in self.min_tcb.values()
        ):
            raise ValueError("min_tcb values must be actual integers in 0..255")
        if isinstance(self.expected_vmpl, bool) or self.expected_vmpl not in range(4):
            raise ValueError("expected_vmpl must be an actual integer in 0..3")
        if self.platform_baseline is not None:
            try:
                served = self.served_platform_baseline()
            except (TypeError, ValueError) as exc:
                raise ValueError(f"snp.platform_baseline is malformed: {exc}") from exc
            if served.processor_model != self.processor_model:
                raise ValueError(
                    "snp.platform_baseline names another processor model than the pin"
                )
        return self


class ExpectedGpuManifest(BaseModel):
    """Signed native GPU release/profile/shape policy; device IDs are per placement."""

    model_config = ConfigDict(extra="forbid")
    count: StrictInt = Field(ge=1, le=64)
    identifiers: list[str] = Field(min_length=1, max_length=64)
    profile_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    profile_contract_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    shape_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    guest_pci_slots: list[str] = Field(min_length=1, max_length=64)
    management_mode: Literal["platform"] = "platform"
    trust_mode: Literal["td-native"] = "td-native"

    @model_validator(mode="after")
    def _exact_shape(self):
        import re

        if (
            len(self.guest_pci_slots) != self.count
            or self.guest_pci_slots != sorted(set(self.guest_pci_slots))
            or any(
                not re.fullmatch(r"[a-f0-9]{4}:[a-f0-9]{2}:[a-f0-9]{2}\.[0-7]", slot)
                for slot in self.guest_pci_slots
            )
            or self.identifiers != sorted(set(self.identifiers))
            or any(
                not re.fullmatch(r"[a-z0-9_]{1,64}", value)
                for value in self.identifiers
            )
        ):
            raise ValueError(
                "GPU manifest requires an exact unique native profile/slot shape"
            )
        return self


class GcpTdxIdentity(BaseModel):
    """Launch key ids under which the instance identity token (``model_a_identity``) may state a
    GCP TDX instance's bound MROWNER.

    ``provider: gcp`` TDX manifests only. Presence selects the GCP TDX rule (the token is then
    required); absence keeps the all-zero default. Such a manifest also carries
    ``measurements.td_identity.mr_owner_binding`` = ``"model-a-identity"``.
    """

    model_config = ConfigDict(extra="forbid")
    identity_key_ids: list[str]

    @field_validator("identity_key_ids")
    @classmethod
    def _key_ids(cls, value: list[str]) -> list[str]:
        from chutes_attest.model_a_identity import validate_identity_key_ids

        return list(validate_identity_key_ids(value))


class MeasurementManifest(BaseModel):
    schema_version: int = 1
    # Image identity these measurements belong to.
    image: str
    image_version: str
    provider: str  # "gcp" | "bare-metal"
    # TEE provider: "tdx" (default) pins MRTD/RTMRs in ``measurements``; "sev-snp" pins ``snp``.
    tee_type: str = "tdx"
    description: Optional[str] = None
    # Where MRTD/RTMR0 (firmware/launch) come from, e.g. "gcp-confidential-vm-firmware".
    firmware_reference: Optional[str] = None
    # Exactly one of these is set, per tee_type.
    measurements: Optional[ExpectedMeasurements] = None  # Intel TDX
    snp: Optional[ExpectedSnpMeasurement] = None  # AMD SEV-SNP
    gpu: Optional[ExpectedGpuManifest] = None
    # GCP TDX only: the anchored launch key ids of the instance identity token.
    gcp_tdx: Optional[GcpTdxIdentity] = None

    @model_validator(mode="after")
    def _require_measurements_for_type(self) -> "MeasurementManifest":
        is_snp = self.tee_type in ("sev-snp", "snp", "amd-snp")
        if self.gcp_tdx is not None and (
            is_snp or self.provider.strip().lower() != "gcp"
        ):
            raise ValueError(
                "gcp_tdx.identity_key_ids is valid only on a provider 'gcp' TDX manifest"
            )
        # The key ids and the td_identity marker come together (see the marker's constant).
        td_identity = self.measurements.td_identity if self.measurements else None
        bound = td_identity is not None and td_identity.mr_owner_binding is not None
        if self.gcp_tdx is not None and not bound:
            raise ValueError(
                "a manifest naming gcp_tdx.identity_key_ids must carry "
                "measurements.td_identity.mr_owner_binding = 'model-a-identity' (so a client "
                "that cannot check the identity token refuses the manifest)"
            )
        if bound and self.gcp_tdx is None:
            raise ValueError(
                "measurements.td_identity.mr_owner_binding is valid only beside "
                "gcp_tdx.identity_key_ids"
            )
        alternatives = (
            self.measurements.rtmr0_alternatives if self.measurements else None
        )
        if alternatives is not None and (
            is_snp or self.provider.strip().lower() != "gcp"
        ):
            raise ValueError(
                "measurements.rtmr0_alternatives is valid only on a provider 'gcp' TDX manifest"
            )
        if alternatives is not None and self.measurements.rtmr0.upper() in alternatives:
            raise ValueError(
                "measurements.rtmr0_alternatives repeats measurements.rtmr0"
            )
        if self.image.startswith("chutes-gpu-") and self.gpu is None:
            raise ValueError(
                "GPU image manifest requires native GPU profile and evidence policy"
            )
        # A bare-metal Intel TDX or AMD SEV-SNP manifest may carry a `gpu` block;
        # a GCP manifest never does.
        if self.gpu is not None and self.provider != "bare-metal":
            raise ValueError(
                "native GPU owner verification requires a bare-metal Intel TDX or AMD "
                "SEV-SNP manifest"
            )
        if is_snp and self.snp is None:
            raise ValueError("tee_type 'sev-snp' manifest must set 'snp'")
        if not is_snp and self.measurements is None:
            raise ValueError("tee_type 'tdx' manifest must set 'measurements'")
        # On GCP the SNP launch measurement covers only Google's firmware, so without pinned vTPM
        # PCRs nothing would identify the image. Require the full REQUIRED_VTPM_PCRS set: PCR4
        # (boot manager and EFI applications), PCR7 (Secure Boot state), PCR8 (grub command line
        # with verity.roothash) and PCR9 (kernel and initrd). One image-invariant index alone
        # would pin nothing image-specific, and without PCR4 and PCR7 the boot chain before grub
        # is unpinned.
        if is_snp and self.provider.strip().lower() == "gcp":
            if self.snp is None:
                raise ValueError("tee_type 'sev-snp' manifest must set 'snp'")
            pcrs = self.snp.vtpm_pcrs or {}
            missing = [p for p in REQUIRED_VTPM_PCRS if not pcrs.get(p)]
            if missing:
                raise ValueError(
                    "provider 'gcp' SNP manifest must pin 'snp.vtpm_pcrs' including PCRs "
                    f"{', '.join(REQUIRED_VTPM_PCRS)} (missing {missing}): on GCP the SNP "
                    "measurement covers only Google firmware, so image identity comes from the "
                    "GCE vTPM measured boot (PCR4 boot manager, PCR7 Secure Boot state, PCR8 grub "
                    "cmdline w/ verity.roothash, PCR9 kernel/initrd)."
                )
            flags = self.snp.vtpm_security_flags
            if flags is None or set(flags) != {"2", "3", "4", "5"}:
                raise ValueError(
                    "provider 'gcp' SNP manifest must pin 'snp.vtpm_security_flags' "
                    "with exactly boolean tags 2, 3, 4, and 5"
                )
        elif (
            is_snp and self.snp is not None and self.snp.vtpm_security_flags is not None
        ):
            raise ValueError("snp.vtpm_security_flags is valid only for provider 'gcp'")
        return self

    @classmethod
    def load(cls, path: str | Path) -> "MeasurementManifest":
        return cls.model_validate_json(Path(path).read_text())


class ManifestSignatureError(RuntimeError):
    """Raised when the manifest's cosign/rekor signature cannot be verified."""


def verify_manifest_signature(
    manifest_path: str | Path,
    bundle_path: str | Path,
    certificate_identity: str,
    certificate_oidc_issuer: str,
) -> None:
    """Verify a cosign keyless signature and its Rekor inclusion for the manifest.

    Raises ManifestSignatureError on any failure, so an unverifiable manifest is never used.
    """
    cosign = shutil.which("cosign")
    if not cosign:
        raise ManifestSignatureError(
            "cosign not found on PATH; install cosign to verify the manifest's sigstore/rekor "
            "signature (https://docs.sigstore.dev/cosign/installation)"
        )
    cmd = [
        cosign,
        "verify-blob",
        "--bundle",
        str(bundle_path),
        "--certificate-identity",
        certificate_identity,
        "--certificate-oidc-issuer",
        certificate_oidc_issuer,
        str(manifest_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)  # nosec B603
    if proc.returncode != 0:
        raise ManifestSignatureError(
            f"cosign signature verification failed for {manifest_path}: "
            f"{(proc.stderr or proc.stdout).strip()}"
        )


def verify_manifest_key_signature(
    manifest_path: str | Path,
    signature_path: str | Path,
    public_key_path: str | Path,
) -> None:
    """Verify a detached cosign signature with an explicitly trusted public key."""
    cosign = shutil.which("cosign")
    if not cosign:
        raise ManifestSignatureError(
            "cosign not found on PATH; install cosign to verify the manifest signature "
            "(https://docs.sigstore.dev/cosign/installation)"
        )
    cmd = [
        cosign,
        "verify-blob",
        "--key",
        str(public_key_path),
        "--signature",
        str(signature_path),
        "--insecure-ignore-tlog",
        str(manifest_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)  # nosec B603
    if proc.returncode != 0:
        raise ManifestSignatureError(
            f"cosign key signature verification failed for {manifest_path}: "
            f"{(proc.stderr or proc.stdout).strip()}"
        )


MAX_MANIFEST_BYTES = 1024 * 1024


def read_manifest_bytes(path: str | Path) -> bytes:
    """The manifest, read once and bounded: cosign verifies and the parser reads these bytes."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError(f"the manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    return data


@contextmanager
def private_manifest_copy(data: bytes) -> Iterator[Path]:
    """A private copy of the manifest bytes for cosign (a fresh 0700 directory, a 0600 file).

    Signature verification and parsing then see exactly the same bytes: the caller's path is
    read once, so whoever can rewrite it (a shared, network-mounted or FIFO path) cannot swap an
    unsigned manifest in between the two steps.
    """
    with tempfile.TemporaryDirectory(prefix="chutes-attest-manifest-") as directory:
        path = Path(directory) / "manifest.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
        yield path


def load_verified_manifest(
    manifest_path: str | Path,
    *,
    bundle_path: str | Path | None = None,
    certificate_identity: str | None = None,
    certificate_oidc_issuer: str | None = None,
    signature_path: str | Path | None = None,
    public_key_path: str | Path | None = None,
) -> MeasurementManifest:
    """Verify the manifest's cosign signature and parse it, from ONE read of the file.

    Exactly one mode: keyless (``bundle_path`` + ``certificate_identity`` +
    ``certificate_oidc_issuer``, Rekor-logged) or key (``signature_path`` + ``public_key_path``,
    which does not check Rekor). Raises ``ManifestSignatureError`` when the signature does not
    verify and ``ValueError`` for an incomplete or mixed mode or an oversized manifest.
    """
    keyless = (bundle_path, certificate_identity, certificate_oidc_issuer)
    keyed = (signature_path, public_key_path)
    key_mode = all(keyed) and not any(keyless)
    if not (key_mode or (all(keyless) and not any(keyed))):
        raise ValueError(
            "choose exactly one cosign mode: keyless (bundle, identity, issuer) or key "
            "(signature, public key)"
        )
    data = read_manifest_bytes(manifest_path)
    with private_manifest_copy(data) as copy:
        try:
            if key_mode:
                verify_manifest_key_signature(copy, signature_path, public_key_path)
            else:
                verify_manifest_signature(
                    copy, bundle_path, certificate_identity, certificate_oidc_issuer
                )
        except ManifestSignatureError as exc:
            raise ManifestSignatureError(
                str(exc).replace(str(copy), str(manifest_path))
            ) from None
    return MeasurementManifest.model_validate_json(data)
