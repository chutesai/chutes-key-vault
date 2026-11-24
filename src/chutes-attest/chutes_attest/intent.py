"""Customer-authored expected workload and explicitly approved receipt identities."""

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    model_validator,
)

from .receipt import ReceiptVerificationError, ReleaseReceipt

GCP_IDENTITY_REQUIRED = frozenset(
    {"expected_project_id", "expected_instance_id", "expected_zone"}
)
GCP_IDENTITY_OPTIONAL = frozenset({"expected_project_number", "expected_instance_name"})

# Semantic Versioning 2.0.0 (ASCII digits only; build metadata ignored for precedence).
_SEMVER_IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    rf"(?:-({_SEMVER_IDENTIFIER}(?:\.{_SEMVER_IDENTIFIER})*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def semver_key(value) -> tuple:
    """The Semantic Versioning 2.0.0 precedence key of ``value`` (``MAJOR.MINOR.PATCH`` with an
    optional pre-release, which ranks below its release; build metadata ignored). Raises
    ``ValueError`` for anything else (the ``min_image_version`` floor)."""
    match = _SEMVER.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"not a semantic version: {value!r}")
    major, minor, patch, prerelease = match.groups()
    if prerelease is None:
        rank = (1,)
    else:
        rank = (
            0,
            tuple(
                (0, int(part), "") if part.isdigit() else (1, 0, part)
                for part in prerelease.split(".")
            ),
        )
    return (int(major), int(minor), int(patch), rank)


def validate_gcp_identity(mapping) -> dict:
    """The expected GCE instance identity, in the ``verify_vtpm_quote`` ``expected_*`` grammar.

    The customer's exact project id, zone and numeric instance id are required; the project
    number and instance name are optional. Used by the intent and by the manifest path.
    """
    if not isinstance(mapping, Mapping):
        raise ValueError("gcp_identity must be a JSON object")
    identity = dict(mapping)
    if (
        not GCP_IDENTITY_REQUIRED <= set(identity)
        or set(identity) - GCP_IDENTITY_REQUIRED - GCP_IDENTITY_OPTIONAL
    ):
        raise ValueError("gcp_identity must identify exact project, zone and instance")
    for name, value in identity.items():
        if name in {"expected_instance_id", "expected_project_number"}:
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        elif not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a nonempty string")
    return identity


class VerificationIntent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    receipt_ids: list[str] = Field(min_length=1)
    owner: str = Field(min_length=1)
    chute_id: str | None = None
    job_id: str | None = None
    instance_id: str | None = None
    config_id: str | None = None
    container_manifest_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    serving_spki_sha256: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")
    # sha256 over the attested E2E key's text; e2e_key_intent row.
    e2e_pubkey_sha256: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")
    release_target_sha256: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")
    providers_allowed: list[str] = Field(
        default_factory=lambda: ["bare-metal"], min_length=1
    )
    require_provider_root: StrictBool = True
    require_hardware_qualified: StrictBool = True
    require_reproduced: StrictBool = True
    require_agent_private_statement_key: StrictBool = True
    gpu_uuids: list[str] | None = None
    gcp_identity: dict[str, str | int] | None = None
    allowed_statement_dev_flags: list[
        Literal["CHUTES_RUNTIME_STATEMENT_DIRECT_PORT"]
    ] = Field(default_factory=list)
    min_boot_generation: StrictInt | None = Field(None, ge=0)
    min_lease_generation: StrictInt | None = Field(None, ge=0)
    # Intel security advisories the customer explicitly tolerates (default none): a verified TDX
    # report with a non-empty advisory list passes only when every id is named here.
    accepted_advisory_ids: list[str] = Field(default_factory=list, max_length=64)
    # A receipt published under transparency mode "none" verifies only when this is false; its
    # receipt_transparency row is then SKIPPED and the chutes_receipt root "partial".
    require_transparency: StrictBool = True
    # A superseded release passes the release_active row visibly ("superseded by <id>; accepted
    # until retired") unless this is true; a retired or unknown status fails under every intent.
    require_active_release: StrictBool = False
    # A floor on the measured platform.image_version (semantic-version precedence).
    min_image_version: str | None = Field(None, max_length=128)
    # Pins on the signed launch facts the statement carries: the delivered source hash
    # (code_intent) and the dispatching validator's hotkey (validator_intent).
    code_sha256: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")
    validator_ss58: str | None = Field(None, min_length=1, max_length=128)
    # The subnet an isolated chute's statement must name (workload.isolated_netuid; the
    # isolation_intent row).
    isolated_netuid: StrictInt | None = Field(None, ge=1, le=65535)
    # Container rental: the container's root mode (workload.container_root; the
    # container_root_intent row, always reported). Only ``true`` admits a root statement, and
    # under it a locked-down statement fails; absent or ``false`` admits only a locked-down one.
    container_root: StrictBool | None = None
    # The plaintext config digest of an owner-encrypted image
    # (workload.image_encryption.config_digest; the image_encryption_intent row). An encrypted
    # statement passes only with the owner's key applied (key_state "applied"), and under this
    # pin only with this config digest; a statement without image_encryption fails the pin.
    image_config_digest: str | None = Field(None, pattern=r"^sha256:[0-9a-f]{64}$")
    # An isolated endpoint's caller-set digest (workload.endpoint_isolation.callers_sha256, see
    # statement.endpoint_callers_sha256; the endpoint_isolation_intent row). Under this pin the
    # statement must state isolated mode, exactly this caller set and every restriction of
    # statement.ENDPOINT_ISOLATION_ENFORCED; a statement without the field fails the row.
    endpoint_callers_sha256: str | None = Field(None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_identifiers(self):
        if len(set(self.receipt_ids)) != len(self.receipt_ids) or any(
            not re.fullmatch(r"[0-9a-f]{64}", value) for value in self.receipt_ids
        ):
            raise ValueError("receipt_ids must contain distinct SHA-256 identities")
        if not self.require_provider_root:
            raise ValueError(
                "require_provider_root=false is unsupported; weaker provider-assurance verification is not implemented"
            )
        if set(self.providers_allowed) - {"bare-metal", "gcp"}:
            raise ValueError("unsupported provider in intent")
        if self.gpu_uuids is not None and (
            not self.gpu_uuids or len(set(self.gpu_uuids)) != len(self.gpu_uuids)
        ):
            raise ValueError("gpu_uuids must contain an exact nonempty device set")
        if "gcp" in self.providers_allowed and not self.gcp_identity:
            raise ValueError(
                "GCP provider-root verification requires expected gcp_identity"
            )
        if self.gcp_identity is not None:
            validate_gcp_identity(self.gcp_identity)
        if not self.chute_id and not self.job_id:
            raise ValueError("intent requires chute_id or job_id")
        if len(set(self.accepted_advisory_ids)) != len(
            self.accepted_advisory_ids
        ) or any(
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value)
            for value in self.accepted_advisory_ids
        ):
            raise ValueError("accepted_advisory_ids must be distinct advisory ids")
        if self.min_image_version is not None:
            semver_key(self.min_image_version)
        return self


def load_intent(path: str | Path) -> VerificationIntent:
    from .receipt import _json

    raw = Path(path).read_bytes()
    if len(raw) > 65536:
        raise ReceiptVerificationError("intent exceeds 64 KiB")
    return VerificationIntent.model_validate(_json(raw))


def select_receipt(
    receipts, statement, intent: VerificationIntent, envelope_receipt_id=None
) -> ReleaseReceipt:
    """Select only approved release+image+measurement identity, before hardware checks."""
    if hasattr(statement, "model_dump"):
        statement = statement.model_dump(mode="json", by_alias=True)
    platform = statement["platform"]
    matches = []
    for value in receipts:
        receipt = (
            value
            if isinstance(value, ReleaseReceipt)
            else ReleaseReceipt.model_validate(value)
        )
        if (
            receipt.receipt_id not in intent.receipt_ids
            or receipt.document["release_id"] != platform["release_id"]
        ):
            continue
        artifacts = [
            row
            for row in receipt.document["artifacts"]
            if row["sha256"] == platform["image_sha256"]
            and row["version"] == platform["image_version"]
        ]
        measurements = [
            row
            for row in receipt.document["expected_measurements"]
            if row["name"] == platform["measurement_name"]
            and row["image_sha256"] == platform["image_sha256"]
            and row["provider"] == platform["provider"]
            and row["tee_type"] == platform["tee_type"]
        ]
        if (
            len(artifacts) == 1
            and len(measurements) == 1
            and artifacts[0]["role"] == measurements[0]["role"]
        ):
            matches.append(receipt)
    if envelope_receipt_id is not None:
        # The relay may name which approved revision it attached; it cannot widen the
        # customer's allowed set or replace identity matching.
        matches = [
            receipt for receipt in matches if receipt.receipt_id == envelope_receipt_id
        ]
    if len(matches) != 1:
        raise ReceiptVerificationError(
            "receipt_selected: expected one customer-approved release/artifact/measurement receipt"
        )
    receipt = matches[0]
    if platform["provider"] not in intent.providers_allowed:
        raise ReceiptVerificationError(
            "receipt_selected: provider is not allowed by intent"
        )
    if (
        intent.require_hardware_qualified
        and receipt.document["qualification"]["status"] != "hardware-qualified"
    ):
        raise ReceiptVerificationError(
            "receipt_selected: hardware qualification is required"
        )
    if (
        intent.require_reproduced
        and receipt.document["reproduction"]["matched"] is not True
    ):
        raise ReceiptVerificationError(
            "receipt_selected: independent reproduction is required"
        )
    if (
        intent.release_target_sha256 is not None
        and platform.get("release_target_sha256") != intent.release_target_sha256
    ):
        raise ReceiptVerificationError(
            "receipt_selected: runtime launch target differs from intent"
        )
    return receipt
