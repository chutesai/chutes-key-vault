"""The signed runtime statement: its strict wire model and verification.

The Chutes guest agent produces the statement, the Chutes validator relays it and this module
verifies it. Every model forbids unknown fields, so a verifier that does not know a field refuses
a statement carrying it instead of ignoring it.

The statement quote slot is the ``runtime-statement`` report_data tag:
``sha256(RUNTIME_STATEMENT_TAG || caller_nonce || sha256(canonical(statement - binding)))``, i.e.
``report_data_tags.report_data_nonce("runtime-statement", caller_nonce, commitment)``. The tag is
inlined so this module imports nothing else from the package.

The optional workload fields below are absent (never ``null``) unless they apply, so a statement
that does not use them carries none of their keys:

- ``workload.isolated_netuid``: the integrated subnet the launch, signed by the validator,
  isolated the placement for.
- ``workload.container_root``: present, as ``true``, only when the signed launch runs the container
  as root inside a user namespace (container rental).
- ``workload.image_encryption``: owner-encrypted image layers (``ocicrypt-jwe/v1``): the signed
  config digest and recipient key digest, and whether the measured agent has applied the owner's
  key (``awaiting`` before the decrypting pull, ``applied`` once the pulled image's ID equals the
  signed config digest).
- ``workload.endpoint_isolation``: an isolated endpoint's job, once the measured agent has sealed
  the placement at activation. ``mode`` is ``"isolated"``, ``callers_sha256`` is
  ``endpoint_callers_sha256`` of the signed caller set and ``enforced`` names the restrictions the
  agent enforces (``ENDPOINT_ISOLATION_ENFORCED``, sorted).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from pydantic import BaseModel, ConfigDict, Field, model_serializer, model_validator

MAX_EVIDENCE_BYTES = 2 * 1024 * 1024
HEX = r"^[0-9a-f]{64}$"
RUNTIME_STATEMENT_TAG = b"chutes-report-data/runtime-statement-v1\0"
RUNTIME_STATEMENT_PROTOCOL = "runtime-statement"
# Guest-enforced endpoint isolation: every restriction the measured agent enforces on an isolated
# endpoint's job, sorted. A statement's ``workload.endpoint_isolation.enforced`` names a sorted
# subset; a caller requires exactly this set.
#   no_container_root  the container runs locked down, never as root in a user namespace
#   no_egress          no outbound network access at any stage: the signed egress policy is
#                      restricted and the placement table forwards nothing from or into the
#                      container's bridge, installed before the container exists
#   no_logs            the gate serves no logs (its logging listener refuses every request) and
#                      nothing ships them
#   no_outputs         no output upload; a job completion carries its status and exit code only
#   no_owner_access    no WireGuard peer of any kind, no provisioning token, no SSH key or sshd
#   no_ports           no job ports
#   no_volumes         no default volume, storage session, member or container volume or mount
ENDPOINT_ISOLATION_ENFORCED = (
    "no_container_root",
    "no_egress",
    "no_logs",
    "no_outputs",
    "no_owner_access",
    "no_ports",
    "no_volumes",
)
# The caller-set digest: sha256(ENDPOINT_CALLERS_TAG || ",".join(callers)) over the endpoint's
# caller user ids as canonical UUIDs (lowercase, hyphenated), distinct and sorted ascending.
ENDPOINT_CALLERS_TAG = b"chutes-endpoint-callers-v1\0"
MAX_ENDPOINT_CALLERS = 64
_CANONICAL_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


def endpoint_callers_sha256(callers) -> str:
    """The caller-set digest of an isolated endpoint (see ``ENDPOINT_CALLERS_TAG``).

    ``callers`` must already be the canonical set: 1 to ``MAX_ENDPOINT_CALLERS`` distinct
    lowercase hyphenated UUIDs in ascending order; anything else raises ``ValueError`` (sort and
    canonicalise first: the digest has exactly one input form)."""
    if (
        not isinstance(callers, (list, tuple))
        or not 1 <= len(callers) <= MAX_ENDPOINT_CALLERS
        or any(
            not isinstance(item, str) or _CANONICAL_UUID.fullmatch(item) is None
            for item in callers
        )
        or list(callers) != sorted(set(callers))
    ):
        raise ValueError(
            "endpoint callers must be 1 to 64 distinct canonical UUIDs in ascending order"
        )
    return hashlib.sha256(
        ENDPOINT_CALLERS_TAG + ",".join(callers).encode("ascii")
    ).hexdigest()


class Wire(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, strict=True)


class Platform(Wire):
    tee_type: Literal["tdx", "sev-snp"]
    provider: Literal["bare-metal", "gcp"]
    # "model-a": an instance in Chutes' own Google Cloud project (see model_a_identity);
    # "model-b": a TD on a bare-metal host booted from the signed L0 host image.
    deployment_model: Literal["model-a", "model-b"]
    release_id: str = Field(min_length=1, max_length=128)
    release_target_sha256: str | None = Field(None, pattern=HEX)
    measurement_name: str = Field(min_length=1, max_length=128)
    image_sha256: str = Field(pattern=HEX)
    image_version: str = Field(min_length=1, max_length=128)
    profile_id: str = Field(min_length=1, max_length=128)


class ImageEncryption(Wire):
    scheme: Literal["ocicrypt-jwe/v1"]
    config_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    recipient_spki_sha256: str = Field(pattern=HEX)
    key_state: Literal["awaiting", "applied"]


class EndpointIsolation(Wire):
    mode: Literal["isolated"]
    callers_sha256: str = Field(pattern=HEX)
    enforced: list[
        Literal[
            "no_container_root",
            "no_egress",
            "no_logs",
            "no_outputs",
            "no_owner_access",
            "no_ports",
            "no_volumes",
        ]
    ] = Field(min_length=1, max_length=len(ENDPOINT_ISOLATION_ENFORCED))

    @model_validator(mode="after")
    def _sorted_unique(self):
        if self.enforced != sorted(set(self.enforced)):
            raise ValueError("endpoint_isolation.enforced must be sorted and unique")
        return self


class Workload(Wire):
    kind: Literal["chute", "job"]
    config_id: str = Field(min_length=1, max_length=128)
    instance_id: str = Field(min_length=1, max_length=128)
    chute_id: str = Field(min_length=1, max_length=128)
    job_id: str | None = Field(None, min_length=1, max_length=128)
    owner: str = Field(min_length=1, max_length=128)
    container_manifest_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    descriptor_closure_sha256: str | None = Field(None, pattern=HEX)
    # Signed launch facts the measured agent enforced before pull/run: the delivered chute
    # source hash, the validator identity and the image repository.
    code_sha256: str = Field(pattern=HEX)
    validator_ss58: str = Field(min_length=1, max_length=128)
    container_repository: str = Field(min_length=1, max_length=255)
    # The integrated subnet the signed launch isolated this placement for; the measured agent
    # states it only with a restricted egress policy.
    isolated_netuid: int | None = Field(None, ge=1, le=65535)
    # Root inside the container through a user namespace, which the signed launch asked for and
    # the measured agent applied.
    container_root: Literal[True] | None = None
    # Owner-encrypted image layers: the signed launch's encryption facts and whether the measured
    # agent has applied the owner's key.
    image_encryption: ImageEncryption | None = None
    # An isolated endpoint's job: its mode, caller-set digest and the restrictions the measured
    # agent enforces, stated only once the egress is sealed.
    endpoint_isolation: EndpointIsolation | None = None

    @model_validator(mode="before")
    @classmethod
    def _isolation_absent_never_null(cls, data):
        if isinstance(data, dict) and data.get("isolated_netuid", 0) is None:
            raise ValueError("isolated_netuid: absent when unflagged, never null")
        if isinstance(data, dict) and data.get("image_encryption", 0) is None:
            raise ValueError("image_encryption: absent for a plain image, never null")
        if isinstance(data, dict) and data.get("endpoint_isolation", 0) is None:
            raise ValueError("endpoint_isolation: absent unless stated, never null")
        return data

    @model_validator(mode="after")
    def _endpoint_isolation_is_a_locked_down_job(self):
        if self.endpoint_isolation is not None and (
            self.kind != "job"
            or self.job_id is None
            or self.container_root is not None
            or self.isolated_netuid is not None
        ):
            raise ValueError(
                "endpoint_isolation: only a locked-down job without subnet isolation"
            )
        return self

    @model_validator(mode="before")
    @classmethod
    def _container_root_absent_unless_true(cls, data):
        if (
            isinstance(data, dict)
            and "container_root" in data
            and data["container_root"] is not True
        ):
            raise ValueError("container_root: absent unless true, never null or false")
        return data

    @model_serializer(mode="wrap")
    def _drop_absent_flags(self, handler):
        value = handler(self)
        if isinstance(value, dict):
            for name in (
                "isolated_netuid",
                "container_root",
                "image_encryption",
                "endpoint_isolation",
            ):
                if value.get(name) is None:
                    value.pop(name, None)
        return value


class Generation(Wire):
    workload_process_incarnation: str = Field(min_length=1, max_length=128)
    boot_generation: int = Field(ge=1)
    enrollment_generation: int | None = Field(None, ge=1)
    placement_generation: int | None = Field(None, ge=1)
    process_incarnation: str | None = Field(None, min_length=1, max_length=128)
    attestation_id: str | None = Field(None, min_length=1, max_length=128)
    lease_id: str | None = Field(None, min_length=1, max_length=128)
    lease_generation: int | None = Field(None, ge=1)
    launch_reservation_id: str | None = Field(None, min_length=1, max_length=128)


class Keys(Wire):
    agent_spki_sha256: str = Field(pattern=HEX)
    serving_spki_sha256: str = Field(pattern=HEX)
    serving_certificate_sha256: str = Field(pattern=HEX)
    e2e_pubkey: str | None = Field(None, min_length=1, max_length=8192)


class Gpu(Wire):
    gpu_uuids: list[str] = Field(min_length=1, max_length=64)
    assigned_device_certificate_sha256s: list[str] = Field(min_length=1, max_length=64)
    nvidia_nonce: str = Field(pattern=HEX)
    nvidia_evidence_sha256: str = Field(pattern=HEX)
    # sha256(canonical(bundle.nvswitch_evidence)); the empty-list digest when no switch evidence
    # was collected (the `none` and `nvle` placements alike).
    nvswitch_evidence_sha256: str = Field(pattern=HEX)

    @model_validator(mode="after")
    def exact_sets(self):
        import re

        if self.gpu_uuids != sorted(set(self.gpu_uuids)) or any(
            not re.fullmatch(r"GPU-[0-9a-f-]{36}", value) for value in self.gpu_uuids
        ):
            raise ValueError("GPU UUIDs must be a sorted unique canonical set")
        values = self.assigned_device_certificate_sha256s
        if (
            len(values) != len(self.gpu_uuids)
            or values != sorted(set(values))
            or any(not re.fullmatch(HEX, value) for value in values)
        ):
            raise ValueError("GPU certificates must cover the exact unique device set")
        return self


class Posture(Wire):
    debug_attribute: bool | None
    dev_flags: list[str] = Field(max_length=32)
    serving_key_is_agent_key: bool
    statement_key_exported_to_workload: bool


class Binding(Wire):
    report_data_nonce: str = Field(pattern=HEX)
    report_data_protocol: Literal["runtime-statement"]


class RuntimeStatementV1(Wire):
    schema_: Literal["chutes.runtime-statement.v1"] = Field(alias="schema")
    version: Literal[1]
    issued_at: str = Field(max_length=40)
    expires_at: str = Field(max_length=40)
    caller_nonce: str = Field(pattern=HEX)
    platform: Platform
    workload: Workload
    generation: Generation
    keys: Keys
    gpu: Gpu | None
    posture: Posture
    binding: Binding


class TeeInstanceEvidenceV2(Wire):
    schema_: Literal["chutes.instance-evidence.v2"] = Field(alias="schema")
    version: Literal[2]
    instance_id: str = Field(min_length=1, max_length=128)
    tee_type: Literal["tdx", "sev-snp"]
    provider: Literal["bare-metal", "gcp"]
    deployment_model: Literal["model-a", "model-b"]
    quote: str = Field(min_length=1, max_length=1048576)
    snp_cert_chain: str | None = Field(None, max_length=262144)
    vtpm_quote: dict | None = None
    nvidia_evidence: list[dict] = Field(max_length=64)
    nvswitch_evidence: list[dict] = Field(max_length=64)
    event_log: str | None = Field(None, max_length=1048576)
    event_log_sha256: str | None = Field(None, pattern=HEX)
    statement: RuntimeStatementV1
    statement_signature: str = Field(min_length=1, max_length=2048)
    agent_certificate: str = Field(min_length=1, max_length=16384)
    serving_certificate: str = Field(min_length=1, max_length=16384)
    receipt_id: str | None = Field(None, pattern=HEX)
    measurement_name: str = Field(min_length=1, max_length=128)
    relay: Literal["validator", "direct"]
    # Filled in by the validator's relay from its release record (an unsigned assertion); null
    # from the direct listener.
    release_status: Literal["active", "superseded", "retired"] | None = None
    superseded_by_release_id: str | None = Field(None, min_length=1, max_length=128)


def canonical(value) -> bytes:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json", by_alias=True)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def statement_report_data_nonce(statement) -> str:
    """The tagged ``runtime-statement`` slot over the statement without its binding."""
    value = json.loads(canonical(statement))
    value.pop("binding", None)
    return hashlib.sha256(
        RUNTIME_STATEMENT_TAG
        + bytes.fromhex(value["caller_nonce"])
        + hashlib.sha256(canonical(value)).digest()
    ).hexdigest()


def nvidia_statement_nonce(statement) -> str:
    # The NVIDIA evidence is collected before the CPU quote and its digest enters the quote's
    # commitment, so the GPU block is excluded here to avoid a circular nonce.
    value = json.loads(canonical(statement))
    value.pop("binding", None)
    value.pop("gpu", None)
    return hashlib.sha256(b"chutes-runtime-nvidia-v1\0" + canonical(value)).hexdigest()


def cert_identity(pem):
    cert = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
    der = cert.public_bytes(serialization.Encoding.DER)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return cert, hashlib.sha256(spki).hexdigest(), hashlib.sha256(der).hexdigest()


def sign_bytes(key, data):
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(data)
    raise ValueError("unsupported statement signing key")


def verify_bytes(key, signature, data):
    if isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(signature, data)
    else:
        raise ValueError("unsupported statement verification key")


def validate_runtime_evidence(value, nonce, *, now=None):
    if len(canonical(value)) > MAX_EVIDENCE_BYTES:
        raise ValueError("EVIDENCE_OVERSIZED")
    bundle = TeeInstanceEvidenceV2.model_validate(value)
    statement = bundle.statement
    now = now or datetime.now(timezone.utc)
    issued = datetime.fromisoformat(statement.issued_at.replace("Z", "+00:00"))
    expires = datetime.fromisoformat(statement.expires_at.replace("Z", "+00:00"))
    if (
        issued.tzinfo is None
        or expires.tzinfo is None
        or not 0 < (expires - issued).total_seconds() <= 300
    ):
        raise ValueError("EVIDENCE_FRESHNESS")
    if issued > now or expires <= now or statement.caller_nonce != nonce:
        raise ValueError("EVIDENCE_FRESHNESS")
    if statement.binding.report_data_nonce != statement_report_data_nonce(statement):
        raise ValueError("EVIDENCE_BINDING")
    agent, agent_spki, _ = cert_identity(bundle.agent_certificate)
    leaf, leaf_spki, leaf_digest = cert_identity(bundle.serving_certificate)
    if (
        agent_spki != statement.keys.agent_spki_sha256
        or leaf_spki != statement.keys.serving_spki_sha256
        or leaf_digest != statement.keys.serving_certificate_sha256
    ):
        raise ValueError("EVIDENCE_KEY")
    verify_bytes(
        agent.public_key(),
        base64.b64decode(bundle.statement_signature, validate=True),
        canonical(statement),
    )
    for name in ("tee_type", "provider", "deployment_model", "measurement_name"):
        if getattr(bundle, name) != getattr(statement.platform, name):
            raise ValueError("EVIDENCE_ENVELOPE")
    if bundle.instance_id != statement.workload.instance_id:
        raise ValueError("EVIDENCE_INSTANCE")
    if statement.gpu:
        if (
            statement.gpu.nvidia_nonce != nvidia_statement_nonce(statement)
            or statement.gpu.nvidia_evidence_sha256
            != hashlib.sha256(canonical(bundle.nvidia_evidence)).hexdigest()
            or statement.gpu.nvswitch_evidence_sha256
            != hashlib.sha256(canonical(bundle.nvswitch_evidence)).hexdigest()
        ):
            raise ValueError("EVIDENCE_NVIDIA_BINDING")
    elif bundle.nvidia_evidence or bundle.nvswitch_evidence:
        raise ValueError("EVIDENCE_UNEXPECTED_GPU")
    if bundle.event_log is not None:
        if (
            hashlib.sha256(
                base64.b64decode(bundle.event_log, validate=True)
            ).hexdigest()
            != bundle.event_log_sha256
        ):
            raise ValueError("EVIDENCE_EVENT_LOG")
    elif bundle.event_log_sha256 is not None:
        raise ValueError("EVIDENCE_EVENT_LOG")
    return bundle
