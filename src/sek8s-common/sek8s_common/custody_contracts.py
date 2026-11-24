"""The chutes.custody.v1 wire models between Chutes guests and a custody authority.

A custody authority is the key-custody service a volume's owner names, with its signing keys, in
a policy the owner signs. These models are its policies, envelopes, signed documents, and release
and requester requests. Every model is frozen and refuses unknown fields. Canonical JSON is UTF-8,
sorted keys, compact separators and no trailing newline. All public-key fingerprints are SHA-256
of DER SubjectPublicKeyInfo.
"""

from __future__ import annotations

from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_serializer,
    model_validator,
)

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Identifier = Annotated[str, Field(min_length=1, max_length=256)]
Positive = Annotated[int, Field(ge=1, strict=True)]
Generation = Annotated[int, Field(ge=0, strict=True)]
SubjectKind = Literal[
    "volume_key", "secret_dek", "recovery_seed", "wal_segment", "metadata_wal_key"
]
# storage_td: the confidential VM on a Chutes host that stores volume data; workload_agent: the
# guest agent of a workload; metadata_td: a chutefs metadata VM; byovm_guest: a VM running an image
# the customer brings.
RecipientKind = Literal["storage_td", "workload_agent", "metadata_td", "byovm_guest"]
RequesterKind = Literal["workload_agent", "byovm_guest"]
RequesterOperation = Literal["object_get", "mount"]
WriterKind = Literal["owner", "chutes_api", "metadata_td"]

# Signed-document schema literals: every custody document a TD or the custody authority signs
# names its own type, so no signature of one type verifies as another.
CLAIMS_SCHEMA = "chutes.custody-recipient-claims"
RELEASE_COMMITMENT_SCHEMA = "chutes.custody-release-commitment"
REQUESTER_COMMITMENT_SCHEMA = "chutes.custody-requester-commitment"
CAPABILITY_SCHEMA = "chutes.custody-requester-capability"
REQUESTER_REQUEST_SCHEMA = "chutes.chutefs-requester-request"
# Bounds of the requester grammar; 16 is the most mounts a workload may declare.
MAX_CAPABILITY_MOUNTS = 16
MAX_READ_SUBJECTS = 4096
# A GCP TDX instance in Chutes' own Google Cloud project ("Model A" in chutes-attest) has a
# non-zero MROWNER, bound by an instance identity token the Chutes validator signs. A selector opts
# a TDX workload_agent recipient in to that rule with ``measurements.gcp_tdx_owner`` =
# {"identity_key_ids": [...]}: the launch key ids (sha256 of the key's SubjectPublicKeyInfo DER)
# whose token may bind the TD's MROWNER. Default off. Both requests carry the token as
# ``model_a_identity``, absent (never null) when the recipient holds none, so a request without one
# keeps its exact wire form and an authority without this rule refuses one that has it.
GCP_TDX_OWNER = "gcp_tdx_owner"
MAX_GCP_TDX_IDENTITY_KEY_IDS = 8
MAX_MODEL_A_IDENTITY_BYTES = 8192
ModelAIdentityToken = Annotated[
    str,
    Field(
        min_length=1,
        max_length=MAX_MODEL_A_IDENTITY_BYTES,
        pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$",
    ),
]


def _exact_integer(value, expected):
    if type(value) is not int or value != expected:
        raise ValueError(f"Exact integer version {expected} is required")
    return value


def _sorted_unique(values, what):
    if list(values) != sorted(set(values)):
        raise ValueError(f"{what} must be sorted and unique")
    return values


def gcp_tdx_owner_key_ids(value):
    """The opt-in block's anchored key ids (exactly ``{"identity_key_ids": [...]}``, 1 to 8
    distinct lower-case 64-hex ids); raises ValueError otherwise."""
    key_ids = value.get("identity_key_ids") if isinstance(value, dict) else None
    if (
        not isinstance(value, dict)
        or set(value) != {"identity_key_ids"}
        or not isinstance(key_ids, list)
        or not 1 <= len(key_ids) <= MAX_GCP_TDX_IDENTITY_KEY_IDS
        or len(set(key_ids)) != len(key_ids)
        or any(
            not isinstance(item, str)
            or len(item) != 64
            or any(character not in "0123456789abcdef" for character in item)
            for item in key_ids
        )
    ):
        raise ValueError(
            "gcp_tdx_owner must be exactly identity_key_ids: 1 to 8 distinct lower-case "
            "64-hex launch key ids"
        )
    return tuple(key_ids)


def _model_a_identity_absent_never_null(data):
    if (
        isinstance(data, dict)
        and "model_a_identity" in data
        and data["model_a_identity"] is None
    ):
        raise ValueError("model_a_identity: absent when unused, never null")
    return data


def _drop_absent_model_a_identity(value):
    if isinstance(value, dict) and value.get("model_a_identity") is None:
        value.pop("model_a_identity", None)
    return value


class FrozenWireModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, strict=True, populate_by_name=True
    )


class KeyThreshold(FrozenWireModel):
    key_ids: list[Digest] = Field(min_length=1, max_length=16)
    threshold: Positive

    @model_validator(mode="after")
    def valid_threshold(self):
        if len(set(self.key_ids)) != len(self.key_ids) or self.threshold > len(
            self.key_ids
        ):
            raise ValueError("Invalid signer set/threshold")
        return self


class AuthorityLocator(FrozenWireModel):
    endpoint: str = Field(max_length=2048)
    ca_sha256: Digest
    ca_pem: str = Field(min_length=1, max_length=16384)
    key_ids: list[Digest] = Field(min_length=1, max_length=16)

    @field_validator("endpoint")
    @classmethod
    def https_only(cls, value):
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Authority must have a fixed HTTPS endpoint")
        return value.rstrip("/")


class RecipientSelector(FrozenWireModel):
    tee_type: Literal["tdx", "sev-snp"]
    measurement_name: Identifier
    measurement_version: Identifier
    config_fingerprint: Digest
    trust_set_fingerprint: Digest
    # The customer approves these values; they are never filled in from Chutes' configuration.
    measurements: dict[str, str | int | dict] = Field(min_length=1, max_length=20)
    image_digests: list[str] = Field(default_factory=list, max_length=256)
    code_sha256s: list[Digest] = Field(default_factory=list, max_length=256)
    release_receipt_ids: list[Digest] = Field(default_factory=list, max_length=256)

    @model_validator(mode="after")
    def gcp_tdx_owner_opt_in(self):
        """The GCP TDX opt-in is a TDX selector's, in its exact grammar."""
        if GCP_TDX_OWNER in self.measurements:
            if self.tee_type != "tdx":
                raise ValueError("gcp_tdx_owner applies to TDX selectors only")
            gcp_tdx_owner_key_ids(self.measurements[GCP_TDX_OWNER])
        return self


class RecipientPolicy(FrozenWireModel):
    kind: RecipientKind
    selectors: RecipientSelector
    owner_bindings: dict[str, str | list[str]] = Field(
        default_factory=dict, max_length=16
    )
    subjects: list[Identifier] = Field(min_length=1, max_length=4096)
    # Shared-volume subjects whose plaintext a storage TD may stream to this recipient through a
    # requester capability; `subjects` keep their release semantics.
    read_subjects: list[Identifier] = Field(
        default_factory=list, max_length=MAX_READ_SUBJECTS
    )

    @model_validator(mode="after")
    def workload_code_must_be_pinned(self):
        if self.kind == "workload_agent" and (
            not self.selectors.code_sha256s or not self.selectors.image_digests
        ):
            raise ValueError(
                "Workload recipients require both image and dynamic source code pins"
            )
        return self

    @model_validator(mode="after")
    def gcp_tdx_owner_workload_only(self):
        """Only a workload_agent (a workload in Chutes' own GCP project) opts in to the GCP TDX
        rule."""
        if (
            GCP_TDX_OWNER in self.selectors.measurements
            and self.kind != "workload_agent"
        ):
            raise ValueError("gcp_tdx_owner applies to workload_agent recipients only")
        return self


class BrokerIdentity(FrozenWireModel):
    key_id: Digest | None = None
    selectors: RecipientSelector | None = None

    @model_validator(mode="after")
    def one_identity(self):
        if (self.key_id is None) == (self.selectors is None):
            raise ValueError("Exactly one broker identity is required")
        return self

    @model_validator(mode="after")
    def no_gcp_tdx_owner(self):
        """No broker runs as such a GCP TDX workload; the opt-in is refused here."""
        if self.selectors is not None and GCP_TDX_OWNER in self.selectors.measurements:
            raise ValueError("gcp_tdx_owner applies to workload_agent recipients only")
        return self


class BrokerPolicy(FrozenWireModel):
    kind: Literal["chutes_api", "metadata_td"]
    identity: BrokerIdentity
    subjects: list[Identifier] = Field(min_length=1, max_length=4096)
    operations: list[
        Literal["state_read", "bundle_read", "writer_acquire", "commit"]
    ] = Field(min_length=1, max_length=4)


class TransferPolicy(FrozenWireModel):
    allowed_authority_key_ids: list[Digest] = Field(default_factory=list, max_length=32)


class PolicyDefaults(FrozenWireModel):
    apply_to_default_volumes: bool = False


class CustodyPolicyV1(FrozenWireModel):
    schema_: Literal["chutes.custody-policy"] = Field(
        default="chutes.custody-policy", alias="schema"
    )
    version: Literal[1] = 1
    policy_id: Digest
    owner_id: Identifier
    policy_generation: Positive
    custody_mode: Literal["customer", "hosted_blind"]
    authority: AuthorityLocator
    signers: KeyThreshold
    recipients: list[RecipientPolicy] = Field(default_factory=list, max_length=256)
    brokers: list[BrokerPolicy] = Field(default_factory=list, max_length=256)
    software_updates: Literal["pinned", "allow_newer_same_name"] = "pinned"
    recovery: KeyThreshold
    transfer: TransferPolicy = Field(default_factory=TransferPolicy)
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    secrets_delivery: Literal["sealed", "legacy"] = "sealed"
    support_log_access: bool = False
    hosted_bootstrap: dict | None = None
    issued_at: int = Field(ge=0, strict=True)
    not_after: int = Field(ge=1, strict=True)

    @field_validator("version", mode="before")
    @classmethod
    def exact_version(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError("Exact integer version 1 is required")
        return value

    @model_validator(mode="after")
    def lifetime(self):
        if self.not_after <= self.issued_at:
            raise ValueError("Policy validity interval is empty")
        return self


class DocumentSignature(FrozenWireModel):
    key_id: Digest
    sig: str = Field(min_length=1, max_length=2048)
    algorithm: Literal["ed25519", "rsa-pkcs1-sha256", "ecdsa-sha256"] = "ed25519"


class CustodySignedDocumentV1(FrozenWireModel):
    document: str = Field(min_length=1, max_length=4 * 1024 * 1024)
    document_sha256: Digest
    signatures: list[DocumentSignature] = Field(min_length=1, max_length=16)


class SignedRequest(FrozenWireModel):
    signed: CustodySignedDocumentV1
    public_keys: dict[Digest, str] = Field(min_length=1, max_length=64)
    recipient_evidence: CustodyReleaseRequestV1 | None = None


class PolicyChain(FrozenWireModel):
    policies: list[CustodySignedDocumentV1] = Field(min_length=1, max_length=1024)
    public_keys: dict[Digest, str] = Field(min_length=1, max_length=256)


class CustodyEnvelopeV1(FrozenWireModel):
    envelope_id: Identifier
    envelope_kind: Literal["custody", "release"]
    policy_id: Digest
    policy_generation: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    key_epoch: Positive
    kek_key_id: Digest
    recipient_pub_sha256: Digest | None = None
    eph_pub: str = Field(min_length=1, max_length=512)
    ciphertext: str = Field(min_length=1, max_length=2 * 1024 * 1024)
    header_sha256: Digest

    @model_validator(mode="after")
    def recipient_binding(self):
        if (self.envelope_kind == "release") != (self.recipient_pub_sha256 is not None):
            raise ValueError("Release envelopes require an exclusive recipient binding")
        return self


class CustodyRecipientClaimsInputV1(FrozenWireModel):
    """The base claims of a recipient; ``CustodyRecipientClaimsV1`` adds the fields that bind them
    to one commitment.

    ``ssh_enabled``, ``owner_connect`` and ``owner_access_key_sha256`` describe the owner's access:
    the owner SSH key installed for the workload at release time, and whether the bridge that
    carries the owner's own connections into the workload is mounted.
    """

    config_id: Identifier
    user_id: Identifier
    chute_id: Identifier | None = None
    job_id: Identifier | None = None
    container_manifest_digest: str = Field(min_length=1, max_length=256)
    server_id: Identifier
    lease_id: Identifier | None = None
    lease_generation: Positive | None = None
    recipient_kind: RecipientKind
    issued_at: int = Field(ge=0, strict=True)
    measurement_name: Identifier
    measurement_version: Identifier
    config_fingerprint: Digest
    trust_set_fingerprint: Digest
    code_sha256: Digest | None = None
    filesystem_id: Identifier | None = None
    vm_id: Identifier | None = None
    ssh_enabled: bool = False
    owner_connect: bool = False
    owner_access_key_sha256: Digest | None = None


class CustodyRecipientClaimsV1(CustodyRecipientClaimsInputV1):
    """Claims v2: the TD's key signs the binding fields of the exact commitment it submits.

    A signed claims document is usable with one nonce and commitment only, at the authority
    whose customer-approved key ids it names.
    """

    schema_: Literal["chutes.custody-recipient-claims"] = Field(alias="schema")
    version: Literal[2]
    commitment_schema: Literal[
        "chutes.custody-release-commitment", "chutes.custody-requester-commitment"
    ]
    nonce: Digest
    policy_id: Digest
    policy_generation: Positive
    custody_epoch: Positive
    authority_key_ids: list[Digest] = Field(min_length=1, max_length=16)
    recipient_pub_sha256: Digest | None = None
    requester_spki_sha256: Digest | None = None

    @field_validator("version", mode="before")
    @classmethod
    def exact_version(cls, value):
        return _exact_integer(value, 2)

    @field_validator("authority_key_ids")
    @classmethod
    def sorted_authority_key_ids(cls, value):
        return _sorted_unique(value, "authority_key_ids")

    @model_validator(mode="after")
    def one_key_binding(self):
        release = self.commitment_schema == RELEASE_COMMITMENT_SCHEMA
        if (
            release
            and (
                self.recipient_pub_sha256 is None
                or self.requester_spki_sha256 is not None
            )
        ) or (
            not release
            and (
                self.requester_spki_sha256 is None
                or self.recipient_pub_sha256 is not None
            )
        ):
            raise ValueError("Claims carry exactly the commitment's key binding")
        return self


class CustodyReleaseCommitmentV1(FrozenWireModel):
    schema_: Literal["chutes.custody-release-commitment"] = Field(alias="schema")
    version: Literal[2]
    request_id: Identifier
    policy_id: Digest
    subject_kind: SubjectKind
    subject_id: Identifier
    key_epoch: Positive
    recipient_kind: RecipientKind
    recipient_pub_sha256: Digest
    claims_sha256: Digest
    nonce: Digest
    custody_epoch: Positive
    policy_generation: Positive
    authority_key_ids: list[Digest] = Field(min_length=1, max_length=16)

    @field_validator("version", mode="before")
    @classmethod
    def exact_version(cls, value):
        return _exact_integer(value, 2)

    @field_validator("authority_key_ids")
    @classmethod
    def sorted_authority_key_ids(cls, value):
        return _sorted_unique(value, "authority_key_ids")


class CustodyReleaseRequestV1(FrozenWireModel):
    commitment: CustodyReleaseCommitmentV1
    recipient_pub: str = Field(min_length=1, max_length=512)
    recipient_claims: CustodySignedDocumentV1
    quote: str = Field(min_length=1, max_length=2 * 1024 * 1024)
    tee_type: Literal["tdx", "sev-snp"]
    attested_cert: str = Field(min_length=1, max_length=16384)
    attested_spki_sha256: Digest
    snp_cert_chain: str | None = Field(default=None, max_length=65536)
    vtpm_quote: dict | None = None
    # A GCP TDX workload recipient's instance identity token (see GCP_TDX_OWNER); absent, never
    # null.
    model_a_identity: ModelAIdentityToken | None = None

    @model_validator(mode="before")
    @classmethod
    def model_a_identity_absent_never_null(cls, data):
        return _model_a_identity_absent_never_null(data)

    @model_serializer(mode="wrap")
    def drop_absent_model_a_identity(self, handler):
        return _drop_absent_model_a_identity(handler(self))


class CustodyReleaseResponseV1(FrozenWireModel):
    request_id: Identifier
    envelope: CustodyEnvelopeV1
    key_epoch: Positive
    release_id: Identifier
    authority_signature: CustodySignedDocumentV1


class MountEntry(FrozenWireModel):
    """One private mount a requester asks to reach: its volume, its metadata filesystem, mode."""

    volume_id: str
    filesystem_id: str
    mode: Literal["rw", "ro"]

    @field_validator("volume_id", "filesystem_id")
    @classmethod
    def canonical_uuid(cls, value):
        if str(UUID(value)) != value:
            raise ValueError("mount identifiers must be canonical UUIDs")
        return value


class CapabilityMountEntry(MountEntry):
    """A granted mount, with the metadata writer the custody authority admits for it."""

    writer_generation: Positive
    writer_kind: WriterKind
    writer_identity_sha256: Digest


def _unique_mounts(mounts):
    """Each (volume_id, mode) is named once: two declarations of one volume (a read-only
    and a read-write path) are two entries, one volume in one mode is one entry."""
    if len({(mount.volume_id, mount.mode) for mount in mounts}) != len(mounts):
        raise ValueError("A mount volume is named once per mode")


def _single_operation(operations, read_subjects, mounts):
    if operations == ["mount"]:
        if read_subjects or not 1 <= len(mounts) <= MAX_CAPABILITY_MOUNTS:
            raise ValueError(
                "A mount capability names 1..16 mounts and no read subjects"
            )
    elif operations == ["object_get"]:
        if mounts or not 1 <= len(read_subjects) <= MAX_READ_SUBJECTS:
            raise ValueError(
                "An object_get capability names 1..4096 read subjects only"
            )
    else:
        raise ValueError("A capability carries exactly one operation")


class CustodyRequesterCommitmentV1(FrozenWireModel):
    """What a requester's fresh attested proof commits to."""

    schema_: Literal["chutes.custody-requester-commitment"] = Field(alias="schema")
    version: Literal[1]
    request_id: Identifier
    policy_id: Digest
    policy_generation: Positive
    custody_epoch: Positive
    recipient_kind: RequesterKind
    requester_spki_sha256: Digest
    operations: list[RequesterOperation] = Field(min_length=1, max_length=2)
    mounts: list[MountEntry] = Field(
        default_factory=list, max_length=MAX_CAPABILITY_MOUNTS
    )
    claims_sha256: Digest
    nonce: Digest
    authority_key_ids: list[Digest] = Field(min_length=1, max_length=16)

    @field_validator("version", mode="before")
    @classmethod
    def exact_version(cls, value):
        return _exact_integer(value, 1)

    @field_validator("operations")
    @classmethod
    def sorted_operations(cls, value):
        return _sorted_unique(value, "operations")

    @field_validator("authority_key_ids")
    @classmethod
    def sorted_authority_key_ids(cls, value):
        return _sorted_unique(value, "authority_key_ids")

    @model_validator(mode="after")
    def mounts_iff_mount(self):
        if ("mount" in self.operations) != bool(self.mounts):
            raise ValueError("Mounts are named exactly when a mount is requested")
        _unique_mounts(self.mounts)
        return self


class CustodyRequesterRequestV1(FrozenWireModel):
    """A requester proof: a release request without a recipient key."""

    commitment: CustodyRequesterCommitmentV1
    recipient_claims: CustodySignedDocumentV1
    quote: str = Field(min_length=1, max_length=2 * 1024 * 1024)
    tee_type: Literal["tdx", "sev-snp"]
    attested_cert: str = Field(min_length=1, max_length=16384)
    attested_spki_sha256: Digest
    snp_cert_chain: str | None = Field(default=None, max_length=65536)
    vtpm_quote: dict | None = None
    # A GCP TDX workload requester's instance identity token (see GCP_TDX_OWNER); absent, never
    # null.
    model_a_identity: ModelAIdentityToken | None = None

    @model_validator(mode="before")
    @classmethod
    def model_a_identity_absent_never_null(cls, data):
        return _model_a_identity_absent_never_null(data)

    @model_serializer(mode="wrap")
    def drop_absent_model_a_identity(self, handler):
        return _drop_absent_model_a_identity(handler(self))


class CustodyRequesterCapabilityV1(FrozenWireModel):
    """An authority-signed, single-operation requester capability.

    ``["mount"]`` names 1..16 mounts with their admitted metadata writers and no read subjects;
    ``["object_get"]`` names 1..4096 shared-volume read subjects and no mounts. Every subject is
    listed by a recipient whose complete selector the verified evidence satisfied.
    """

    schema_: Literal["chutes.custody-requester-capability"] = Field(alias="schema")
    version: Literal[1]
    capability_id: Identifier
    policy_id: Digest
    policy_generation: Positive
    custody_epoch: Positive
    recipient_kind: RequesterKind
    requester_spki_sha256: Digest
    operations: list[RequesterOperation] = Field(min_length=1, max_length=1)
    read_subjects: list[Identifier] = Field(
        default_factory=list, max_length=MAX_READ_SUBJECTS
    )
    mounts: list[CapabilityMountEntry] = Field(
        default_factory=list, max_length=MAX_CAPABILITY_MOUNTS
    )
    claims_sha256: Digest
    commitment_sha256: Digest
    issued_at: int = Field(ge=0, strict=True)
    expires_at: int = Field(ge=1, strict=True)

    @field_validator("version", mode="before")
    @classmethod
    def exact_version(cls, value):
        return _exact_integer(value, 1)

    @field_validator("read_subjects")
    @classmethod
    def sorted_read_subjects(cls, value):
        return _sorted_unique(value, "read_subjects")

    @model_validator(mode="after")
    def single_operation(self):
        _single_operation(self.operations, self.read_subjects, self.mounts)
        _unique_mounts(self.mounts)
        if self.expires_at <= self.issued_at:
            raise ValueError("Capability validity interval is empty")
        return self


class CustodySubjectState(FrozenWireModel):
    subject_kind: SubjectKind
    subject_id: Identifier
    current_key_epoch: Positive
    writer_generation: Generation
    state_head: Generation
    state_head_sha256: Digest
    epochs: dict[str, Literal["active", "retiring", "retired", "revoked"]]
    # The subject's current writer; set only in signed reads.
    writer_kind: WriterKind | None = None
    writer_identity_sha256: Digest | None = None


class CustodyStateV1(FrozenWireModel):
    policy_id: Digest
    policy_generation: Positive
    document_sha256: Digest
    custody_epoch: Positive
    kek_key_id: Digest
    kek_pub: str
    subjects: list[CustodySubjectState] = Field(default_factory=list, max_length=4096)
    authority_key_id: Digest
    committed_at: int
    request_nonce: Digest
    state: Literal["active", "fenced"] = "active"
    successor: AuthorityLocator | None = None


class CustodyWriterAcquireV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    holder_kind: Literal["owner", "chutes_api", "metadata_td"]
    holder_identity_sha256: Digest
    expected_generation: Generation
    lease_seconds: int = Field(default=60, ge=1, le=300, strict=True)


class CustodyWriterRenewV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    writer_generation: Positive
    holder_identity_sha256: Digest
    lease_seconds: int = Field(default=60, ge=1, le=300, strict=True)


class CustodyLogPageRequestV1(FrozenWireModel):
    operation: Literal["log_read"] = "log_read"
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    expected_head: Generation
    expected_head_sha256: Digest
    after_seq: Generation
    limit: int = Field(default=128, ge=1, le=128, strict=True)
    nonce: Digest


class CustodyBlobPutV1(FrozenWireModel):
    operation: Literal["blob_put"] = "blob_put"
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    sha256: Digest
    ciphertext: str = Field(min_length=1, max_length=699052)


class CustodyBlobGetV1(FrozenWireModel):
    operation: Literal["blob_get"] = "blob_get"
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    sha256: Digest
    expected_head: Generation
    expected_head_sha256: Digest
    nonce: Digest


class CustodyWriterGrantV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    writer_generation: Positive
    fenced_generation: Generation
    holder_identity_sha256: Digest
    lease_expires_at: int


class CustodyCommitEntry(FrozenWireModel):
    entry_sha256: Digest
    ciphertext: str | None = Field(default=None, max_length=1024 * 1024)
    ciphertext_ref: str | None = Field(default=None, max_length=2048)
    kind: Literal["checkpoint", "log"]

    @model_validator(mode="after")
    def one_ciphertext(self):
        if (self.ciphertext is None) == (self.ciphertext_ref is None):
            raise ValueError(
                "Provide ciphertext or an opaque immutable ciphertext reference"
            )
        return self


class CustodyCommitRequestV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    writer_generation: Positive
    expected_head: Generation
    expected_head_sha256: Digest
    entries: list[CustodyCommitEntry] = Field(min_length=1, max_length=64)


class CustodyCommitResponseV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_kind: SubjectKind
    subject_id: Identifier
    head: Positive
    head_sha256: Digest
    committed_at: int


class CustodyRotateRequestV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_id: Identifier
    subject_kind: SubjectKind
    new_key_epoch: Positive
    envelope: CustodyEnvelopeV1


class CustodyRevocationV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    subject_id: Identifier
    subject_kind: SubjectKind
    key_epoch: Positive
    effective_key_epoch: Positive


class CustodyTransferPrepareV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    custody_epoch: Positive
    new_authority: AuthorityLocator
    new_custody_epoch: Positive
    state_snapshot_sha256: Digest
    recipient_kek_pub: str = Field(max_length=512)
    recipient_kek_key_id: Digest


class CustodyTransferReceiptV1(FrozenWireModel):
    policy_id: Digest
    from_custody_epoch: Positive
    to_custody_epoch: Positive
    fenced_at: int
    state_snapshot_sha256: Digest
    successor: AuthorityLocator
    authority_key_id: Digest
    bundle_sha256: Digest


class CustodyTransferCompleteV1(FrozenWireModel):
    request_id: Identifier
    policy_id: Digest
    receipt: CustodySignedDocumentV1
    bundle: dict
    policy_chain: PolicyChain
    authority_public_key: str


class CustodyTransferExportV1(FrozenWireModel):
    operation: Literal["transfer_export"] = "transfer_export"
    request_id: Identifier
    policy_id: Digest
    to_custody_epoch: Positive
    after_ordinal: Generation
    limit: int = Field(default=128, ge=1, le=128, strict=True)
    nonce: Digest


class CustodyTransferImportV1(CustodyTransferCompleteV1):
    page: CustodySignedDocumentV1


class CustodyBrokerBundleV1(FrozenWireModel):
    state: CustodySignedDocumentV1
    policy_chain: PolicyChain
    envelopes: list[CustodyEnvelopeV1] = Field(max_length=4096)
    commit_log: list[dict] = Field(default_factory=list, max_length=16384)
    commit_log_complete: bool = False
    log_page_path: Literal["/recovery/log-page"] = "/recovery/log-page"
    request_nonce: Digest


class VolumeCustodyDescriptorV1(FrozenWireModel):
    volume_id: Identifier
    custody_mode: Literal[
        "chutes_managed", "custody_pending", "migrating", "customer", "hosted_blind"
    ]
    policy_id: Digest | None = None
    policy_generation: Positive | None = None
    authority: AuthorityLocator | None = None
    current_key_epoch: Positive | None = None
    target_policy_id: Digest | None = None
    target_key_epoch: Positive | None = None
    policy_chain: PolicyChain | None = None


SignedRequest.model_rebuild()
