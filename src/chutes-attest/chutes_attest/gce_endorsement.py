"""GCE confidential-computing launch-endorsement verification.

For every Confidential VM firmware (UEFI) build it releases, Google signs a ``VMLaunchEndorsement``:
a serialized ``VMGoldenMeasurement`` naming the build (the SHA-384 of the published binary), its
security version number (SVN) and the launch values that binary produces (the SEV-SNP launch
MEASUREMENT per launch-VMSA count; the TDX MRTD), signed by a ``GCE-uefi-signer`` key that the GCE
confidential-computing TCB root certifies (google/gce-tcb-verifier ``proto/endorsement.proto``,
``verify/verify.go``).  This module follows Google's verifier (the provenance rule, the signer
certificate checked against the root at a given time, the payload signature with exactly
RSASSA-PSS/SHA-256) and adds what Google leaves to policy:

- a strict protobuf reader with no protobuf dependency.  It refuses an unknown field number, a
  singular field seen twice, a duplicate map key, an unexpected wire type, a varint longer than 64
  bits, a length past its enclosing message and every length-pinned field of another size, so a
  field Google adds is refused rather than silently ignored;
- the root pinned inline by its SHA-256 and checked at import;
- one signature scheme (RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt) for the
  certificate chain and the payload;
- the signer's issuer compared with the root's subject as raw DER cut from each certificate's
  ``TBSCertificate``.  No ``Name`` is decoded: Google's names carry ``C=USA`` (three characters),
  which makes cryptography warn on decoding;
- neither ``ca_bundle`` (the golden's or the SEV-SNP block's) is ever a trust anchor.

Nothing here fetches.  ``gce_endorsement_object_name`` and ``gce_firmware_binary_object_name`` name
Google's storage objects for tools and refusal messages.  The ``trusted_root_der`` keyword exists
for tests; verification paths never pass it.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
import uuid
from dataclasses import dataclass
from typing import Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class GceEndorsementError(ValueError):
    """A launch endorsement that is malformed or does not verify (never admitted)."""


# GCE-cc-tcb-root_1.crt (https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt):
# CN=GCE-cc-tcb-root, serialNumber=1, valid 2023-10-16 to 2048-10-15, BasicConstraints critical
# CA:TRUE pathlen 0, RSA 4096, self-signed with RSASSA-PSS/SHA-256/salt 32.  The DER bytes are
# pinned by GCE_CC_TCB_ROOT_SHA256.
_GCE_CC_TCB_ROOT_DER_B64 = (
    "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"
)
GCE_CC_TCB_ROOT_DER: bytes = base64.b64decode(_GCE_CC_TCB_ROOT_DER_B64, validate=True)
GCE_CC_TCB_ROOT_SHA256 = "e876bc6978bf4f3da445f98a0a82363c8c0bae5a1fc033c6df65846a6cb0f18c"
if hashlib.sha256(GCE_CC_TCB_ROOT_DER).hexdigest() != GCE_CC_TCB_ROOT_SHA256:  # pragma: no cover
    raise RuntimeError("the embedded GCE confidential-computing TCB root does not hash to its pin")

# Google's CVM UEFI family id (gce-tcb-verifier sev/endorsement.go GCEUefiFamilyID).
GCE_UEFI_FAMILY_ID = "f73a6949-e8f3-473b-9553-e40e056fa3a2"
# A golden measurement dated after this instant must name its build provenance (a changelist number
# or a commit); gce-tcb-verifier verify/verify.go uefiReleaseChangeDate.
PROVENANCE_REQUIRED_AFTER = dt.datetime(2024, 8, 2, tzinfo=dt.timezone.utc)
# The lowest firmware SVN accepted whatever a pin's signed floor says: every endorsement observed
# carries SVN 2 for both technologies.
GCE_FIRMWARE_SVN_CODE_FLOOR = 2
MAX_ENDORSEMENT_BYTES = 64 * 1024
MIN_SIGNER_RSA_BITS = 3072

_PSS_SHA256_SALT32 = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
_HEX96 = re.compile(r"[0-9a-fA-F]{96}")
_MAX_TIMESTAMP_SECONDS = 253402300799  # 9999-12-31T23:59:59Z, google.protobuf.Timestamp's bound

# --- the strict protobuf reader ----------------------------------------------------------------

_VARINT = 0
_LEN = 2

# message -> {field number: (name, wire type, repeated)}; google/gce-tcb-verifier
# proto/endorsement.proto at commit 022f7554.
_ENDORSEMENT_FIELDS = {1: ("serialized_uefi_golden", _LEN, False), 2: ("signature", _LEN, False)}
_GOLDEN_FIELDS = {
    1: ("timestamp", _LEN, False),
    2: ("cl_spec", _VARINT, False),
    3: ("commit", _LEN, False),
    4: ("cert", _LEN, False),
    5: ("digest", _LEN, False),
    6: ("ca_bundle", _LEN, False),
    7: ("sev_snp", _LEN, False),
    8: ("tdx", _LEN, False),
}
_TIMESTAMP_FIELDS = {1: ("seconds", _VARINT, False), 2: ("nanos", _VARINT, False)}
_SNP_FIELDS = {
    1: ("svn", _VARINT, False),
    2: ("measurements", _LEN, True),
    3: ("family_id", _LEN, False),
    4: ("image_id", _LEN, False),
    5: ("policy", _VARINT, False),
    6: ("ca_bundle", _LEN, False),
    7: ("svsm_measurement", _LEN, False),
}
_SNP_MEASUREMENTS_ENTRY_FIELDS = {1: ("key", _VARINT, False), 2: ("value", _LEN, False)}
_TDX_FIELDS = {1: ("svn", _VARINT, False), 2: ("measurements", _LEN, True)}
_TDX_MEASUREMENT_FIELDS = {
    1: ("ram_gib", _VARINT, False),
    2: ("early_accept", _VARINT, False),
    3: ("mrtd", _LEN, False),
}


def _read_varint(buf: bytes, pos: int, end: int, where: str) -> tuple[int, int]:
    value = 0
    for index in range(10):
        if pos >= end:
            raise GceEndorsementError(f"{where}: truncated varint")
        byte = buf[pos]
        pos += 1
        if index == 9 and byte > 1:
            raise GceEndorsementError(f"{where}: varint longer than 64 bits")
        value |= (byte & 0x7F) << (7 * index)
        if not byte & 0x80:
            return value, pos
    raise GceEndorsementError(f"{where}: varint longer than 10 bytes")  # pragma: no cover


def _parse_message(buf: bytes, schema: dict, message: str) -> dict[str, list]:
    """Every field of ``buf`` by name; any field number ``schema`` does not know is refused."""
    fields: dict[str, list] = {}
    pos, end = 0, len(buf)
    while pos < end:
        key, pos = _read_varint(buf, pos, end, f"{message} field key")
        number, wire_type = key >> 3, key & 7
        spec = schema.get(number)
        if spec is None:
            raise GceEndorsementError(
                f"{message}: unknown field number {number} (wire type {wire_type}) refused"
            )
        name, expected_wire_type, repeated = spec
        where = f"{message}.{name} (field {number})"
        if wire_type != expected_wire_type:
            raise GceEndorsementError(
                f"{where}: wire type {wire_type}, expected {expected_wire_type}"
            )
        if wire_type == _VARINT:
            value, pos = _read_varint(buf, pos, end, where)
        else:
            length, pos = _read_varint(buf, pos, end, where)
            if length > end - pos:
                raise GceEndorsementError(
                    f"{where}: length {length} runs past the end of {message}"
                )
            value = bytes(buf[pos : pos + length])
            pos += length
        values = fields.setdefault(name, [])
        if values and not repeated:
            raise GceEndorsementError(f"{where}: a singular field appears more than once")
        values.append(value)
    return fields


def _single(fields: dict[str, list], name: str, default):
    values = fields.get(name)
    return values[0] if values else default


def _unsigned(value: int, bits: int, where: str) -> int:
    if value >= 1 << bits:
        raise GceEndorsementError(f"{where}: {value} does not fit uint{bits}")
    return value


def _length(value: bytes, sizes: tuple[int, ...], where: str) -> bytes:
    if len(value) not in sizes:
        expected = " or ".join(str(size) for size in sizes)
        raise GceEndorsementError(f"{where}: {len(value)} bytes, expected {expected}")
    return value


@dataclass(frozen=True)
class ParsedSnpEndorsement:
    svn: int
    measurements: tuple[tuple[int, bytes], ...]
    family_id: bytes
    image_id: bytes
    policy: int
    ca_bundle: bytes
    svsm_measurement: bytes


@dataclass(frozen=True)
class ParsedTdxMeasurement:
    ram_gib: int
    early_accept: bool
    mrtd: bytes


@dataclass(frozen=True)
class ParsedTdxEndorsement:
    svn: int
    measurements: tuple[ParsedTdxMeasurement, ...]


@dataclass(frozen=True)
class ParsedGoldenMeasurement:
    timestamp: Optional[dt.datetime]
    cl_spec: int
    commit: bytes
    cert: bytes
    digest: bytes
    ca_bundle: bytes
    sev_snp: Optional[ParsedSnpEndorsement]
    tdx: Optional[ParsedTdxEndorsement]


@dataclass(frozen=True)
class ParsedLaunchEndorsement:
    """A strictly parsed, NOT verified endorsement (``verify_launch_endorsement`` verifies)."""

    serialized_uefi_golden: bytes
    signature: bytes
    golden: ParsedGoldenMeasurement


def _parse_timestamp(buf: bytes) -> dt.datetime:
    fields = _parse_message(buf, _TIMESTAMP_FIELDS, "Timestamp")
    seconds = _single(fields, "seconds", 0)
    nanos = _single(fields, "nanos", 0)
    if seconds >= 1 << 63 or seconds > _MAX_TIMESTAMP_SECONDS:
        raise GceEndorsementError("Timestamp.seconds is outside 1970-01-01 .. 9999-12-31")
    if nanos >= 10**9:
        raise GceEndorsementError("Timestamp.nanos must be below 10^9")
    return dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc) + dt.timedelta(
        microseconds=nanos // 1000
    )


def _parse_snp(buf: bytes) -> ParsedSnpEndorsement:
    fields = _parse_message(buf, _SNP_FIELDS, "VMSevSnp")
    measurements: dict[int, bytes] = {}
    for entry in fields.get("measurements", []):
        entry_fields = _parse_message(
            entry, _SNP_MEASUREMENTS_ENTRY_FIELDS, "VMSevSnp.measurements entry"
        )
        key = _unsigned(_single(entry_fields, "key", 0), 32, "VMSevSnp.measurements key")
        value = _length(_single(entry_fields, "value", b""), (48,), f"VMSevSnp.measurements[{key}]")
        if key in measurements:
            raise GceEndorsementError(f"VMSevSnp.measurements: duplicate map key {key}")
        measurements[key] = value
    return ParsedSnpEndorsement(
        svn=_unsigned(_single(fields, "svn", 0), 32, "VMSevSnp.svn"),
        measurements=tuple(sorted(measurements.items())),
        family_id=_length(_single(fields, "family_id", b""), (16,), "VMSevSnp.family_id"),
        image_id=_length(_single(fields, "image_id", b""), (16,), "VMSevSnp.image_id"),
        policy=_single(fields, "policy", 0),
        ca_bundle=_single(fields, "ca_bundle", b""),
        svsm_measurement=_length(
            _single(fields, "svsm_measurement", b""), (0, 48), "VMSevSnp.svsm_measurement"
        ),
    )


def _parse_tdx(buf: bytes) -> ParsedTdxEndorsement:
    fields = _parse_message(buf, _TDX_FIELDS, "VMTdx")
    measurements = []
    for entry in fields.get("measurements", []):
        entry_fields = _parse_message(entry, _TDX_MEASUREMENT_FIELDS, "VMTdx.Measurement")
        early_accept = _single(entry_fields, "early_accept", 0)
        if early_accept not in (0, 1):
            raise GceEndorsementError("VMTdx.Measurement.early_accept is not a bool")
        measurements.append(
            ParsedTdxMeasurement(
                ram_gib=_unsigned(_single(entry_fields, "ram_gib", 0), 32, "VMTdx.ram_gib"),
                early_accept=bool(early_accept),
                mrtd=_length(_single(entry_fields, "mrtd", b""), (48,), "VMTdx.Measurement.mrtd"),
            )
        )
    return ParsedTdxEndorsement(
        svn=_unsigned(_single(fields, "svn", 0), 32, "VMTdx.svn"),
        measurements=tuple(measurements),
    )


def parse_launch_endorsement(blob: bytes) -> ParsedLaunchEndorsement:
    """Strictly parse a serialized ``VMLaunchEndorsement`` (no signature is checked here)."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise GceEndorsementError("a launch endorsement must be bytes")
    blob = bytes(blob)
    if not blob:
        raise GceEndorsementError("the launch endorsement is empty")
    if len(blob) > MAX_ENDORSEMENT_BYTES:
        raise GceEndorsementError(
            f"the launch endorsement is {len(blob)} bytes, "
            f"over the {MAX_ENDORSEMENT_BYTES}-byte bound"
        )
    outer = _parse_message(blob, _ENDORSEMENT_FIELDS, "VMLaunchEndorsement")
    payload = _single(outer, "serialized_uefi_golden", b"")
    signature = _single(outer, "signature", b"")
    if not payload:
        raise GceEndorsementError("VMLaunchEndorsement carries no serialized_uefi_golden")
    if not signature:
        raise GceEndorsementError("VMLaunchEndorsement carries no signature")
    fields = _parse_message(payload, _GOLDEN_FIELDS, "VMGoldenMeasurement")
    timestamp = _single(fields, "timestamp", None)
    sev_snp = _single(fields, "sev_snp", None)
    tdx = _single(fields, "tdx", None)
    golden = ParsedGoldenMeasurement(
        timestamp=None if timestamp is None else _parse_timestamp(timestamp),
        cl_spec=_single(fields, "cl_spec", 0),
        commit=_length(_single(fields, "commit", b""), (0, 20), "VMGoldenMeasurement.commit"),
        cert=_single(fields, "cert", b""),
        digest=_length(_single(fields, "digest", b""), (48,), "VMGoldenMeasurement.digest"),
        ca_bundle=_single(fields, "ca_bundle", b""),
        sev_snp=None if sev_snp is None else _parse_snp(sev_snp),
        tdx=None if tdx is None else _parse_tdx(tdx),
    )
    return ParsedLaunchEndorsement(
        serialized_uefi_golden=payload, signature=signature, golden=golden
    )


# --- a minimal DER reader (no Name is ever decoded) ----------------------------------------------

_OID_RSASSA_PSS = bytes.fromhex("2a864886f70d01010a")
_OID_MGF1 = bytes.fromhex("2a864886f70d010108")
_OID_SHA256 = bytes.fromhex("608648016503040201")


def _der_element(buf: bytes, pos: int, end: int, where: str) -> tuple[int, int, int, int]:
    """One TLV at ``pos``: (tag, element start, content start, element end)."""
    if end - pos < 2:
        raise GceEndorsementError(f"{where}: truncated DER element")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise GceEndorsementError(f"{where}: multi-byte DER tags are not used here")
    first = buf[pos + 1]
    content = pos + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or end - content < count:
            raise GceEndorsementError(f"{where}: unsupported DER length")
        length = int.from_bytes(buf[content : content + count], "big")
        content += count
    if length > end - content:
        raise GceEndorsementError(f"{where}: DER length runs past its container")
    return tag, pos, content, content + length


def _der_children(buf: bytes, start: int, end: int, where: str) -> list[tuple[int, int, int, int]]:
    children = []
    pos = start
    while pos < end:
        element = _der_element(buf, pos, end, where)
        children.append(element)
        pos = element[3]
    return children


def _der_sequence_children(buf: bytes, where: str) -> list[tuple[int, int, int, int]]:
    tag, _, content, element_end = _der_element(buf, 0, len(buf), where)
    if tag != 0x30 or element_end != len(buf):
        raise GceEndorsementError(f"{where}: not one DER SEQUENCE")
    return _der_children(buf, content, element_end, where)


@dataclass(frozen=True)
class _CertificateParts:
    tbs_signature_algorithm: bytes
    outer_signature_algorithm: bytes
    issuer_der: bytes
    subject_der: bytes


def _certificate_parts(der: bytes, where: str) -> _CertificateParts:
    """The raw DER of a certificate's two AlgorithmIdentifiers, issuer and subject."""
    top = _der_sequence_children(der, where)
    if len(top) != 3 or top[0][0] != 0x30 or top[1][0] != 0x30:
        raise GceEndorsementError(f"{where}: not a certificate")
    tbs_start, tbs_end = top[0][2], top[0][3]
    tbs = _der_children(der, tbs_start, tbs_end, where)
    if tbs and tbs[0][0] == 0xA0:  # [0] EXPLICIT version
        tbs = tbs[1:]
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ...
    if len(tbs) < 6 or tbs[1][0] != 0x30 or tbs[2][0] != 0x30 or tbs[4][0] != 0x30:
        raise GceEndorsementError(f"{where}: malformed TBSCertificate")
    return _CertificateParts(
        tbs_signature_algorithm=der[tbs[1][1] : tbs[1][3]],
        outer_signature_algorithm=der[top[1][1] : top[1][3]],
        issuer_der=der[tbs[2][1] : tbs[2][3]],
        subject_der=der[tbs[4][1] : tbs[4][3]],
    )


def _is_sha256_algorithm(buf: bytes, where: str) -> bool:
    children = _der_sequence_children(buf, where)
    if not children or children[0][0] != 0x06:
        return False
    if buf[children[0][2] : children[0][3]] != _OID_SHA256:
        return False
    rest = children[1:]
    # parameters absent or NULL
    return not rest or (len(rest) == 1 and rest[0][0] == 0x05 and rest[0][2] == rest[0][3])


def _require_pss_sha256_salt32(algorithm: bytes, where: str) -> None:
    """``algorithm`` (an AlgorithmIdentifier) must be RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32."""
    children = _der_sequence_children(algorithm, where)
    if (
        len(children) != 2
        or children[0][0] != 0x06
        or algorithm[children[0][2] : children[0][3]] != _OID_RSASSA_PSS
        or children[1][0] != 0x30
    ):
        raise GceEndorsementError(f"{where}: the signature algorithm is not RSASSA-PSS")
    params = {}
    for tag, start, content, element_end in _der_children(
        algorithm, children[1][2], children[1][3], where
    ):
        if tag in params or tag not in (0xA0, 0xA1, 0xA2, 0xA3):
            raise GceEndorsementError(f"{where}: malformed RSASSA-PSS parameters")
        params[tag] = algorithm[content:element_end]
    if set(params) - {0xA3} != {0xA0, 0xA1, 0xA2}:
        raise GceEndorsementError(f"{where}: RSASSA-PSS parameters must name hash, MGF and salt")
    if not _is_sha256_algorithm(params[0xA0], where):
        raise GceEndorsementError(f"{where}: the RSASSA-PSS hash is not SHA-256")
    mgf = _der_sequence_children(params[0xA1], where)
    if (
        len(mgf) != 2
        or mgf[0][0] != 0x06
        or params[0xA1][mgf[0][2] : mgf[0][3]] != _OID_MGF1
        or not _is_sha256_algorithm(params[0xA1][mgf[1][1] : mgf[1][3]], where)
    ):
        raise GceEndorsementError(f"{where}: the RSASSA-PSS mask generation is not MGF1-SHA-256")
    if params[0xA2] != b"\x02\x01\x20":
        raise GceEndorsementError(f"{where}: the RSASSA-PSS salt length is not 32")
    if 0xA3 in params and params[0xA3] != b"\x02\x01\x01":
        raise GceEndorsementError(f"{where}: the RSASSA-PSS trailer field is not 1")


# --- verification --------------------------------------------------------------------------------


@dataclass(frozen=True)
class _TrustedRoot:
    public_key: rsa.RSAPublicKey
    subject_der: bytes
    subject_key_identifier: bytes


def _trusted_root(root_der: bytes) -> _TrustedRoot:
    try:
        root = x509.load_der_x509_certificate(root_der)
        basic = root.extensions.get_extension_for_class(x509.BasicConstraints).value
        ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise GceEndorsementError(f"the trusted root certificate is unusable: {exc}") from None
    key = root.public_key()
    if not basic.ca or not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_SIGNER_RSA_BITS:
        raise GceEndorsementError("the trusted root is not an RSA CA of at least 3072 bits")
    return _TrustedRoot(
        public_key=key,
        subject_der=_certificate_parts(root_der, "the trusted root").subject_der,
        subject_key_identifier=ski,
    )


def _verified_signer(cert_der: bytes, root: _TrustedRoot, now: dt.datetime) -> x509.Certificate:
    where = "the endorsement signer certificate"
    if not cert_der:
        raise GceEndorsementError("VMGoldenMeasurement carries no signer certificate")
    try:
        cert = x509.load_der_x509_certificate(cert_der)
    except ValueError as exc:
        raise GceEndorsementError(f"{where} does not parse: {exc}") from None
    parts = _certificate_parts(cert_der, where)
    if parts.issuer_der != root.subject_der:
        raise GceEndorsementError(f"{where} was not issued by the GCE confidential-computing root")
    if parts.tbs_signature_algorithm != parts.outer_signature_algorithm:
        raise GceEndorsementError(f"{where}: its two signature algorithm fields differ")
    _require_pss_sha256_salt32(parts.tbs_signature_algorithm, where)
    try:
        root.public_key.verify(
            cert.signature, cert.tbs_certificate_bytes, _PSS_SHA256_SALT32, hashes.SHA256()
        )
    except InvalidSignature:
        raise GceEndorsementError(f"{where} does not verify under the trusted root") from None
    try:
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise GceEndorsementError(f"{where}: {exc}") from None
    if aki.key_identifier != root.subject_key_identifier:
        raise GceEndorsementError(f"{where}: its authority key id is not the root's key id")
    usage = key_usage.value
    if (
        not key_usage.critical
        or not usage.digital_signature
        or usage.content_commitment
        or usage.key_encipherment
        or usage.data_encipherment
        or usage.key_agreement
        or usage.key_cert_sign
        or usage.crl_sign
    ):
        raise GceEndorsementError(f"{where}: key usage must be critical digitalSignature only")
    if basic.ca:
        raise GceEndorsementError(f"{where} is a CA certificate")
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_SIGNER_RSA_BITS:
        raise GceEndorsementError(f"{where} does not carry an RSA key of at least 3072 bits")
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise GceEndorsementError(
            f"{where} is not valid at {now.isoformat()} "
            f"({cert.not_valid_before_utc.isoformat()} .. {cert.not_valid_after_utc.isoformat()})"
        )
    return cert


@dataclass(frozen=True)
class VerifiedSnpEndorsement:
    svn: int
    # launch-VMSA count -> lower-case hex of the 48-byte MEASUREMENT, ascending by count
    measurements: tuple[tuple[int, str], ...]
    family_id: str
    image_id: str
    policy: int
    svsm_measurement: Optional[str]

    def measurement(self, vmsas: int) -> Optional[str]:
        for count, value in self.measurements:
            if count == vmsas:
                return value
        return None


@dataclass(frozen=True)
class VerifiedTdxMeasurement:
    ram_gib: int
    early_accept: bool
    mrtd: str


@dataclass(frozen=True)
class VerifiedTdxEndorsement:
    svn: int
    measurements: tuple[VerifiedTdxMeasurement, ...]


@dataclass(frozen=True)
class VerifiedGceEndorsement:
    """A launch endorsement whose chain and payload signature verified at ``now``."""

    uefi_sha384: str
    timestamp: dt.datetime
    cl_spec: int
    commit: str
    signer_serial: int
    signer_spki_sha256: str
    signer_not_after: dt.datetime
    endorsement_sha256: str
    snp: Optional[VerifiedSnpEndorsement]
    tdx: Optional[VerifiedTdxEndorsement]


def verify_launch_endorsement(
    blob: bytes, *, now: dt.datetime, trusted_root_der: Optional[bytes] = None
) -> VerifiedGceEndorsement:
    """Verify a ``VMLaunchEndorsement`` against the pinned GCE root at ``now``.

    ``trusted_root_der`` replaces the pinned root in tests only.
    """
    if not isinstance(now, dt.datetime) or now.tzinfo is None:
        raise TypeError("now must be a timezone-aware datetime")
    parsed = parse_launch_endorsement(blob)
    golden = parsed.golden
    # (1) Google's provenance rule.
    if golden.timestamp is None:
        raise GceEndorsementError("VMGoldenMeasurement carries no timestamp")
    if golden.timestamp > PROVENANCE_REQUIRED_AFTER and golden.cl_spec == 0 and not golden.commit:
        raise GceEndorsementError(
            "VMGoldenMeasurement after 2024-08-02 names neither a cl_spec nor a commit "
            "(missing provenance)"
        )
    # (2) the signer certificate under the pinned root (never a ca_bundle).
    root = _trusted_root(
        GCE_CC_TCB_ROOT_DER if trusted_root_der is None else bytes(trusted_root_der)
    )
    signer = _verified_signer(golden.cert, root, now)
    # (3) the payload signature: one scheme, over the exact serialized golden bytes.
    try:
        signer.public_key().verify(
            parsed.signature, parsed.serialized_uefi_golden, _PSS_SHA256_SALT32, hashes.SHA256()
        )
    except InvalidSignature:
        raise GceEndorsementError(
            "the launch endorsement's payload signature does not verify"
        ) from None
    spki = signer.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    snp = golden.sev_snp
    tdx = golden.tdx
    return VerifiedGceEndorsement(
        uefi_sha384=golden.digest.hex(),
        timestamp=golden.timestamp,
        cl_spec=golden.cl_spec,
        commit=golden.commit.hex(),
        signer_serial=signer.serial_number,
        signer_spki_sha256=hashlib.sha256(spki).hexdigest(),
        signer_not_after=signer.not_valid_after_utc,
        endorsement_sha256=hashlib.sha256(bytes(blob)).hexdigest(),
        snp=None
        if snp is None
        else VerifiedSnpEndorsement(
            svn=snp.svn,
            measurements=tuple((count, value.hex()) for count, value in snp.measurements),
            family_id=str(uuid.UUID(bytes=snp.family_id)),
            image_id=str(uuid.UUID(bytes=snp.image_id)),
            policy=snp.policy,
            svsm_measurement=snp.svsm_measurement.hex() or None,
        ),
        tdx=None
        if tdx is None
        else VerifiedTdxEndorsement(
            svn=tdx.svn,
            measurements=tuple(
                VerifiedTdxMeasurement(
                    ram_gib=item.ram_gib, early_accept=item.early_accept, mrtd=item.mrtd.hex()
                )
                for item in tdx.measurements
            ),
        ),
    )


# --- object names (for tools and refusal messages; nothing here fetches) -----------------------

_TEE_OBJECT_DIRECTORIES = {"tdx": "tdx", "sev-snp": "sevsnp"}


def gce_endorsement_object_name(tee: str, value: str) -> str:
    """Google's storage object of the endorsement indexed by a TDX MRTD or SEV-SNP MEASUREMENT."""
    directory = _TEE_OBJECT_DIRECTORIES.get(tee)
    if directory is None:
        raise ValueError(f"unknown TEE {tee!r}: expected 'tdx' or 'sev-snp'")
    if not isinstance(value, str) or not _HEX96.fullmatch(value):
        raise ValueError("a launch value must be 96 hex digits")
    return f"ovmf_x64_csm/{directory}/{value.lower()}.binarypb"


def gce_firmware_binary_object_name(uefi_sha384: str) -> str:
    """Google's storage object of the published firmware binary of one build."""
    if not isinstance(uefi_sha384, str) or not _HEX96.fullmatch(uefi_sha384):
        raise ValueError("a UEFI digest must be 96 hex digits")
    return f"ovmf_x64_csm/{uefi_sha384.lower()}.fd"
