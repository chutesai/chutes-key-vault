"""Offline release-receipt verification against customer-supplied publisher and receipt keys.

A release receipt is Chutes' signed record of one release: its source and build inputs, artefacts,
the L0 publication (the signed manifest of the host image a bare-metal host boots), launch
profiles, expected measurements, build provenance, reproduction results and qualification records
(how each expected measurement was confirmed, for example by a capture on hardware).

No key discovered from the API becomes a trust root. A valid envelope alone never proves that its
artifact, measurement or reproduction summaries match signed inputs; each link is checked.
"""

import base64
import hashlib
import json
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field


class ReceiptVerificationError(ValueError):
    """An independently checked receipt link is absent, inconsistent or untrusted."""


class ReleaseReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    receipt_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    document: dict[str, Any]
    created_at: str
    receipt_signature: dict[str, Any]
    transparency: dict[str, Any]


def canonical_bytes(document) -> bytes:
    return (
        json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptVerificationError("receipt_json: duplicate JSON key")
        result[key] = value
    return result


def _json(raw):
    def invalid_constant(value):
        raise ReceiptVerificationError("receipt_json: non-finite number")

    try:
        return json.loads(
            raw, object_pairs_hook=_pairs, parse_constant=invalid_constant
        )
    except (ValueError, TypeError) as exc:
        raise ReceiptVerificationError("receipt_json: malformed document") from exc


def load_receipt(path: str | Path) -> ReleaseReceipt:
    raw = Path(path).read_bytes()
    if len(raw) > 4 * 1024 * 1024:
        raise ReceiptVerificationError("receipt_json: receipt exceeds 4 MiB")
    try:
        return ReleaseReceipt.model_validate(_json(raw))
    except ValueError as exc:
        raise ReceiptVerificationError("receipt_json: invalid envelope") from exc


def _bounded_json(path, maximum, label):
    with Path(path).open("rb") as stream:
        raw = stream.read(maximum + 1)
    _require(len(raw) <= maximum, "receipt_transparency", f"{label} exceeds size limit")
    return _json(raw)


def load_transparency_checkpoint(path):
    value = _bounded_json(path, 65536, "checkpoint")
    _validate_checkpoint(value)
    return value


def load_transparency_entries(path):
    value = _bounded_json(path, 4 * 1024 * 1024, "consistency entries")
    _validate_entries(value)
    return value


def _validate_checkpoint(value):
    required = {"log_index", "entry_sha256", "checkpoint_signature", "key_id"}
    _require(
        isinstance(value, dict) and set(value) == required,
        "receipt_transparency",
        "invalid checkpoint fields",
    )
    _validate_chain_row(value)


def _validate_chain_row(row):
    _require(
        type(row.get("log_index")) is int and 0 < row["log_index"] < 2**63,
        "receipt_transparency",
        "invalid log index",
    )
    for field in ("entry_sha256", "receipt_id", "key_id", "previous_entry_sha256"):
        if field not in row or (
            field == "previous_entry_sha256" and row[field] is None
        ):
            continue
        _require(
            isinstance(row[field], str) and re.fullmatch(r"[0-9a-f]{64}", row[field]),
            "receipt_transparency",
            "invalid chain digest",
        )
    signature = row.get("checkpoint_signature")
    _require(
        isinstance(signature, str) and 0 < len(signature) <= 512,
        "receipt_transparency",
        "invalid checkpoint signature encoding",
    )


def _validate_entries(value):
    _require(
        isinstance(value, list) and len(value) <= 10000,
        "receipt_transparency",
        "consistency entries must be a bounded list",
    )
    required = {
        "log_index",
        "receipt_id",
        "entry_sha256",
        "previous_entry_sha256",
        "checkpoint_signature",
        "key_id",
    }
    seen = set()
    for row in value:
        _require(
            isinstance(row, dict) and set(row) == required,
            "receipt_transparency",
            "invalid consistency entry fields",
        )
        _validate_chain_row(row)
        _require(
            row["log_index"] not in seen,
            "receipt_transparency",
            "duplicate consistency index",
        )
        seen.add(row["log_index"])


def _require(condition, name, detail):
    if not condition:
        raise ReceiptVerificationError(f"{name}: {detail}")


RECEIPT_ENVELOPE_VERSION = 2
# The evidence digests a qualification record captured on hardware names, keyed by its role's
# signed provenance TEE type, each with the placeholder kind a non-hardware record uses. TDX: the
# quote, its CCEL and the CCEL replay; SEV-SNP (no CCEL): the attestation report.
CAPTURE_EVIDENCE_DIGESTS = {
    "tdx": (
        ("quote_sha256", "quote"),
        ("ccel_sha256", "ccel"),
        ("ccel_replay_sha256", "ccel-replay"),
    ),
    "sev-snp": (("report_sha256", "report"),),
}
# The verifier a captured record of each TEE type names, the pin values its
# ``measurement_values_sha256`` binds (published per expected measurement), and the capture-signer
# registry schema.
CAPTURE_VERIFIER_TOOLS = {"tdx": "dcap-qvl", "sev-snp": "chutes-attest.snp_verify"}
CAPTURE_PIN_VALUE_FIELDS = (
    "mrtd",
    "rtmr0",
    "rtmr1",
    "rtmr2",
    "boot_rtmr3",
    "runtime_rtmr3",
    "measurement",
    "policy",
    "min_tcb",
    "expected_vmpl",
    "processor_model",
    "id_key_digest",
    "vtpm_pcrs",
    "vtpm_security_flags",
)
CAPTURE_SIGNERS_SCHEMA = "chutes.release-capture-signers.v1"
CAPTURED_ROW_BINDING_KEYS = (
    "capture_signer_spki_sha256",
    "verifier",
    "image_sha256",
    "measurement_values_sha256",
    "capture_signature",
)
ENVELOPE_FIELDS = {"key_id", "algorithm", "version", "signature"}


def receipt_envelope_message(receipt_id, created_at, transparency) -> bytes:
    """Envelope v2: ASCII ``receipt_id || created_at || "\\n" ||
    sha256(canonical(transparency)).hexdigest()``, so the transparency block is signed. The v1
    message (``receipt_id || created_at``) is never accepted."""
    return (
        receipt_id
        + created_at
        + "\n"
        + hashlib.sha256(canonical_bytes(transparency)).hexdigest()
    ).encode("ascii")


def _key(path):
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    _require(
        isinstance(key, Ed25519PublicKey),
        "receipt_envelope_signature",
        "expected an Ed25519 receipt public key",
    )
    return key


def _key_id(key):
    return hashlib.sha256(
        key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


def _timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    _require(result.tzinfo is not None, "receipt_timestamp", "timezone is required")
    return result.astimezone(timezone.utc)


def _signature(key, signature, payload, name):
    try:
        raw = base64.b64decode(signature, validate=True)
        _require(
            base64.b64encode(raw).decode("ascii") == signature,
            name,
            "noncanonical base64 signature",
        )
        key.verify(raw, payload)
    except Exception as exc:
        raise ReceiptVerificationError(f"{name}: invalid signature") from exc


def _signed_record(entry, public_key_path, cosign_binary, name, *, digest_field):
    payload = entry.get("payload")
    _require(
        isinstance(payload, str) and len(payload.encode("utf-8")) <= 512 * 1024,
        name,
        "missing or oversized signed payload",
    )
    document = _json(payload)
    _require(
        isinstance(document, dict)
        and canonical_bytes(document) == payload.encode("ascii"),
        name,
        "payload must be canonical ASCII JSON",
    )
    _require(
        hashlib.sha256(payload.encode("ascii")).hexdigest() == entry.get(digest_field),
        name,
        "payload digest mismatch",
    )
    signature = entry.get("signature")
    _require(
        isinstance(signature, str) and 0 < len(signature) <= 16384,
        name,
        "missing or oversized signature",
    )
    # Temporary files contain only public platform documents/signatures, never private keys.
    with tempfile.TemporaryDirectory(prefix="chutes-receipt-") as directory:
        payload_path, signature_path = (
            Path(directory) / "payload.json",
            Path(directory) / "payload.sig",
        )
        payload_path.write_text(payload, encoding="ascii")
        signature_path.write_text(signature, encoding="ascii")
        try:
            process = subprocess.run(
                [
                    cosign_binary,
                    "verify-blob",
                    "--key",
                    str(public_key_path),
                    "--signature",
                    str(signature_path),
                    "--insecure-ignore-tlog",
                    str(payload_path),
                ],
                check=False,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReceiptVerificationError(
                f"{name}: offline cosign verifier unavailable"
            ) from exc
        _require(
            process.returncode == 0, name, "offline cosign rejected the signed payload"
        )
    return document


def _spki_sha256(pem: bytes) -> str:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_public_key(pem)
    return hashlib.sha256(
        key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()


def _provenance_spki(path) -> str:
    """The provenance key's SPKI SHA-256 (a captured row's signer is never it)."""
    try:
        return _spki_sha256(Path(path).read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise ReceiptVerificationError(
            "receipt_qualification_signature: the provenance public key is not a PEM key"
        ) from exc


def load_capture_signers(path: str | Path) -> dict[str, str]:
    """A ``chutes.release-capture-signers.v1`` registry: SPKI SHA-256 -> public key PEM."""
    document = _bounded_json(path, 64 * 1024, "capture-signer registry")
    signers = document.get("signers") if isinstance(document, dict) else None
    if (
        not isinstance(document, dict)
        or document.get("schema") != CAPTURE_SIGNERS_SCHEMA
        or document.get("version") != 1
        or not isinstance(signers, list)
        or not 1 <= len(signers) <= 16
    ):
        raise ValueError(f"not a {CAPTURE_SIGNERS_SCHEMA} registry")
    registry: dict[str, str] = {}
    for entry in signers:
        if not isinstance(entry, dict) or set(entry) != {"signer_id", "public_key_pem"}:
            raise ValueError(
                "capture-signer registry entries are {signer_id, public_key_pem}"
            )
        pem = entry["public_key_pem"]
        spki = _spki_sha256(pem.encode("ascii"))
        if spki in registry:
            raise ValueError("capture-signer registry keys must be distinct")
        registry[spki] = pem
    return registry


def _verify_blob(payload: bytes, signature: str, pem: str, cosign_binary, name) -> None:
    """One offline cosign verification of ``payload`` under ``pem`` (no transparency log)."""
    with tempfile.TemporaryDirectory(prefix="chutes-capture-row-") as directory:
        payload_path = Path(directory) / "row.json"
        signature_path = Path(directory) / "row.sig"
        key_path = Path(directory) / "capture-signer.pub"
        payload_path.write_bytes(payload)
        signature_path.write_text(signature, encoding="ascii")
        key_path.write_text(pem, encoding="ascii")
        try:
            process = subprocess.run(
                [
                    cosign_binary,
                    "verify-blob",
                    "--key",
                    str(key_path),
                    "--signature",
                    str(signature_path),
                    "--insecure-ignore-tlog",
                    str(payload_path),
                ],
                check=False,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReceiptVerificationError(
                f"{name}: offline cosign verifier unavailable"
            ) from exc
        _require(
            process.returncode == 0,
            name,
            "a capture signature does not verify under its registry key",
        )


def _check_captured_row(
    capture,
    *,
    role,
    tee_type,
    body,
    artifact,
    provenance_spki,
    capture_signers,
    cosign_binary,
) -> None:
    """A qualification record captured on hardware, checked from the receipt alone:
    exactly its TEE type's evidence and the binding keys; real digests, never a placeholder; that
    TEE's verifier; this artifact's image; the digest of the expected values the receipt publishes
    for it; a signer that is never the provenance key; and, given the capture-signer registry, a
    signer in it whose cosign signature over the row (without the signature) verifies.
    """
    name = "receipt_qualification_signature"
    evidence = CAPTURE_EVIDENCE_DIGESTS.get(tee_type)
    _require(evidence is not None, name, "hardware capture of no supported TEE type")
    foreign = {
        field
        for other, digests in CAPTURE_EVIDENCE_DIGESTS.items()
        if other != tee_type
        for field, _kind in digests
    }
    _require(
        not foreign & set(capture),
        name,
        "hardware capture names another TEE's evidence",
    )
    _require(
        set(capture)
        == {
            "measurement_name",
            "status",
            *(field for field, _kind in evidence),
            *CAPTURED_ROW_BINDING_KEYS,
        },
        name,
        "hardware capture must carry exactly its evidence, verifier, signer, binding and "
        "signature",
    )
    # Evidence digests (the signer's included) are never one repeated character; the binding
    # digests are well formed and must equal what the receipt names.
    for field in (
        *(field for field, _kind in evidence),
        "capture_signer_spki_sha256",
        "image_sha256",
        "measurement_values_sha256",
    ):
        value = capture.get(field)
        _require(
            isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value)
            and (
                field in {"image_sha256", "measurement_values_sha256"}
                or len(set(value)) > 1
            ),
            name,
            "invalid or placeholder evidence digest",
        )
    for field, kind in evidence:
        placeholder = hashlib.sha256(
            f"dev-only-placeholder:{body['release_id']}:{capture['measurement_name']}:{kind}".encode()
        ).hexdigest()
        _require(
            capture[field] != placeholder,
            name,
            "development placeholder is not hardware capture",
        )
    verifier = capture["verifier"]
    _require(
        isinstance(verifier, dict)
        and set(verifier) == {"tool", "version", "collateral_sha256"}
        and verifier["tool"] == CAPTURE_VERIFIER_TOOLS[tee_type]
        and isinstance(verifier["version"], str)
        and verifier["version"]
        and isinstance(verifier["collateral_sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", verifier["collateral_sha256"]),
        name,
        "verifier identity missing or not the TEE type's",
    )
    _require(
        capture["image_sha256"] == artifact["sha256"],
        name,
        "hardware capture names another image than this artifact's",
    )
    pins = [
        pin
        for pin in body["expected_measurements"]
        if pin.get("role") == role and pin.get("name") == capture["measurement_name"]
    ]
    _require(len(pins) == 1, name, "hardware capture of an unpublished measurement")
    pin = pins[0]
    values = {
        "name": pin["name"],
        "tee_type": pin["tee_type"],
        "provider": pin["provider"],
        **{field: pin.get(field) for field in CAPTURE_PIN_VALUE_FIELDS},
    }
    _require(
        capture["measurement_values_sha256"]
        == hashlib.sha256(canonical_bytes(values)).hexdigest(),
        name,
        "hardware capture names measurement values the receipt does not publish",
    )
    _require(
        capture["capture_signer_spki_sha256"] != provenance_spki,
        name,
        "the provenance key is never a capture signer",
    )
    signature = capture["capture_signature"]
    _require(
        isinstance(signature, str)
        and 0 < len(signature.strip())
        and len(signature) <= 16384,
        name,
        "hardware capture requires its capture signer's signature",
    )
    if capture_signers is not None:
        pem = capture_signers.get(capture["capture_signer_spki_sha256"])
        _require(
            pem is not None,
            name,
            "hardware capture names a key outside the capture-signer registry",
        )
        unsigned = {
            key: value for key, value in capture.items() if key != "capture_signature"
        }
        _verify_blob(canonical_bytes(unsigned), signature, pem, cosign_binary, name)


def _verify_l0(body, registry_path):
    l0 = body["l0"]
    # Every receipt carries its L0 publication, so an absent block is refused, never a skipped
    # (or passing) receipt_l0_signature.
    _require(
        l0 is not None, "receipt_l0_signature", "receipt carries no L0 publication"
    )
    _require(
        registry_path is not None,
        "receipt_l0_signature",
        "customer L0 publisher registry is required",
    )
    registry = _json(Path(registry_path).read_bytes())
    _require(
        registry.get("schema") == "chutes.l0-publisher-keys"
        and registry.get("version") == 1,
        "receipt_l0_signature",
        "unknown publisher registry",
    )
    signed = l0["signed_manifest"]
    manifest = signed["manifest"]
    # The L0 signature covers sorted compact ASCII JSON without the trailing newline that
    # canonical_bytes adds.
    encoded = canonical_bytes(manifest).rstrip(b"\n")
    _require(
        hashlib.sha256(encoded).hexdigest() == l0["manifest_digest"],
        "receipt_l0_signature",
        "manifest digest mismatch",
    )
    keys = [
        key
        for key in registry["keys"]
        if key["key_id"] == manifest["key_id"] and key["epoch"] == manifest["key_epoch"]
    ]
    _require(
        len(keys) == 1, "receipt_l0_signature", "publisher identity is not trusted"
    )
    record = keys[0]
    issued, expires = _timestamp(manifest["issued_at"]), _timestamp(
        manifest["expires_at"]
    )
    _require(
        record["enabled"] is True
        and _timestamp(record["not_before"])
        <= issued
        < _timestamp(record["not_after"]),
        "receipt_l0_signature",
        "publisher key inactive at issuance",
    )
    _require(
        timedelta(0) < expires - issued <= timedelta(days=7),
        "receipt_l0_signature",
        "invalid publication lifetime",
    )
    _signature(
        Ed25519PublicKey.from_public_bytes(
            base64.b64decode(record["public_key"], validate=True)
        ),
        signed["signature"],
        encoded,
        "receipt_l0_signature",
    )
    for field, manifest_field in (
        ("key_id", "key_id"),
        ("key_epoch", "key_epoch"),
        ("generation", "generation"),
    ):
        _require(
            l0[field] == manifest[manifest_field],
            "receipt_l0_signature",
            "publication summary disagrees with signed manifest",
        )
    _require(
        l0["version"] == manifest["l0_version"]
        and l0["squashfs_sha256"] == manifest["squashfs"]["sha256"],
        "receipt_l0_signature",
        "L0 artifact summary differs from signed manifest",
    )
    _require(
        l0["storage_closure_present"]
        == isinstance(manifest.get("storage_closure"), dict),
        "receipt_l0_signature",
        "storage closure summary differs",
    )
    _require(
        manifest["schema"] == "chutes.l0-bootstrap"
        and type(manifest["version"]) is int
        and manifest["version"] in {1, 2, 3}
        and manifest["tee_type"] == body["tee_type"]
        and manifest["channel"] == body["channel"]
        and manifest.get("compute_type", "cpu") == body["compute_type"],
        "receipt_l0_signature",
        "L0 publication scope differs from release",
    )
    extras = {"squashfs", "l0_kernel", "l0_initrd", "l0_cmdline", "l0_rootfs_manifest"}
    l0_reproduced = False
    for entry in body["reproduction"]["records"]:
        built = entry["builders"][0]["record"]["artifacts"]
        if not extras & set(built):
            continue
        _require(
            extras <= set(built),
            "receipt_reproduction_signature",
            "incomplete L0 reproduction artifact coverage",
        )
        for artifact, field in (
            ("squashfs", "squashfs"),
            ("l0_kernel", "kernel"),
            ("l0_initrd", "initrd"),
            ("l0_cmdline", "cmdline"),
        ):
            _require(
                built[artifact] == manifest[field]["sha256"],
                "receipt_reproduction_signature",
                "reproduced L0 bytes differ from publisher manifest",
            )
        l0_reproduced |= entry["matched"] is True
    return l0_reproduced


def _verify_chain(receipt, key, checkpoint, entries, *, require_transparency=True):
    """Verify the receipt's transparency block.

    Returns ``(state, newest)``: ``state`` is ``"passed"`` for a verified chain entry, or
    ``"skipped"`` for a mode-``none`` receipt the intent explicitly waived; ``newest`` is the
    newest verified checkpoint (``None`` when nothing was verified). Every failure raises.
    """
    if checkpoint is not None:
        _validate_checkpoint(checkpoint)
    if entries is not None:
        _validate_entries(entries)
    transparency = receipt.transparency
    mode = transparency.get("mode")
    _require(
        mode in {"none", "chain"},
        "receipt_transparency",
        "unsupported transparency mode",
    )
    if mode == "none":
        _require(
            checkpoint is None and transparency.get("entries") == [],
            "receipt_transparency",
            "a persisted checkpoint requires chain mode",
        )
        _require(
            not require_transparency,
            "receipt_transparency",
            "receipt was published under transparency mode none; the intent requires "
            "transparency (require_transparency: false waives it)",
        )
        return "skipped", None
    own = transparency.get("entries")
    _require(
        isinstance(own, list) and len(own) == 1,
        "receipt_transparency",
        "receipt needs exactly one inclusion checkpoint",
    )
    own = own[0]
    _require(
        own["subject_sha256"] == receipt.receipt_id and own["log_id"] == _key_id(key),
        "receipt_transparency",
        "wrong receipt or checkpoint signer",
    )
    _signature(
        key,
        own["checkpoint_signature"],
        canonical_bytes(
            {"log_index": own["log_index"], "entry_sha256": own["entry_sha256"]}
        ),
        "receipt_transparency",
    )
    own_hash = hashlib.sha256(
        ((own["previous_entry_sha256"] or "") + receipt.receipt_id).encode("ascii")
    ).hexdigest()
    _require(
        own_hash == own["entry_sha256"],
        "receipt_transparency",
        "receipt entry digest mismatch",
    )
    rows = {row["log_index"]: row for row in (entries or [])}
    own_row = {**own, "receipt_id": receipt.receipt_id}
    if own["log_index"] in rows:
        _require(
            rows[own["log_index"]]["entry_sha256"] == own["entry_sha256"],
            "receipt_transparency",
            "fork at receipt checkpoint",
        )
    rows[own["log_index"]] = own_row
    newest = {
        "log_index": own["log_index"],
        "entry_sha256": own["entry_sha256"],
        "checkpoint_signature": own["checkpoint_signature"],
        "key_id": _key_id(key),
    }
    if checkpoint is None:
        start, previous, finish = 1, None, own["log_index"]
    else:
        _require(
            checkpoint["key_id"] == _key_id(key),
            "receipt_transparency",
            "checkpoint key changed without an approved transition",
        )
        _signature(
            key,
            checkpoint["checkpoint_signature"],
            canonical_bytes(
                {
                    "log_index": checkpoint["log_index"],
                    "entry_sha256": checkpoint["entry_sha256"],
                }
            ),
            "receipt_transparency",
        )
        if checkpoint["log_index"] == own["log_index"]:
            _require(
                checkpoint["entry_sha256"] == own["entry_sha256"],
                "receipt_transparency",
                "checkpoint fork",
            )
            return "passed", newest
        if checkpoint["log_index"] < own["log_index"]:
            start, previous, finish = (
                checkpoint["log_index"] + 1,
                checkpoint["entry_sha256"],
                own["log_index"],
            )
        else:
            start, previous, finish = (
                own["log_index"] + 1,
                own["entry_sha256"],
                checkpoint["log_index"],
            )
    for index in range(start, finish + 1):
        row = rows.get(index)
        _require(
            row is not None and row["previous_entry_sha256"] == previous,
            "receipt_transparency",
            "missing or forked consistency link",
        )
        expected = hashlib.sha256(
            ((previous or "") + row["receipt_id"]).encode("ascii")
        ).hexdigest()
        _require(
            expected == row["entry_sha256"],
            "receipt_transparency",
            "invalid consistency digest",
        )
        previous = expected
    final_hash = (
        checkpoint["entry_sha256"]
        if checkpoint and checkpoint["log_index"] > own["log_index"]
        else own["entry_sha256"]
    )
    _require(
        previous == final_hash,
        "receipt_transparency",
        "consistency proof did not reach checkpoint",
    )
    if checkpoint is not None and checkpoint["log_index"] > own["log_index"]:
        newest = {name: checkpoint[name] for name in newest}
    return "passed", newest


RECEIPT_CHECKS = (
    "receipt_digest",
    "receipt_provenance_signature",
    "receipt_reproduction_signature",
    "receipt_qualification_signature",
    "receipt_l0_signature",
    "receipt_envelope_signature",
    "receipt_transparency",
    "receipt_posture",
)


def verify_receipt(
    receipt,
    *,
    provenance_pubkey,
    l0_publisher_registry=None,
    receipt_pubkey,
    transparency_checkpoint=None,
    transparency_entries=None,
    cosign_binary="cosign",
    require_transparency=True,
    capture_signers=None,
) -> dict[str, Any]:
    """Verify one receipt; raise ``ReceiptVerificationError`` on every missing or
    inconsistent link.

    A qualification record captured on hardware is checked from the receipt: its TEE type's
    evidence and verifier, this artifact's image, the digest of the expected values the receipt
    publishes, and a signer that is never the provenance key. ``capture_signers`` (a
    ``chutes.release-capture-signers.v1`` registry path) also requires every row's signer to be
    in it and its capture signature to verify offline; without it the capture signature rests
    on the receipt and provenance signatures.

    Returns ``{"passed": True, "checks": {name: "passed" | "skipped"}, "checkpoint": dict |
    None}``. Only ``receipt_transparency`` can be ``"skipped"``: a mode-``none`` receipt under an
    intent with ``require_transparency=False`` (the default refuses it). A receipt without its L0
    publication is refused. ``checkpoint`` is the newest verified transparency checkpoint
    (``{log_index, entry_sha256, checkpoint_signature, key_id}``, the shape
    ``load_transparency_checkpoint`` reads) or ``None``. Consumers compare states with ``==
    "passed"``, never truthiness.
    """
    try:
        receipt = (
            receipt
            if isinstance(receipt, ReleaseReceipt)
            else ReleaseReceipt.model_validate(receipt)
        )
        body = receipt.document
        signers = (
            None if capture_signers is None else load_capture_signers(capture_signers)
        )
        required = {
            "schema",
            "version",
            "release_id",
            "channel",
            "tee_type",
            "compute_type",
            "supersedes_receipt_id",
            "source",
            "build_inputs",
            "artifacts",
            "l0",
            "launch_profiles",
            "expected_measurements",
            "provenance",
            "reproduction",
            "qualification",
            "posture",
        }
        _require(
            set(body) == required
            and body["schema"] == "chutes.release-receipt.v1"
            and type(body["version"]) is int
            and body["version"] == 1,
            "receipt_digest",
            "unknown receipt document schema",
        )
        _require(
            hashlib.sha256(canonical_bytes(body)).hexdigest() == receipt.receipt_id,
            "receipt_digest",
            "body digest mismatch",
        )
        key = _key(receipt_pubkey)
        signature = receipt.receipt_signature
        # Envelope v2 only, under every intent: an absent version (a v1 envelope, whose
        # signature leaves the transparency block unauthenticated) or any other value fails.
        _require(
            set(signature) == ENVELOPE_FIELDS
            and type(signature["version"]) is int
            and signature["version"] == RECEIPT_ENVELOPE_VERSION,
            "receipt_envelope_signature",
            "envelope v2 required (receipt_signature.version must be the integer 2)",
        )
        _require(
            signature["algorithm"] == "ed25519" and signature["key_id"] == _key_id(key),
            "receipt_envelope_signature",
            "untrusted signer",
        )
        timestamp = (
            _timestamp(receipt.created_at)
            .isoformat(timespec="microseconds")
            .replace("+00:00", "Z")
        )
        _require(
            timestamp == receipt.created_at,
            "receipt_envelope_signature",
            "noncanonical timestamp",
        )
        _signature(
            key,
            signature["signature"],
            receipt_envelope_message(
                receipt.receipt_id, timestamp, receipt.transparency
            ),
            "receipt_envelope_signature",
        )
        _require(
            set(body["posture"])
            == {"debug", "rc", "dev_overrides_applied", "unsigned_debug"}
            and all(value is False for value in body["posture"].values()),
            "receipt_posture",
            "receipt is debug, candidate, unsigned or development-derived",
        )
        _require(
            body["qualification"]["status"] != "dev-static",
            "receipt_posture",
            "development qualification",
        )
        artifacts = {row["role"]: row for row in body["artifacts"]}
        _require(
            artifacts and len(artifacts) == len(body["artifacts"]),
            "receipt_provenance_signature",
            "missing or duplicate artifact roles",
        )
        provenance = {}
        for entry in body["provenance"]:
            role = entry["role"]
            _require(
                role in artifacts and role not in provenance,
                "receipt_provenance_signature",
                "unexpected or duplicate provenance role",
            )
            doc = _signed_record(
                entry,
                provenance_pubkey,
                cosign_binary,
                "receipt_provenance_signature",
                digest_field="payload_sha256",
            )
            artifact = artifacts[role]
            _require(
                type(doc["schema_version"]) is int
                and doc["schema_version"] in {1, 2, 3, 4}
                and doc["image"]["sha256"] == artifact["sha256"]
                and doc["role"] == role
                and doc["tee_type"] == body["tee_type"]
                and doc["version"] == artifact["version"]
                and doc["build_flags"]["debug_build"] is False
                and artifact["debug"] is False,
                "receipt_provenance_signature",
                "artifact identity, schema or posture differs from signed provenance",
            )
            sidecars = doc.get("artifacts") or doc.get("launch_contract") or {}
            for field in (
                "kernel_sha256",
                "initrd_sha256",
                "cmdline_sha256",
                "verity_roothash",
            ):
                if field in sidecars:
                    _require(
                        artifact.get(field) == sidecars[field],
                        "receipt_provenance_signature",
                        f"artifact {field} differs from signed provenance",
                    )
            provenance[role] = doc
        _require(
            set(provenance) == set(artifacts),
            "receipt_provenance_signature",
            "every artifact requires provenance",
        )
        reproduced, sources, inputs = set(), [], []
        rep_roles = set()
        for entry in body["reproduction"]["records"]:
            role = entry["role"]
            _require(
                role in artifacts and role not in rep_roles,
                "receipt_reproduction_signature",
                "unexpected or duplicate reproduction role",
            )
            rep_roles.add(role)
            doc = _signed_record(
                entry,
                provenance_pubkey,
                cosign_binary,
                "receipt_reproduction_signature",
                digest_field="record_sha256",
            )
            _require(
                doc["schema"] == "chutes.build-reproduction.v1"
                and doc["version"] == 1
                and doc["dev_overlays_applied"] is False,
                "receipt_reproduction_signature",
                "invalid reproduction schema or development posture",
            )
            builders = doc["builders"]
            _require(
                len(builders) == 2
                and builders[0]["builder_id"] != builders[1]["builder_id"],
                "receipt_reproduction_signature",
                "two distinct builders required",
            )
            records = [builder["record"] for builder in builders]
            for builder, record in zip(builders, records):
                _require(
                    record["schema"] == "chutes.build-record.v1"
                    and type(record["version"]) is int
                    and record["version"] == 1,
                    "receipt_reproduction_signature",
                    "unknown builder record schema",
                )
                _require(
                    all(
                        builder[field] == record[field]
                        for field in ("builder_id", "environment_digest", "built_at")
                    )
                    and record["dev_overlays_applied"] is False,
                    "receipt_reproduction_signature",
                    "builder summary or posture mismatch",
                )
            for field in ("environment_digest", "source", "build_inputs", "binding"):
                _require(
                    records[0][field] == records[1][field],
                    "receipt_reproduction_signature",
                    "builders disagree on locked inputs",
                )
            required_artifacts = {
                "qcow2",
                "kernel",
                "initrd",
                "cmdline",
                "rootfs_manifest",
                "verity_roothash",
                "provenance",
                "predicted_measurements",
            }
            _require(
                required_artifacts <= set(records[0]["artifacts"])
                and doc["compared_artifacts"] == sorted(records[0]["artifacts"])
                and set(records[0]["artifacts"]) == set(records[1]["artifacts"]),
                "receipt_reproduction_signature",
                "incomplete artifact comparison",
            )
            matched = records[0]["artifacts"] == records[1]["artifacts"]
            _require(
                doc["matched"] is matched
                and all(
                    entry[field] == doc[field]
                    for field in ("builders", "matched", "compared_artifacts")
                )
                and doc["binding"] == records[0]["binding"],
                "receipt_reproduction_signature",
                "claimed match or summary disagrees with records",
            )
            if matched:
                reproduced.add(role)
            built = records[0]["artifacts"]
            _require(
                all(
                    isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in built.values()
                ),
                "receipt_reproduction_signature",
                "builder artifact digests are malformed",
            )
            signed_provenance = provenance[role]
            source, toolchain = (
                records[0]["source"],
                records[0]["build_inputs"]["toolchain"],
            )
            for field, source_field in (
                ("source_manifest_sha256", "source_manifest_sha256"),
                ("launch_public_key_id", "launch_public_key_id"),
                ("launch_public_key_epoch", "launch_key_epoch"),
            ):
                _require(
                    field not in signed_provenance
                    or signed_provenance[field] == source[source_field],
                    "receipt_reproduction_signature",
                    "build source differs from signed provenance",
                )
            _require(
                toolchain["qemu"]["reproduced"] is False
                and toolchain["firmware"]["reproduced"] is False,
                "receipt_reproduction_signature",
                "guest comparison cannot claim firmware or QEMU reproduction",
            )
            for environment in signed_provenance.get("launch_environments") or [
                signed_provenance.get("launch_contract", {})
            ]:
                for field, digest in (
                    ("firmware_sha256", toolchain["firmware"]["sha256"]),
                    ("qemu_binary_sha256", toolchain["qemu"]["binary_sha256"]),
                ):
                    _require(
                        field not in environment or environment[field] == digest,
                        "receipt_reproduction_signature",
                        "build toolchain differs from signed launch environment",
                    )
            artifact = artifacts[role]
            cmdline = artifact["cmdline_sha256"]
            if isinstance(cmdline, dict):
                cmdline = cmdline["platform"]
            for name, value in (
                ("qcow2", artifact["sha256"]),
                ("kernel", artifact["kernel_sha256"]),
                ("initrd", artifact["initrd_sha256"]),
                ("cmdline", cmdline),
                ("rootfs_manifest", artifact["rootfs_manifest_sha256"]),
                ("verity_roothash", artifact["verity_roothash"]),
                (
                    "provenance",
                    hashlib.sha256(canonical_bytes(provenance[role])).hexdigest(),
                ),
            ):
                _require(
                    value is None or built[name] == value,
                    "receipt_reproduction_signature",
                    "reproduced artifact differs from release",
                )
            sources.append({"role": role, **records[0]["source"]})
            inputs.append({"role": role, **records[0]["build_inputs"]})
        guest_reproduced = reproduced == set(artifacts)
        _require(
            body["source"]
            == (
                {"status": "declared", "records": sources}
                if sources
                else {"status": "not-declared"}
            )
            and body["build_inputs"]
            == (
                {"status": "declared", "records": inputs}
                if inputs
                else {"status": "not-declared"}
            ),
            "receipt_reproduction_signature",
            "source/build inputs differ from signed builder records",
        )
        qualified, captures, qroles = set(), [], set()
        for entry in body["qualification"]["bundles"]:
            role = entry["role"]
            _require(
                role in artifacts and role not in qroles,
                "receipt_qualification_signature",
                "unexpected or duplicate qualification role",
            )
            qroles.add(role)
            doc = _signed_record(
                entry,
                provenance_pubkey,
                cosign_binary,
                "receipt_qualification_signature",
                digest_field="bundle_sha256",
            )
            _require(
                doc["schema"] == "chutes.qualification-bundle.v1"
                and doc["version"] == 1
                and doc["dev_overlays_applied"] is False,
                "receipt_qualification_signature",
                "invalid or development qualification",
            )
            expected_captures = {
                row["name"] for row in provenance[role]["measurements"]
            }
            _require(
                isinstance(doc["records"], list)
                and len(doc["records"]) == len(expected_captures)
                and {row["measurement_name"] for row in doc["records"]}
                == expected_captures,
                "receipt_qualification_signature",
                "qualification must cover each signed measurement exactly once",
            )
            # A hardware capture's evidence follows its role's signed provenance TEE type, never
            # the row's own choice.
            tee_type = provenance[role].get("tee_type")
            for capture in doc["records"]:
                _require(
                    capture["status"] in {"hardware-captured", "predicted-only"},
                    "receipt_qualification_signature",
                    "unknown qualification status",
                )
                captures.append({"role": role, **capture})
                if capture["status"] == "hardware-captured":
                    _check_captured_row(
                        capture,
                        role=role,
                        tee_type=tee_type,
                        body=body,
                        artifact=artifacts[role],
                        provenance_spki=_provenance_spki(provenance_pubkey),
                        capture_signers=signers,
                        cosign_binary=cosign_binary,
                    )
                    qualified.add((role, capture["measurement_name"]))
        _require(
            body["qualification"]["records"]
            == sorted(captures, key=lambda row: (row["role"], row["measurement_name"])),
            "receipt_qualification_signature",
            "qualification summary differs from signed bundles",
        )
        expected_names, seen = {
            (role, measurement["name"])
            for role, doc in provenance.items()
            for measurement in doc["measurements"]
        }, set()
        for pin in body["expected_measurements"]:
            identity = (pin["role"], pin["name"])
            _require(
                identity in expected_names and identity not in seen,
                "receipt_provenance_signature",
                "unexpected or duplicate measurement",
            )
            seen.add(identity)
            doc = provenance[pin["role"]]
            measurement = next(
                row for row in doc["measurements"] if row["name"] == pin["name"]
            )
            profiles = [
                row
                for row in body["launch_profiles"]
                if row["measurement_name"] == pin["name"] and row["role"] == pin["role"]
            ]
            _require(
                len(profiles) == 1,
                "receipt_provenance_signature",
                "one launch profile per measurement is required",
            )
            launch = profiles[0]
            profile_id = measurement.get("profile_id") or pin["name"]
            shape_id = measurement.get("shape_id")
            _require(
                launch.get("profile_id") == profile_id
                and launch.get("shape_id") == shape_id,
                "receipt_provenance_signature",
                "launch profile/shape differs from signed provenance",
            )
            shape = {}
            signed_profile = next(
                (
                    row
                    for row in doc.get("platform_profile_contract", {}).get(
                        "profiles", []
                    )
                    if row["profile_id"] == profile_id
                ),
                None,
            )
            if shape_id is not None:
                _require(
                    signed_profile is not None,
                    "receipt_provenance_signature",
                    "GPU profile absent from signed contract",
                )
                shape = next(
                    (
                        row
                        for row in signed_profile["shapes"]
                        if row["shape_id"] == shape_id
                    ),
                    {},
                )
                _require(
                    shape
                    and launch["gpu_count"] == shape["gpu_count"]
                    and launch["expected_gpus"] == [signed_profile["gpu_identifier"]],
                    "receipt_provenance_signature",
                    "GPU resources differ from signed shape",
                )
            elif body["compute_type"] == "cpu":
                _require(
                    launch["gpu_count"] == 0 and launch["expected_gpus"] == [],
                    "receipt_provenance_signature",
                    "CPU receipt claims GPUs",
                )
            for field in ("vcpus", "memory_mib"):
                expected_value = measurement.get(field) or shape.get(field)
                if expected_value is not None:
                    _require(
                        launch.get(field) == expected_value,
                        "receipt_provenance_signature",
                        "launch resources differ from signed shape",
                    )
            values = measurement["values"]
            _require(
                pin["image_sha256"] == doc["image"]["sha256"]
                and pin["tee_type"] == doc["tee_type"]
                and pin["provider"] == doc["provider"],
                "receipt_provenance_signature",
                "measurement scope disagrees",
            )
            if doc["tee_type"] == "tdx":
                mapped = {
                    "mrtd": values["mrtd"],
                    "rtmr0": values["boot_rtmrs"]["RTMR0"],
                    "rtmr1": values["boot_rtmrs"]["RTMR1"],
                    "rtmr2": values["boot_rtmrs"]["RTMR2"],
                    "boot_rtmr3": values["boot_rtmrs"]["RTMR3"],
                    "runtime_rtmr3": values["runtime_rtmrs"]["RTMR3"],
                }
                # Every signed TDX value is 96 hex.
                _require(
                    all(
                        isinstance(value, str)
                        and re.fullmatch(r"[0-9A-Fa-f]{96}", value)
                        for value in mapped.values()
                    ),
                    "receipt_provenance_signature",
                    "signed TDX measurement values must be 96 hex characters",
                )
            else:
                mapped = {
                    name: values[name]
                    for name in ("measurement", "vtpm_pcrs", "vtpm_security_flags")
                    if name in values
                }
                if doc["schema_version"] == 2:
                    _require(
                        doc["provider"] == "bare-metal"
                        and type(doc["launch_contract"]["policy"]) is int
                        and not doc["launch_contract"]["policy"] & (1 << 19),
                        "receipt_provenance_signature",
                        "SNP launch policy must be a production bare-metal policy",
                    )
                    mapped["policy"] = doc["launch_contract"]["policy"]
            _require(
                all(pin[name] == value for name, value in mapped.items()),
                "receipt_provenance_signature",
                "expected measurements differ from signed provenance",
            )
            origin = (
                "provider-published"
                if pin["provider"] == "gcp"
                else "hardware-captured" if identity in qualified else "predicted-only"
            )
            _require(
                pin["origin"] == origin
                and pin["reproduced"] is (pin["role"] in reproduced),
                "receipt_qualification_signature",
                "origin/reproduction claim is unsupported",
            )
        _require(
            seen == expected_names,
            "receipt_provenance_signature",
            "receipt omits a signed measurement",
        )
        _require(
            len(body["launch_profiles"]) == len(seen),
            "receipt_provenance_signature",
            "receipt contains an extra launch profile",
        )
        _require(
            body["qualification"]["status"]
            == (
                "hardware-qualified"
                if expected_names <= qualified
                else "predicted-only"
            ),
            "receipt_qualification_signature",
            "aggregate qualification claim disagrees",
        )
        l0_reproduced = _verify_l0(body, l0_publisher_registry)
        _require(
            body["reproduction"]["matched"] is (guest_reproduced and l0_reproduced),
            "receipt_reproduction_signature",
            "aggregate reproduction claim disagrees",
        )
        transparency_state, newest = _verify_chain(
            receipt,
            key,
            transparency_checkpoint,
            transparency_entries,
            require_transparency=require_transparency,
        )
    except ReceiptVerificationError:
        raise
    except Exception as exc:
        raise ReceiptVerificationError(
            "receipt_shape: malformed or unsupported receipt"
        ) from exc
    checks = {name: "passed" for name in RECEIPT_CHECKS}
    checks["receipt_transparency"] = transparency_state
    return {"passed": True, "checks": checks, "checkpoint": newest}


# The signed pin set of a served platform-contract pin: the per-measurement pin fields of a
# receipt's ``expected_measurements`` row plus ``tee_type``, ``provider`` and
# ``config_fingerprint`` (the row-only metadata name, role, origin, reproduced and image_sha256 is
# not a pin).
SIGNED_PIN_FIELDS = (
    "mrtd",
    "rtmr0",
    "rtmr1",
    "rtmr2",
    "boot_rtmr3",
    "runtime_rtmr3",
    "measurement",
    "policy",
    "min_tcb",
    "expected_vmpl",
    "processor_model",
    "id_key_digest",
    "vtpm_pcrs",
    "vtpm_security_flags",
    "tee_type",
    "provider",
    "config_fingerprint",
)
ENVELOPE_KEYS = {"created_at", "receipt_signature", "transparency"}


def platform_contract_receipt(contract, tee) -> ReleaseReceipt:
    """Reconstruct the receipt the served platform contract embeds for ``tee``:
    ``ReleaseReceipt{receipt_id, document: receipt_document, **receipt_envelope}``."""
    try:
        platform = contract["platforms"][tee]
        envelope = platform["receipt_envelope"]
    except (KeyError, TypeError) as exc:
        raise ReceiptVerificationError(
            f"platform_contract: no {tee} platform with a receipt envelope"
        ) from exc
    _require(
        isinstance(envelope, dict) and set(envelope) == ENVELOPE_KEYS,
        "receipt_envelope_signature",
        "platform contract carries no verifiable receipt envelope",
    )
    try:
        return ReleaseReceipt(
            receipt_id=platform["receipt_id"],
            document=platform["receipt_document"],
            **envelope,
        )
    except (KeyError, ValueError) as exc:
        raise ReceiptVerificationError(
            "platform_contract: malformed receipt fields"
        ) from exc


def _bind_served_pins(platform, document, tee):
    """The served-pin binding rule: every served pin equals exactly one entry of the receipt's
    signed ``expected_measurements`` and is a pin of the ``tee`` platform being verified."""
    rows = document["expected_measurements"]
    posture_debug = document["posture"]["debug"] is True
    pins = platform.get("pins")
    _require(
        isinstance(pins, list) and pins,
        "served_pins",
        "platform contract serves no pins",
    )
    for pin in pins:
        _require(isinstance(pin, dict), "served_pins", "malformed served pin")
        matches = [
            row
            for row in rows
            if row.get("name") == pin.get("name")
            and row.get("image_sha256") == pin.get("image_sha256")
        ]
        _require(
            len(matches) == 1
            and all(
                pin.get(field) == matches[0].get(field) for field in SIGNED_PIN_FIELDS
            )
            and (pin.get("debug") is not True or posture_debug),
            "served_pins",
            f"served pin {pin.get('name')!r} is not in the signed receipt",
        )
        # A signed entry of another TEE type is no pin of the platform being verified.
        _require(
            pin.get("tee_type") == tee,
            "served_pins",
            f"served pin {pin.get('name')!r} is not a {tee} pin",
        )


def _bind_receipt_identity(contract, platform, document):
    """The receipt identity rule: the signed receipt's ``channel``, ``release_id`` and
    ``compute_type`` equal the contract's ``channel``, the platform's ``source_release_id`` and the
    contract's compute type (``cpu`` unless the contract names one), so a genuine, validly signed
    receipt of another channel, release or compute type never verifies under this contract's
    labels (``tee_type`` is bound to the platform being verified by ``verify_platform_contract``)."""
    labels = {
        "channel": contract.get("channel"),
        "release_id": platform.get("source_release_id"),
        "compute_type": contract.get("compute_type", "cpu"),
    }
    for field, label in labels.items():
        signed = document.get(field)
        _require(
            isinstance(signed, str) and signed == label,
            "receipt_identity_binding",
            f"the signed receipt's {field} {signed!r} is not the contract's {label!r}",
        )


def verify_platform_contract(
    contract,
    tee,
    *,
    receipt_pubkey,
    provenance_pubkey,
    l0_publisher_registry=None,
    transparency_checkpoint=None,
    transparency_entries=None,
    require_transparency=True,
    cosign_binary="cosign",
    capture_signers=None,
) -> dict[str, Any]:
    """Verify the receipt embedded in a served platform contract (the platform pins for
    bring-your-own VM images) and bind its served pins to the receipt's signed
    ``expected_measurements``. Returns ``verify_receipt``'s structured result with the
    ``receipt_identity_binding`` and ``served_pins`` checks added; every failure raises
    ``ReceiptVerificationError``.

    ``tee`` is bound to the signed receipt's ``tee_type`` and to every served pin's, so one
    platform's receipt filed under the other platform's key never verifies as that platform;
    the signed ``channel``, ``release_id`` and ``compute_type`` are bound to the contract's
    labels (the receipt identity rule).
    """
    receipt = platform_contract_receipt(contract, tee)
    result = verify_receipt(
        receipt,
        provenance_pubkey=provenance_pubkey,
        l0_publisher_registry=l0_publisher_registry,
        receipt_pubkey=receipt_pubkey,
        transparency_checkpoint=transparency_checkpoint,
        transparency_entries=transparency_entries,
        cosign_binary=cosign_binary,
        require_transparency=require_transparency,
        capture_signers=capture_signers,
    )
    _require(
        receipt.document["tee_type"] == tee,
        "served_pins",
        f"the {tee} platform embeds a receipt signed for tee_type "
        f"{receipt.document['tee_type']!r}",
    )
    platform = contract["platforms"][tee]
    _bind_receipt_identity(contract, platform, receipt.document)
    _bind_served_pins(platform, receipt.document, tee)
    result["checks"]["receipt_identity_binding"] = "passed"
    result["checks"]["served_pins"] = "passed"
    return result
