"""AMD SEV-SNP report verification.

Trust base: AMD only. The report is signed by the per-chip VCEK, which chains VCEK -> ASK -> ARK
(the AMD root, pinned here). The VCEK and the ASK/ARK chain come from AMD's KDS or from the
report's inline GHCB certificate table. Whatever the origin, the ARK is pinned to the caller's
processor model and the VCEK productName family bound to it; VLEK-signed reports are refused; the
chain and the report's ECDSA-P384 signature are verified, reported_tcb is bound to the VCEK, the
AMD CRL is checked for the certificate its signer directly issued, and debug guests are refused.
"""

import base64
import hashlib
import json
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_quote import ParsedSnpReport
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .snp_policy import (
    SIGNING_KEY_VCEK,
    SNP_REPORT_SIZE,
    SUPPORTED_REPORT_VERSIONS,
    cpuid_matches_model,
    extract_report_fields,
    kds_product_name,
    tcb_parts,
    vcek_product_family,
    vcek_product_name_from_der_value,
)

KDS_BASE = "https://kdsintf.amd.com"
MAX_CRL_OUTAGE_GRACE_SECONDS = 3600


@dataclass(frozen=True)
class _CachedCrl:
    der: bytes
    sha256: str
    issuer_spki_sha384: str
    last_update: datetime
    next_update: datetime


_CRL_CACHE: dict[str, _CachedCrl] = {}

# Pinned AMD Root Key (ARK) per processor model: SHA-384 of the ARK certificate's
# SubjectPublicKeyInfo (DER). A presented ARK must hash to one of these. Genoa's and Turin's are
# the ARKs of AMD KDS's /vcek/v1/{Genoa,Turin}/cert_chain (tests/assets/snp); Milan's is the ARK of
# a GCP N2D report's GHCB certificate table. Siena uses the Genoa ARK and ASK (AMD 57230 rev 1.05
# Table 4 note 2), and KDS serves Siena VCEKs under /vcek/v1/Genoa/.
_GENOA_ARK = "32ab53a6ce5ec14926207396e5c475ae768a6a9831b7e860b5acf2e1c1dff222bc5a8bfc43eb5e06393189c1f246d880"
ARK_PUBKEY_SHA384 = {
    "Genoa": _GENOA_ARK,
    "Milan": "1249f67f15cf229a4069195e1a9ce537d1765ef706a1f4a123c36be9518786515d25ecc007f366b564d2b3f31c48082e",
    "Turin": "3475f08a9727f8ac9a1deaea5f2a2097aa59d64d05c2a678c229c873e6359d3a6926287a2a22cd5f88a385e333a2fcc5",
    "Siena": _GENOA_ARK,
}

# Family 19h VCEK TCB OIDs (AMD 57230 rev 1.05 Table 10); Turin adds fmcSPL (Table 11).
_VCEK_TCB_OID = {
    "1.3.6.1.4.1.3704.1.3.1": "bootloader",
    "1.3.6.1.4.1.3704.1.3.2": "tee",
    "1.3.6.1.4.1.3704.1.3.3": "snp",
    "1.3.6.1.4.1.3704.1.3.8": "microcode",
}
_VCEK_TCB_OIDS_BY_MODEL = {
    "Turin": {"1.3.6.1.4.1.3704.1.3.9": "fmc", **_VCEK_TCB_OID},
}
# KDS VCEK request per model (57230 Table 13): hwID bytes taken from CHIP_ID, SPL parameters.
_KDS_VCEK_PARAMETERS = {
    "Turin": (
        8,
        (
            ("fmcSPL", "fmc"),
            ("blSPL", "bootloader"),
            ("teeSPL", "tee"),
            ("snpSPL", "snp"),
            ("ucodeSPL", "microcode"),
        ),
    ),
}
_KDS_VCEK_PARAMETERS_19H = (
    64,
    (
        ("blSPL", "bootloader"),
        ("teeSPL", "tee"),
        ("snpSPL", "snp"),
        ("ucodeSPL", "microcode"),
    ),
)
# VCEK productName OID (IA5String; real values "Genoa" and the stepping-suffixed "Milan-B0").
_VCEK_PRODUCT_NAME_OID = "1.3.6.1.4.1.3704.1.2"


@dataclass
class SnpVerifyResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    revocation_status: dict[str, str] = field(default_factory=dict)
    # The processor model whose pinned AMD root the chain matched (the caller's model once the
    # chain verified) and the raw VCEK productName; the platform policy (snp_policy) takes both.
    matched_model: Optional[str] = None
    vcek_product_name: Optional[str] = None
    # A valid result's collateral (``snp_collateral_sha256``): the VCEK chain and the AMD CRL the
    # report verified under.
    collateral_sha256: Optional[str] = None
    # The collateral itself, kept with the evidence so the verdict can be re-checked offline:
    # base64 DER of ``ark``, ``ask``, ``vcek`` and of the AMD ``crl`` (``verify_snp_report_offline``).
    collateral: Optional[dict] = None


def snp_collateral_document(
    vcek_der: bytes, ask_der: bytes, ark_der: bytes, crl_der: bytes
) -> dict:
    """The collateral of one SEV-SNP verdict as kept with the evidence (base64 DER)."""
    return {
        "ark": base64.b64encode(ark_der).decode("ascii"),
        "ask": base64.b64encode(ask_der).decode("ascii"),
        "crl": base64.b64encode(crl_der).decode("ascii"),
        "vcek": base64.b64encode(vcek_der).decode("ascii"),
    }


def snp_collateral_sha256_of(document: dict) -> str:
    """The SHA-256 of the canonical JSON (sorted, compact ASCII, one trailing newline) of the
    SHA-256 of each kept DER: ``{"ark_sha256", "ask_sha256", "crl_sha256", "vcek_sha256"}``.
    """
    digests = {
        f"{name}_sha256": hashlib.sha256(
            base64.b64decode(document[name], validate=True)
        ).hexdigest()
        for name in ("ark", "ask", "crl", "vcek")
    }
    canonical = json.dumps(
        digests, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("ascii") + b"\n").hexdigest()


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def snp_collateral_sha256(
    vcek: x509.Certificate,
    ask: x509.Certificate,
    ark: x509.Certificate,
    crl_der: bytes,
) -> str:
    """The digest of the chain one verification used and the AMD CRL (DER) its revocation
    check read (``snp_collateral_sha256_of`` over their DER)."""
    return snp_collateral_sha256_of(
        snp_collateral_document(_der(vcek), _der(ask), _der(ark), crl_der)
    )


def _spki_sha384(cert: x509.Certificate) -> str:
    spki = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha384(spki).hexdigest()


def _check_cert_time_valid(
    cert: x509.Certificate, what: str, at: Optional[datetime] = None
) -> None:
    """Reject a chain certificate outside its validity window (expired or not-yet-valid) at
    ``at`` (default: now).

    A signature chain alone would accept an expired VCEK, ASK or ARK, extending trust past AMD's
    validity period.
    """
    now = at or datetime.now(timezone.utc)
    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42: naive UTC datetimes
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    if now < not_before or now > not_after:
        raise QuoteParseError(
            f"{what} certificate is outside its validity period "
            f"({not_before.isoformat()} .. {not_after.isoformat()})"
        )


def _verify_cert_signed_by(child: x509.Certificate, issuer_pubkey, what: str) -> None:
    hash_algorithm = child.signature_hash_algorithm
    if hash_algorithm is None:
        raise QuoteParseError(f"{what} certificate has no supported signature hash")
    try:
        if isinstance(issuer_pubkey, ec.EllipticCurvePublicKey):
            issuer_pubkey.verify(
                child.signature,
                child.tbs_certificate_bytes,
                ec.ECDSA(hash_algorithm),
            )
            return
        if isinstance(issuer_pubkey, rsa.RSAPublicKey):
            parameters = child.signature_algorithm_parameters
            if isinstance(parameters, (padding.PSS, padding.PKCS1v15)):
                issuer_pubkey.verify(
                    child.signature,
                    child.tbs_certificate_bytes,
                    parameters,
                    hash_algorithm,
                )
                return
            issuer_pubkey.verify(
                child.signature,
                child.tbs_certificate_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hash_algorithm),
                    salt_length=padding.PSS.DIGEST_LENGTH,
                ),
                hash_algorithm,
            )
            return
    except InvalidSignature:
        raise QuoteParseError(f"{what} signature is invalid (broken certificate chain)")
    raise QuoteParseError(f"unsupported issuer key type {type(issuer_pubkey).__name__}")


def _verify_report_signature(report: ParsedSnpReport, vcek: x509.Certificate) -> None:
    pub = vcek.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise QuoteParseError("VCEK is not an EC key")
    r = int.from_bytes(report.signature_r, "little")
    s = int.from_bytes(report.signature_s, "little")
    try:
        pub.verify(
            encode_dss_signature(r, s), report.signed_data, ec.ECDSA(hashes.SHA384())
        )
    except InvalidSignature:
        raise QuoteParseError(
            "VCEK did not sign this report (report signature invalid)"
        )


def _vcek_tcb_oids(model: Optional[str]) -> dict:
    return _VCEK_TCB_OIDS_BY_MODEL.get(model, _VCEK_TCB_OID)


def _vcek_tcb_parts(vcek: x509.Certificate, model: Optional[str] = None) -> dict:
    oids = _vcek_tcb_oids(model)
    parts: dict = {}
    for ext in vcek.extensions:
        comp = oids.get(ext.oid.dotted_string)
        if comp is None:
            continue
        raw = (
            ext.value.value
            if hasattr(ext.value, "value")
            else bytes(ext.value.public_bytes())
        )
        # Each TCB SPL extension is a small DER INTEGER/OCTET; take the last byte as the value.
        parts[comp] = raw[-1] if raw else 0
    return parts


def _vcek_extension_value(vcek: x509.Certificate, oid: str) -> Optional[bytes]:
    for ext in vcek.extensions:
        if ext.oid.dotted_string == oid:
            if hasattr(ext.value, "value"):
                return ext.value.value
            return bytes(ext.value.public_bytes())
    return None


def _vcek_product_name(vcek: x509.Certificate) -> Optional[str]:
    """The raw productName of the VCEK (``Genoa``, ``Milan-B0``) or None when absent/undecodable."""
    raw = _vcek_extension_value(vcek, _VCEK_PRODUCT_NAME_OID)
    return vcek_product_name_from_der_value(raw)


def _kds_product(model: Optional[str]) -> str:
    """The AMD KDS product that issues ``model``'s VCEKs (``Genoa`` for Siena), else refuse."""
    product = kds_product_name(model)
    if product is None:
        raise QuoteParseError(f"no AMD KDS product for SNP model {model!r}")
    return product


def _check_product_name_binding(vcek: x509.Certificate, model: str) -> str:
    """Require the VCEK productName family to equal the pinned model's KDS product (the model
    itself, ``Genoa`` for Siena); return the raw value."""
    product_name = _vcek_product_name(vcek)
    if product_name is None:
        raise QuoteParseError(
            f"VCEK carries no decodable productName extension; cannot bind it to processor "
            f"model {model!r}"
        )
    family = vcek_product_family(product_name)
    if family is None or family != _kds_product(model):
        raise QuoteParseError(
            f"VCEK product name {product_name!r} (family {family!r}) does not match the pinned "
            f"processor model {model!r} (KDS product {kds_product_name(model)!r})"
        )
    return product_name


def _signed_report_fields(report: ParsedSnpReport, unknown: str):
    """The report's signed body (``signed_data``, the bytes the VCEK signature covers) as the
    policy module parses it, never the object's own ``fields``; when the signed bytes are
    unusable the report is refused (``unknown`` names what cannot be determined)."""
    signed = getattr(report, "signed_data", None)
    try:
        return extract_report_fields(
            bytes(signed) + b"\x00" * (SNP_REPORT_SIZE - len(signed))
        )
    except (TypeError, ValueError, struct.error) as exc:
        raise QuoteParseError(
            f"SNP report signed bytes are unusable ({exc}); {unknown}"
        )


def _reject_vlek(report: ParsedSnpReport, vcek: x509.Certificate) -> None:
    """VLEK-signed reports are refused: no manifest field allows them and the VLEK CRL is never
    consulted. The report's own signing-key word (read from its signed bytes) is the
    authoritative signal; the certificate CN is a second, independent one. When the signed bytes
    are unusable the signing key is unknown and the report is refused.
    """
    fields = _signed_report_fields(report, "the signing key cannot be determined")
    if (
        fields.signing_key != SIGNING_KEY_VCEK
        or "VLEK" in vcek.subject.rfc4514_string()
    ):
        raise QuoteParseError(
            "VLEK signing keys are not accepted (no manifest field allows them and the VLEK "
            "CRL is not consulted)"
        )


def _report_tcb_parts(report: ParsedSnpReport, model: Optional[str]) -> dict:
    """REPORTED_TCB in ``model``'s TCB_VERSION layout (``None``: the family-19h layout); a model
    without a layout is refused."""
    parts = tcb_parts(report.reported_tcb, "Genoa" if model is None else model)
    if parts is None:
        raise QuoteParseError(f"no TCB_VERSION layout for SNP model {model!r}")
    return parts


def _check_tcb_binding(
    report: ParsedSnpReport, vcek: x509.Certificate, model: Optional[str]
) -> None:
    """The VCEK is issued for a specific TCB: require every SPL component of ``model``'s VCEK
    structure (four on family 19h, five with fmcSPL on Turin) to be present in the certificate
    and equal to the report's reported_tcb in ``model``'s layout. ``model`` is required (``None``
    reads the family-19h layout) so no caller binds a Turin report as family 19h by omission.
    Requiring presence, not just iterating whatever parsed, prevents a vacuous pass when the VCEK
    TCB extensions fail to parse to an empty dict."""
    vcek_tcb = _vcek_tcb_parts(vcek, model)
    report_tcb = _report_tcb_parts(report, model)
    expected_components = tuple(_vcek_tcb_oids(model).values())
    missing = [comp for comp in expected_components if comp not in vcek_tcb]
    if missing:
        raise QuoteParseError(
            f"VCEK is missing TCB extension(s) {missing}; cannot bind the report's reported_tcb"
        )
    for comp in expected_components:
        if report_tcb.get(comp) != vcek_tcb.get(comp):
            raise QuoteParseError(
                f"reported_tcb {comp}={report_tcb.get(comp)} does not match VCEK cert "
                f"({vcek_tcb.get(comp)})"
            )


def _crl_times(crl: x509.CertificateRevocationList):
    try:
        return crl.last_update_utc, crl.next_update_utc
    except AttributeError:
        return (
            crl.last_update.replace(tzinfo=timezone.utc),
            (
                crl.next_update.replace(tzinfo=timezone.utc)
                if crl.next_update is not None
                else None
            ),
        )


def _check_crl_freshness(
    crl: x509.CertificateRevocationList, *, outage_grace_seconds: int = 0
) -> None:
    if (
        not isinstance(outage_grace_seconds, int)
        or isinstance(outage_grace_seconds, bool)
        or not 0 <= outage_grace_seconds <= MAX_CRL_OUTAGE_GRACE_SECONDS
    ):
        raise QuoteParseError(
            "AMD VCEK CRL outage grace exceeds the enforced safe maximum"
        )
    now = datetime.now(timezone.utc)
    last_update, next_update = _crl_times(crl)
    if last_update > now:
        raise QuoteParseError("AMD VCEK CRL is not yet valid")
    if next_update is None:
        raise QuoteParseError("AMD VCEK CRL has no nextUpdate freshness bound")
    if now > next_update and (now - next_update).total_seconds() > outage_grace_seconds:
        raise QuoteParseError("AMD VCEK CRL is expired")


def _authenticated_crl(
    content: bytes, ask: x509.Certificate, ark: x509.Certificate
) -> x509.CertificateRevocationList:
    try:
        crl = x509.load_der_x509_crl(content)
    except ValueError as exc:
        raise QuoteParseError("AMD VCEK CRL is malformed") from exc
    if not any(_crl_signed_by(crl, issuer) for issuer in (ark, ask)):
        raise QuoteParseError(
            "AMD VCEK CRL signature or issuer is invalid (not authenticated by the ARK/ASK)"
        )
    return crl


def _crl_signed_by(
    crl: x509.CertificateRevocationList, issuer: x509.Certificate
) -> bool:
    issuer_key = issuer.public_key()
    return (
        crl.issuer == issuer.subject
        and isinstance(issuer_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey))
        and crl.is_signature_valid(issuer_key)
    )


def _crl_signing_issuer(
    crl: x509.CertificateRevocationList,
    ask: x509.Certificate,
    ark: x509.Certificate,
) -> x509.Certificate:
    for issuer in (ark, ask):
        if _crl_signed_by(crl, issuer):
            return issuer
    raise QuoteParseError(
        "AMD VCEK CRL signature or issuer is invalid (not authenticated by the ARK/ASK)"
    )


def _cache_record(
    content: bytes,
    crl: x509.CertificateRevocationList,
    issuer: x509.Certificate,
) -> _CachedCrl:
    last_update, next_update = _crl_times(crl)
    if next_update is None:
        raise QuoteParseError("AMD VCEK CRL has no nextUpdate freshness bound")
    return _CachedCrl(
        der=content,
        sha256=hashlib.sha256(content).hexdigest(),
        issuer_spki_sha384=_spki_sha384(issuer),
        last_update=last_update,
        next_update=next_update,
    )


def _load_cached_crl(
    record: _CachedCrl,
    ask: x509.Certificate,
    ark: x509.Certificate,
) -> tuple[x509.CertificateRevocationList, x509.Certificate]:
    """Re-authenticate a cached CRL; return the CRL and the AMD CA that signed it."""
    if not isinstance(record, _CachedCrl):
        raise QuoteParseError("cached AMD VCEK CRL is unauthenticated or malformed")
    if hashlib.sha256(record.der).hexdigest() != record.sha256:
        raise QuoteParseError("cached AMD VCEK CRL digest does not match metadata")
    crl = _authenticated_crl(record.der, ask, ark)
    issuer = _crl_signing_issuer(crl, ask, ark)
    last_update, next_update = _crl_times(crl)
    if (
        next_update is None
        or record.issuer_spki_sha384 != _spki_sha384(issuer)
        or record.last_update != last_update
        or record.next_update != next_update
    ):
        raise QuoteParseError(
            "cached AMD VCEK CRL metadata does not match signed content"
        )
    return crl, issuer


def _same_certificate(left: x509.Certificate, right: x509.Certificate) -> bool:
    return left is right or left.public_bytes(
        serialization.Encoding.DER
    ) == right.public_bytes(serialization.Encoding.DER)


def _reject_revoked_chain(
    crl: x509.CertificateRevocationList,
    issuer: x509.Certificate,
    ask: x509.Certificate,
    vcek: x509.Certificate,
) -> None:
    """Look up the certificate the authenticated CRL issuer directly issued.

    AMD's per-product CRL (KDS document 57230) is issued by the ARK and lists ASK/ASVK serials, so
    an ARK-issued CRL is consulted for the ASK serial; an ASK-issued CRL governs leaves and is
    consulted for the VCEK serial. In the degenerate two-certificate shape (``ask`` is the ARK
    itself, reachable only with synthetic material) the CRL signer is the leaf's direct issuer and
    the leaf is looked up. Every real AMD VCEK carries serial 0, so its serial is read only on the
    ASK-issued branch and never compared with an ARK CRL.
    """
    if _same_certificate(issuer, ask):
        if crl.get_revoked_certificate_by_serial_number(vcek.serial_number) is not None:
            raise QuoteParseError(
                "VCEK certificate is revoked (present in the AMD KDS CRL)"
            )
        return
    if crl.get_revoked_certificate_by_serial_number(ask.serial_number) is not None:
        raise QuoteParseError(
            "ASK certificate is revoked (present in the ARK-issued AMD KDS product CRL); no "
            "VCEK it issued is trusted"
        )


async def _fetch_crl(model: str, timeout: float) -> bytes:
    import httpx

    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.get(f"{KDS_BASE}/vcek/v1/{_kds_product(model)}/crl")
        response.raise_for_status()
    return response.content


async def _check_revocation(
    vcek: x509.Certificate,
    ask: x509.Certificate,
    ark: x509.Certificate,
    model: str,
    timeout: float,
    *,
    outage_grace_seconds: int = 0,
) -> str:
    if (
        not isinstance(outage_grace_seconds, int)
        or isinstance(outage_grace_seconds, bool)
        or not 0 <= outage_grace_seconds <= MAX_CRL_OUTAGE_GRACE_SECONDS
    ):
        raise QuoteParseError(
            "AMD VCEK CRL outage grace exceeds the enforced safe maximum"
        )
    cached = _CRL_CACHE.get(model)
    outage_candidate = None
    if cached:
        try:
            cached_crl, cached_issuer = _load_cached_crl(cached, ask, ark)
        except QuoteParseError:
            _CRL_CACHE.pop(model, None)
        else:
            try:
                _check_crl_freshness(cached_crl)
            except QuoteParseError:
                try:
                    _check_crl_freshness(
                        cached_crl,
                        outage_grace_seconds=outage_grace_seconds,
                    )
                except QuoteParseError:
                    _CRL_CACHE.pop(model, None)
                else:
                    outage_candidate = (cached_crl, cached_issuer)
            else:
                _reject_revoked_chain(cached_crl, cached_issuer, ask, vcek)
                return "good"
    try:
        fetched = await _fetch_crl(model, timeout)
        crl = _authenticated_crl(fetched, ask, ark)
        # Resolve the signing AMD CA unconditionally: the lookup below depends on it.
        issuer = _crl_signing_issuer(crl, ask, ark)
        _check_crl_freshness(crl)
        _CRL_CACHE[model] = _cache_record(fetched, crl, issuer)
        _reject_revoked_chain(crl, issuer, ask, vcek)
        return "good"
    except QuoteParseError:
        raise
    except Exception as exc:
        if outage_candidate is not None:
            grace_crl, grace_issuer = outage_candidate
            _reject_revoked_chain(grace_crl, grace_issuer, ask, vcek)
            return "authenticated_outage_grace"
        raise QuoteParseError(
            "AMD VCEK CRL is unavailable and no authenticated current "
            f"cached revocation state exists: {exc}"
        ) from exc


def _build_vcek_url(report: ParsedSnpReport, model: str) -> str:
    """KDS VCEK URL (57230 Table 13) under the model's KDS product (Siena's is Genoa): family 19h
    sends the 64-byte CHIP_ID and four SPLs; Turin sends the first 8 bytes of CHIP_ID (the PSN)
    and fmcSPL first, in Turin's TCB layout.
    """
    tcb = _report_tcb_parts(report, model)
    hwid_bytes, parameters = _KDS_VCEK_PARAMETERS.get(model, _KDS_VCEK_PARAMETERS_19H)
    query = "&".join(f"{name}={tcb[component]:02}" for name, component in parameters)
    hwid = report.chip_id.lower()[: 2 * hwid_bytes]
    return f"{KDS_BASE}/vcek/v1/{_kds_product(model)}/{hwid}?{query}"


def _load_ca_chain(ca_pem: bytes) -> tuple[x509.Certificate, x509.Certificate]:
    certs = x509.load_pem_x509_certificates(ca_pem)
    ask = next((c for c in certs if "ARK" not in c.subject.rfc4514_string()), certs[0])
    ark = next((c for c in certs if "ARK" in c.subject.rfc4514_string()), certs[-1])
    return ask, ark


def _pin_ark(ark: x509.Certificate, model: Optional[str]) -> str:
    """Pin the ARK to the AMD root recorded for ``model`` (SHA-384 of its SubjectPublicKeyInfo).

    The model always comes from the caller (the manifest's or receipt's pin), on every chain
    origin (KDS fetch, explicit certificates or the prover-supplied inline chain): a chain rooted
    in another family's ARK never satisfies a pin, and a model without a recorded root fails
    closed.
    """
    if model is None:
        raise QuoteParseError("a processor model is required to pin the AMD root")
    h = _spki_sha384(ark)
    pin = ARK_PUBKEY_SHA384.get(model)
    if not pin:
        raise QuoteParseError(f"no pinned ARK for SNP model {model!r}")
    if h != pin:
        raise QuoteParseError(
            "ARK public key does not match the pinned AMD root (untrusted root)"
        )
    return model


def parse_ghcb_cert_table(
    aux: bytes,
) -> tuple[x509.Certificate, x509.Certificate, x509.Certificate]:
    """Parse the SNP extended-report auxblob (GHCB cert table) -> (vcek, ask, ark).

    Entries are {GUID(16) || offset(u32 LE) || length(u32 LE)}, zero-terminated, with DER certs at
    the offsets. GCP SEV-SNP provides the full chain here. Classified by subject CN, which does not
    depend on GUID byte order: ARK (root), the signing key (VCEK/VLEK), and the intermediate ASK.
    """
    certs: list[x509.Certificate] = []
    off = 0
    while off + 24 <= len(aux):
        guid = aux[off : off + 16]
        coff, clen = struct.unpack_from("<II", aux, off + 16)
        if guid == b"\x00" * 16 or (coff == 0 and clen == 0):
            break
        try:
            certificate = x509.load_der_x509_certificate(aux[coff : coff + clen])
        except ValueError:
            certificate = None
        if certificate is not None:
            certs.append(certificate)
        off += 24
    vcek = ask = ark = None
    for c in certs:
        cn = c.subject.rfc4514_string()
        if "ARK" in cn:
            ark = c
        elif "VCEK" in cn or "VLEK" in cn:
            vcek = c
        else:
            ask = c
    if not (vcek and ask and ark):
        raise QuoteParseError("auxblob GHCB cert table missing VCEK/ASK/ARK")
    return vcek, ask, ark


async def verify_snp_report(
    report: ParsedSnpReport,
    *,
    model: str,
    timeout: float = 30.0,
    cert_chain: Optional[bytes] = None,
    vcek_der: Optional[bytes] = None,
    ca_pem: Optional[bytes] = None,
    crl_outage_grace_seconds: int = 0,
) -> SnpVerifyResult:
    """Verify an SNP report: ARK pin, VCEK->ASK->ARK chain, productName binding, VLEK refusal,
    ECDSA-P384 report signature, TCB binding, CRL and debug gate.

    The chain comes from an inline ``cert_chain`` (the report's GHCB certificate table, as GCP
    provides), from explicit certificates, or from an AMD KDS fetch (bare metal; the model's KDS
    product, Genoa for Siena). ``model`` (required; there is no default processor family) binds
    every origin the same way: the ARK must be the root pinned for it and the VCEK productName
    family must equal its KDS product. The platform policy (TCB floors, PLATFORM_INFO,
    mitigation vectors) is the caller's, evaluated with snp_policy on
    ``matched_model``/``vcek_product_name``.
    """
    import httpx

    result = SnpVerifyResult(valid=False)
    try:
        if cert_chain is not None:
            # Inline chain (e.g. GCP's GHCB table): the prover supplies the certificates, but the
            # ARK pin and the productName binding below still come from the caller's model.
            vcek, ask, ark = parse_ghcb_cert_table(cert_chain)
        elif vcek_der is not None and ca_pem is not None:
            vcek = x509.load_der_x509_certificate(vcek_der)
            ask, ark = _load_ca_chain(ca_pem)
        else:
            async with httpx.AsyncClient(timeout=timeout) as client:
                vcek_resp = await client.get(_build_vcek_url(report, model))
                vcek_resp.raise_for_status()
                ca_resp = await client.get(
                    f"{KDS_BASE}/vcek/v1/{_kds_product(model)}/cert_chain"
                )
                ca_resp.raise_for_status()
            vcek = x509.load_der_x509_certificate(vcek_resp.content)
            ask, ark = _load_ca_chain(ca_resp.content)

        matched_model = _pin_ark(ark, model)
        _check_cert_time_valid(ark, "ARK")
        _check_cert_time_valid(ask, "ASK")
        _check_cert_time_valid(vcek, "VCEK")
        _verify_cert_signed_by(ark, ark.public_key(), "ARK (self-signed)")
        _verify_cert_signed_by(ask, ark.public_key(), "ASK<-ARK")
        _verify_cert_signed_by(vcek, ask.public_key(), "VCEK<-ASK")
        result.matched_model = matched_model
        result.vcek_product_name = _check_product_name_binding(vcek, model)
        _reject_vlek(report, vcek)
        _verify_report_signature(report, vcek)
        _check_tcb_binding(report, vcek, model)
        revocation_status = await _check_revocation(
            vcek,
            ask,
            ark,
            matched_model,
            timeout,
            outage_grace_seconds=crl_outage_grace_seconds,
        )
        result.revocation_status["amd_vcek"] = revocation_status
        if revocation_status == "authenticated_outage_grace":
            result.warnings.append(
                "AMD VCEK revocation used an authenticated CRL inside the configured "
                "post-nextUpdate KDS outage window"
            )

        if report.debug_enabled:
            raise QuoteParseError("guest policy has DEBUG enabled (no confidentiality)")
        # The CRL the revocation check just read is the model's cache record (stored by a fetch,
        # kept by a cached or outage-grace verdict); no await separates the two.
        crl_record = _CRL_CACHE.get(matched_model)
        if crl_record is None:
            raise QuoteParseError(
                "AMD VCEK CRL record is absent after the revocation check"
            )
        result.collateral = snp_collateral_document(
            _der(vcek), _der(ask), _der(ark), crl_record.der
        )
        result.collateral_sha256 = snp_collateral_sha256_of(result.collateral)
        result.valid = True
    except Exception as exc:  # noqa: BLE001 - any failure => not valid
        result.errors.append(str(exc))
    return result


def verify_snp_report_offline(
    report: ParsedSnpReport,
    *,
    model: str,
    collateral: dict,
    at: datetime,
) -> SnpVerifyResult:
    """Re-check a captured report from its kept collateral as at its capture time ``at`` (no
    network): a report version the parsers accept; the ARK pinned for ``model``; the report's
    signed CPUID naming ``model``; the chain valid at ``at`` and correctly signed; the VCEK
    productName; no VLEK; the report's signature; the TCB binding in ``model``'s layout; the CRL
    authenticated by the ARK or ASK and current at ``at``; nothing in the chain revoked; no
    debug. The result names the collateral's digest (``snp_collateral_sha256_of``)."""
    result = SnpVerifyResult(valid=False)
    try:
        if not isinstance(at, datetime) or at.tzinfo is None:
            raise QuoteParseError("the capture time must be a timezone-aware datetime")
        # The online path never reaches a report outside the parsers' versions (parse_snp_report
        # refuses it); a report object built past that gate is refused here on its signed body.
        fields = _signed_report_fields(
            report, "the report version cannot be determined"
        )
        if fields.version not in SUPPORTED_REPORT_VERSIONS:
            raise QuoteParseError(
                f"Unsupported SNP report version {fields.version} "
                f"(accepted versions: {sorted(SUPPORTED_REPORT_VERSIONS)})"
            )
        if not isinstance(collateral, dict) or set(collateral) != {
            "ark",
            "ask",
            "crl",
            "vcek",
        }:
            raise QuoteParseError("the kept SEV-SNP collateral is incomplete")
        ders = {
            name: base64.b64decode(collateral[name], validate=True)
            for name in ("ark", "ask", "crl", "vcek")
        }
        vcek, ask, ark = (
            x509.load_der_x509_certificate(ders[name])
            for name in ("vcek", "ask", "ark")
        )
        matched_model = _pin_ark(ark, model)
        # The online callers' CPUID gate (verifier.snp_report_names_model): a report whose
        # signed CPUID names another family is never read in ``model``'s TCB layout.
        if not cpuid_matches_model(fields.cpuid_fam_id, fields.cpuid_mod_id, model):
            raise QuoteParseError(
                f"SEV-SNP report CPUID does not name the pinned processor model {model!r}"
            )
        for cert, what in ((ark, "ARK"), (ask, "ASK"), (vcek, "VCEK")):
            _check_cert_time_valid(cert, what, at)
        _verify_cert_signed_by(ark, ark.public_key(), "ARK (self-signed)")
        _verify_cert_signed_by(ask, ark.public_key(), "ASK<-ARK")
        _verify_cert_signed_by(vcek, ask.public_key(), "VCEK<-ASK")
        result.matched_model = matched_model
        result.vcek_product_name = _check_product_name_binding(vcek, model)
        _reject_vlek(report, vcek)
        _verify_report_signature(report, vcek)
        _check_tcb_binding(report, vcek, matched_model)
        crl = _authenticated_crl(ders["crl"], ask, ark)
        issuer = _crl_signing_issuer(crl, ask, ark)
        last_update, next_update = _crl_times(crl)
        if next_update is None or not last_update <= at <= next_update:
            raise QuoteParseError(
                "the kept AMD CRL was not current at the capture time"
            )
        _reject_revoked_chain(crl, issuer, ask, vcek)
        result.revocation_status["amd_vcek"] = "good"
        if report.debug_enabled:
            raise QuoteParseError("guest policy has DEBUG enabled (no confidentiality)")
        result.collateral = dict(collateral)
        result.collateral_sha256 = snp_collateral_sha256_of(collateral)
        result.valid = True
    except Exception as exc:  # noqa: BLE001 - any failure => not valid
        result.errors.append(str(exc))
    return result
