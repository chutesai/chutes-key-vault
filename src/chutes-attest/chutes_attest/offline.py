"""Offline verification of stored TEE evidence.

Re-verifies evidence stored with its collateral: a TDX quote with its DCAP collateral, an SEV-SNP
report with its GHCB certificate table and AMD CRL, a GCE vTPM quote with its Google AK
intermediate and CRLs. Each entry point runs the same checks as its online counterpart, with the
caller's collateral in place of the network fetches:

- ``verify_tdx_quote_offline``, like ``tdx_verify.verify_tdx_quote_bytes``: both run
  ``tdx_verify._verify_with_collateral`` (freshness, dcap-qvl against the pinned Intel root, the
  module-identity fallback, the TDX policy);
- ``verify_snp_report_offline``, like ``snp_verify.verify_snp_report``: the same ``snp_verify``
  helpers in the same order, with certificate and CRL validity judged at ``at``, plus the CPUID
  gate that online callers apply before that verifier (``verifier.snp_report_names_model``);
- ``verify_vtpm_quote_offline``, like ``gcp_vtpm.verify_vtpm_quote``: both run
  ``gcp_vtpm._verify_ak_chain`` and ``gcp_vtpm._verify_quote_body``.

Nothing here reads the wall clock or opens a socket. Every validity window (certificates, CRLs,
DCAP collateral) is evaluated at the instant the caller names, and anything missing is reported,
never fetched. Google's firmware endorsements need no entry point here:
``gce_endorsement.verify_launch_endorsement`` already takes ``now`` and never fetches, and
``gce_firmware`` holds the derivations the firmware checks need.

Outcomes, so that a caller can tell "failed" from "could not be checked offline":

- TDX raises as the online path does: ``VerifierUnavailable`` is no verdict (dcap-qvl absent or not
  the pinned version; the collateral absent, malformed or stale at ``now``); ``TdxQuoteRejected``
  is a refusal (the quote, or collateral that does not belong to it, refused by Intel's
  verification; or collateral whose TCB Info or QE Identity is not signed by Intel's TCB Signing
  certificate under the pinned root, ``tdx_verify.check_collateral_signers``, which runs before
  dcap-qvl sees the collateral); otherwise a ``TdxVerdict`` whose ``checks`` carry the policy.
- SEV-SNP returns an ``SnpVerifyResult``. ``valid`` is True only when every check passed,
  revocation included. ``revocation_status["amd_vcek"] == CRL_NOT_SUPPLIED`` is recorded only after
  every other check passed, when no CRL was supplied: revocation was not established, nothing
  failed. ``revocation_status["amd_vcek"] == REVOCATION_NOT_CURRENT`` (``valid`` False) means the
  supplied CRL was authenticated and does not list the certificate its signer issued, but is not
  current at ``at``: stale collateral for the chosen instant, not a revocation.
- The vTPM returns a ``GcpVtpmResult``. ``status == VTPM_UNVERIFIABLE`` when no AK intermediate was
  supplied. Per certificate, ``revocation_status`` is ``"good"`` (a current CRL from its issuer
  whose scope covers it does not list it), ``REVOCATION_NOT_CHECKED`` (it advertises revocation
  but no CRL from its issuer covering it was supplied: a delta CRL, or one whose
  IssuingDistributionPoint names another distribution point or kind of certificate, does not
  count), ``REVOCATION_NOT_CURRENT`` (a covering CRL from its issuer was supplied but is not
  current at ``at``) or ``"revocation_not_advertised"``; the last three leave ``is_valid`` true
  with a warning. A listed certificate, or a CRL that names the issuer without its signature, is
  invalid.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Dict, Iterable, Mapping, Optional, Union

from chutes_attest import gcp_vtpm, snp_verify, tdx_verify
from chutes_attest.quote import QuoteParseError
from chutes_attest.snp_policy import cpuid_matches_model
from chutes_attest.snp_quote import ParsedSnpReport, parse_snp_report
from chutes_attest.snp_verify import SnpVerifyResult
from chutes_attest.tdx_verify import TdxQuoteRejected, TdxVerdict, VerifierUnavailable
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

__all__ = [
    "CRL_NOT_SUPPLIED",
    "REVOCATION_NOT_CHECKED",
    "REVOCATION_NOT_CURRENT",
    "VTPM_UNVERIFIABLE",
    "verify_snp_report_offline",
    "verify_tdx_quote_offline",
    "verify_vtpm_quote_offline",
]

CRL_NOT_SUPPLIED = "crl_not_supplied"
REVOCATION_NOT_CHECKED = "not_checked"
REVOCATION_NOT_CURRENT = "not_current"
VTPM_UNVERIFIABLE = "UNVERIFIABLE"

_SUPPLIED_COLLATERAL = "the supplied collateral"


def _require_aware(at: Any) -> datetime:
    if not isinstance(at, datetime) or at.tzinfo is None or at.utcoffset() is None:
        raise TypeError("at must be a timezone-aware datetime")
    return at


def _unix_seconds(now: Any) -> int:
    if isinstance(now, datetime):
        return int(_require_aware(now).timestamp())
    if isinstance(now, bool) or not isinstance(now, int):
        raise TypeError("now must be integer Unix seconds or a timezone-aware datetime")
    return now


# --- Intel TDX ----------------------------------------------------------------------------------


def _dcap_collateral(dcap_qvl, collateral_json: Union[Mapping, str, bytes, None]):
    """dcap-qvl's ``QuoteCollateralV3`` from its own JSON (``QuoteCollateralV3.to_json()``),
    given parsed or as text.
    """
    if collateral_json is None:
        raise VerifierUnavailable(
            "no DCAP collateral was supplied; the TDX quote cannot be verified offline"
        )
    if isinstance(collateral_json, Mapping):
        try:
            text = json.dumps(dict(collateral_json))
        except (TypeError, ValueError) as exc:
            raise VerifierUnavailable(
                f"the supplied DCAP collateral is not JSON: {exc}"
            ) from exc
    elif isinstance(collateral_json, (bytes, bytearray)):
        try:
            text = bytes(collateral_json).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise VerifierUnavailable(
                "the supplied DCAP collateral is not UTF-8 JSON"
            ) from exc
    elif isinstance(collateral_json, str):
        text = collateral_json
    else:
        raise VerifierUnavailable(
            "the supplied DCAP collateral must be dcap-qvl's collateral JSON "
            f"(a mapping, str or bytes), got {type(collateral_json).__name__}"
        )
    try:
        return dcap_qvl.QuoteCollateralV3.from_json(text)
    except Exception as exc:
        raise VerifierUnavailable(
            f"the supplied DCAP collateral is malformed: {exc}"
        ) from exc


def verify_tdx_quote_offline(
    raw: bytes,
    collateral_json: Union[Mapping, str, bytes, None],
    *,
    now: Union[int, datetime],
    allow_advisories: bool = False,
    accepted_advisory_ids: Iterable[str] = (),
) -> TdxVerdict:
    """Verify a raw TDX quote over supplied DCAP collateral at ``now``, offline.

    ``collateral_json`` is dcap-qvl's collateral JSON (a mapping, or its text); ``now`` is Unix
    seconds or a timezone-aware datetime, and feeds both the collateral freshness check and
    dcap-qvl (certificates, CRLs, TCB info and QE identity validity). The checks and outcomes are
    ``tdx_verify.verify_tdx_quote_bytes``'s; see the module docstring.
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise TdxQuoteRejected("TDX quote bytes are required")
    now_secs = _unix_seconds(now)
    dcap_qvl = tdx_verify._library()
    collateral = _dcap_collateral(dcap_qvl, collateral_json)
    return tdx_verify._verify_with_collateral(
        dcap_qvl,
        bytes(raw),
        collateral,
        now_secs=now_secs,
        source=_SUPPLIED_COLLATERAL,
        allow_advisories=allow_advisories,
        accepted_advisory_ids=accepted_advisory_ids,
    )


# --- AMD SEV-SNP --------------------------------------------------------------------------------


def _snp_cert_valid_at(cert: x509.Certificate, what: str, at: datetime) -> None:
    """``snp_verify._check_cert_time_valid`` at ``at`` instead of the wall clock."""
    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    if at < not_before or at > not_after:
        raise QuoteParseError(
            f"{what} certificate is outside its validity period "
            f"({not_before.isoformat()} .. {not_after.isoformat()})"
        )


def _amd_crl_not_current_at(
    crl: x509.CertificateRevocationList, at: datetime
) -> Optional[str]:
    """``snp_verify._check_crl_freshness`` (no outage grace) at ``at`` instead of the wall clock:
    why the CRL is not current at ``at`` (its error text), or None when it is. A CRL without a
    nextUpdate has no window to be inside and is refused outright."""
    last_update, next_update = snp_verify._crl_times(crl)
    if next_update is None:
        raise QuoteParseError("AMD VCEK CRL has no nextUpdate freshness bound")
    if last_update > at:
        return "AMD VCEK CRL is not yet valid"
    if at > next_update:
        return "AMD VCEK CRL is expired"
    return None


def verify_snp_report_offline(
    report: Union[ParsedSnpReport, bytes],
    cert_chain: Optional[bytes],
    *,
    model: str,
    crl_der: Optional[bytes],
    at: datetime,
    vcek_der: Optional[bytes] = None,
    ca_pem: Optional[bytes] = None,
) -> SnpVerifyResult:
    """Verify an SEV-SNP report, its certificate chain and the supplied AMD CRL at ``at``, offline.

    The chain is the report's GHCB certificate table (``cert_chain``, as GCP serves it) or, for a
    bare-metal host, ``vcek_der`` with AMD's ``ca_pem`` (ASK and ARK) and ``cert_chain=None``.
    ``model`` is the caller's pinned processor model, never read from the evidence. Checks, in
    ``verify_snp_report``'s order: the ARK pinned for ``model``, the report's signed CPUID naming
    ``model`` (``snp_policy.cpuid_matches_model``, the online callers' gate: a Genoa report is
    refused under a Siena pin and a Siena or Bergamo one under a Genoa pin, which the common root
    and productName would admit), ARK/ASK/VCEK validity at ``at``, the chain signatures, the VCEK
    productName family, no VLEK, the ECDSA-P384 report signature and reported_tcb = VCEK TCB;
    then debug off; then the CRL: DER, signed by the ARK or the ASK (named
    as its issuer), with a nextUpdate, not listing the certificate its signer issued (an ARK-issued
    CRL is consulted for the ASK, an ASK-issued one for the VCEK) and ``lastUpdate <= at <=
    nextUpdate``. No outage grace applies: the CRL is the one stored with the evidence. An
    authenticated CRL that does not list that certificate but is outside its window at ``at``
    leaves the result invalid with ``revocation_status["amd_vcek"] == REVOCATION_NOT_CURRENT``; a
    listing is reported as revoked whatever the window.
    """
    _require_aware(at)
    result = SnpVerifyResult(valid=False)
    try:
        parsed = (
            report
            if isinstance(report, ParsedSnpReport)
            else parse_snp_report(bytes(report))
        )
        if cert_chain is not None:
            if vcek_der is not None or ca_pem is not None:
                raise QuoteParseError(
                    "supply either the GHCB certificate table or vcek_der with ca_pem, not both"
                )
            vcek, ask, ark = snp_verify.parse_ghcb_cert_table(bytes(cert_chain))
        elif vcek_der is not None and ca_pem is not None:
            vcek = x509.load_der_x509_certificate(bytes(vcek_der))
            ask, ark = snp_verify._load_ca_chain(bytes(ca_pem))
        else:
            raise QuoteParseError(
                "no SEV-SNP certificate chain was supplied; the report cannot be verified offline"
            )
        matched_model = snp_verify._pin_ark(ark, model)
        # The online callers' CPUID gate (verifier.snp_report_names_model). Siena shares Genoa's
        # AMD root, VCEK productName and TCB layout, so nothing below tells a Genoa pin from a
        # Siena pin.
        fields = snp_verify._signed_report_fields(
            parsed, "the processor model cannot be determined"
        )
        if not cpuid_matches_model(fields.cpuid_fam_id, fields.cpuid_mod_id, model):
            raise QuoteParseError(
                f"SEV-SNP report CPUID does not name the pinned processor model {model!r}"
            )
        _snp_cert_valid_at(ark, "ARK", at)
        _snp_cert_valid_at(ask, "ASK", at)
        _snp_cert_valid_at(vcek, "VCEK", at)
        snp_verify._verify_cert_signed_by(ark, ark.public_key(), "ARK (self-signed)")
        snp_verify._verify_cert_signed_by(ask, ark.public_key(), "ASK<-ARK")
        snp_verify._verify_cert_signed_by(vcek, ask.public_key(), "VCEK<-ASK")
        result.matched_model = matched_model
        result.vcek_product_name = snp_verify._check_product_name_binding(vcek, model)
        snp_verify._reject_vlek(parsed, vcek)
        snp_verify._verify_report_signature(parsed, vcek)
        # The TCB layout is the pinned model's (Turin's VCEK adds fmc), as in verify_snp_report.
        snp_verify._check_tcb_binding(parsed, vcek, matched_model)
        if parsed.debug_enabled:
            raise QuoteParseError("guest policy has DEBUG enabled (no confidentiality)")
        if crl_der is None:
            result.revocation_status["amd_vcek"] = CRL_NOT_SUPPLIED
            raise QuoteParseError(
                "no AMD CRL was supplied; VCEK/ASK revocation cannot be established offline"
            )
        crl = snp_verify._authenticated_crl(bytes(crl_der), ask, ark)
        issuer = snp_verify._crl_signing_issuer(crl, ask, ark)
        not_current = _amd_crl_not_current_at(crl, at)
        # A listing outranks the window: an authenticated CRL that lists the chain revokes it
        # even when ``at`` lies outside the CRL's window.
        snp_verify._reject_revoked_chain(crl, issuer, ask, vcek)
        if not_current is not None:
            result.revocation_status["amd_vcek"] = REVOCATION_NOT_CURRENT
            raise QuoteParseError(not_current)
        result.revocation_status["amd_vcek"] = "good"
        result.valid = True
    except Exception as exc:  # noqa: BLE001 - any failure => not valid
        result.errors.append(str(exc))
    return result


# --- the GCE vTPM -------------------------------------------------------------------------------


def _load_crls(crls: Optional[Iterable[bytes]]) -> list[x509.CertificateRevocationList]:
    loaded = []
    for content in crls or ():
        if not isinstance(content, (bytes, bytearray)):
            raise QuoteParseError(
                "a supplied Google revocation list must be DER or PEM bytes"
            )
        try:
            loaded.append(x509.load_der_x509_crl(bytes(content)))
        except ValueError:
            try:
                loaded.append(x509.load_pem_x509_crl(bytes(content)))
            except ValueError as exc:
                raise QuoteParseError(
                    "a supplied Google revocation list is malformed"
                ) from exc
    return loaded


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(
            cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        )
    except x509.ExtensionNotFound:
        return False


def _crl_covers(crl: x509.CertificateRevocationList, cert: x509.Certificate) -> bool:
    """Whether ``crl`` is a complete CRL whose scope includes ``cert`` (RFC 5280 sections 5.2.4,
    5.2.5 and 6.3.3). The online path reads the CRL at ``cert``'s own distribution point; a supplied
    CRL is bound to it here instead. Out of scope: a delta CRL; a CRL with a critical extension
    other than IssuingDistributionPoint; an IssuingDistributionPoint that is indirect, partitioned
    by reason, limited to attribute certificates, limited to the other kind of certificate (CA or
    end entity), named relative to its issuer, or naming a distribution point that is not one of
    ``cert``'s CRL distribution point URIs. A CRL without an IssuingDistributionPoint is a full CRL
    for its issuer and covers every certificate the issuer signed."""
    for extension in crl.extensions:
        if isinstance(extension.value, x509.DeltaCRLIndicator):
            return False
        if extension.critical and not isinstance(
            extension.value, x509.IssuingDistributionPoint
        ):
            return False
    try:
        scope = crl.extensions.get_extension_for_class(
            x509.IssuingDistributionPoint
        ).value
    except x509.ExtensionNotFound:
        return True
    if (
        scope.indirect_crl
        or scope.only_some_reasons is not None
        or scope.only_contains_attribute_certs
        or scope.relative_name is not None
    ):
        return False
    if (scope.only_contains_ca_certs and not _is_ca(cert)) or (
        scope.only_contains_user_certs and _is_ca(cert)
    ):
        return False
    if scope.full_name is None:
        return True
    named = {
        name.value
        for name in scope.full_name
        if isinstance(name, x509.UniformResourceIdentifier)
    }
    return bool(named.intersection(gcp_vtpm._certificate_crl_urls(cert)))


def _supplied_revocation(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    crls: list[x509.CertificateRevocationList],
    what: str,
    at: datetime,
) -> str:
    """``cert``'s revocation status from the supplied CRLs that name ``issuer``: each must carry
    ``issuer``'s signature; those whose scope does not cover ``cert`` (``_crl_covers``) are not
    consulted; any covering CRL that lists ``cert`` makes it revoked; a covering one current at
    ``at`` that does not list it makes it ``good``."""
    if not gcp_vtpm._certificate_crl_urls(cert) and not gcp_vtpm._certificate_ocsp_urls(
        cert
    ):
        return "revocation_not_advertised"
    issuer_key = issuer.public_key()
    status = REVOCATION_NOT_CHECKED
    # Every supplied CRL is read: a current one that omits ``cert`` must not hide a later one
    # that lists it.
    for crl in crls:
        if crl.issuer != issuer.subject:
            continue
        if not isinstance(issuer_key, rsa.RSAPublicKey) or not crl.is_signature_valid(
            issuer_key
        ):
            raise QuoteParseError(
                f"{what} revocation list has an invalid issuer signature"
            )
        if not _crl_covers(crl, cert):
            continue
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise QuoteParseError(f"{what} certificate is revoked")
        try:
            gcp_vtpm._check_google_crl_freshness(crl, at=at)
        except QuoteParseError:
            if status != "good":
                status = REVOCATION_NOT_CURRENT
            continue
        status = "good"
    return status


def verify_vtpm_quote_offline(
    ak_cert_der: bytes,
    quote_msg: bytes,
    quote_sig: bytes,
    pcrs: Dict[int, bytes],
    expected_qualifying_data: bytes,
    *,
    expected_security_flags: Dict[int, bool],
    intermediate_der: Optional[bytes],
    crls: Optional[Iterable[bytes]],
    at: datetime,
    expected_zone: Optional[str] = None,
    expected_project_id: Optional[str] = None,
    expected_project_number: Optional[int] = None,
    expected_instance_id: Optional[int] = None,
    expected_instance_name: Optional[str] = None,
) -> gcp_vtpm.GcpVtpmResult:
    """Verify a GCE vTPM quote with the supplied AK intermediate and Google CRLs at ``at``, offline.

    The arguments and checks are ``gcp_vtpm.verify_vtpm_quote``'s (the AK chain to the pinned
    Google EK/AK CA Root through the pinned intermediate SPKI, the AK's Google constraints and
    signed instance identity, the security flags, the RSASSA-SHA256 quote signature, extraData and
    the pcrDigest), with every certificate's validity evaluated at ``at``; revocation comes from
    ``crls`` (DER or PEM bytes) instead of a fetch, as the module docstring describes. On success
    ``ak_cert_sha256`` is the sha256 of ``ak_cert_der``.
    """
    _require_aware(at)
    try:
        shown = {str(i): v.hex().upper() for i, v in pcrs.items()}
    except (AttributeError, TypeError):
        shown = {}  # not a PCR map: _check_pcr_values below reports it
    result = gcp_vtpm.GcpVtpmResult(pcrs=shown, status="INVALID")
    if not intermediate_der:
        result.status = VTPM_UNVERIFIABLE
        result.errors.append(
            "no EK/AK CA Intermediate was supplied; the AK chain cannot be verified offline"
        )
        return result
    try:
        gcp_vtpm._check_pcr_values(pcrs)
        ak = x509.load_der_x509_certificate(bytes(ak_cert_der))
        if not isinstance(ak.public_key(), rsa.RSAPublicKey):
            raise QuoteParseError("GCE AK is not an RSA key")
        root = gcp_vtpm._load_root()
        inter = x509.load_der_x509_certificate(bytes(intermediate_der))
        gcp_vtpm._verify_ak_chain(
            ak,
            inter,
            root,
            result,
            expected_security_flags=expected_security_flags,
            expected_identity={
                "zone": expected_zone,
                "project_id": expected_project_id,
                "project_number": expected_project_number,
                "instance_id": expected_instance_id,
                "instance_name": expected_instance_name,
            },
            at=at,
        )
        supplied = _load_crls(crls)
        result.revocation_status = {
            "gce_ak": _supplied_revocation(ak, inter, supplied, "GCE AK", at),
            "ek_ak_ca_intermediate": _supplied_revocation(
                inter, root, supplied, "EK/AK CA Intermediate", at
            ),
        }
        gcp_vtpm._warn_unadvertised_revocation(result)
        for name, revocation_status in result.revocation_status.items():
            if revocation_status in (REVOCATION_NOT_CHECKED, REVOCATION_NOT_CURRENT):
                result.warnings.append(
                    f"{name} revocation {revocation_status}: no revocation list from its issuer "
                    f"covering it and current at {at.isoformat()} was supplied; revocation is "
                    "not established offline"
                )
        gcp_vtpm._verify_quote_body(
            ak, quote_msg, quote_sig, pcrs, expected_qualifying_data
        )
        result.status = "VALID"
        result.ak_cert_sha256 = hashlib.sha256(bytes(ak_cert_der)).hexdigest()
    except Exception as exc:  # noqa: BLE001 - any failure => not valid
        result.errors.append(str(exc))
    return result
