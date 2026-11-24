"""Intel TDX quote verification: dcap-qvl 0.5.3 plus the TDX policy module (``tdx_policy``).

``verify_tdx_quote_bytes`` is the TDX verification step of both the manifest path and the receipt
path. It applies ``tdx_policy`` in this order:

1. the installed ``dcap_qvl`` must be exactly ``DCAP_QVL_AUDITED_VERSION`` (the module-identity
   fallback holds only for it); anything else is ``VerifierUnavailable``;
2. collateral comes from ``_fetch_collateral(raw, source)``: ``intel-pcs`` (default, Intel's PCS),
   ``phala-pccs`` or an explicit ``https://`` PCCS, chosen by the caller or by
   ``TDX_COLLATERAL_SOURCE``. A fetch that fails without judging the quote (transport, timeout,
   HTTP 429 or 5xx, an answer that is not collateral: ``collateral_fetch_is_no_verdict``) is
   ``VerifierUnavailable``; a quote the request cannot be built from, or the source answering
   that it has no TCB Info for the quote's platform, is a decided ``TdxQuoteRejected``;
3. ``check_collateral_freshness`` runs before ``verify_with_root_ca``; stale collateral is
   ``VerifierUnavailable`` (no verdict), never a verdict against the TD;
4. ``check_collateral_signers`` runs before ``verify_with_root_ca``: the TCB Info and the QE
   Identity must each be signed by Intel's TCB Signing certificate, issued directly by the pinned
   Intel SGX Root CA (dcap-qvl 0.5.3 accepts any end-entity certificate under that root, a
   platform's PCK certificate included); any other signer is a decided ``TdxQuoteRejected``;
5. ``verify_with_root_ca`` checks the quote against the pinned Intel SGX Root CA; its
   "No matching TCB level found" error is resolved by the module-identity fallback, any other
   refusal is a decided ``TdxQuoteRejected``;
6. ``evaluate_tdx_verdict`` returns the named checks ``tcb_status``, ``advisories``,
   ``td_attributes`` and ``not_debug``.

Every verdict also names the collateral it was reached under (``TdxVerdict.collateral_sha256``,
``collateral_sha256``), so it can be re-checked offline. Steps 3-6 are ``_verify_with_collateral``,
shared with ``offline.verify_tdx_quote_offline``, which supplies stored collateral in place of
step 2's fetch.

dcap-qvl is imported lazily, so the package imports before it is installed.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, List, Optional
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.oid import NameOID

from .intel_root import INTEL_SGX_ROOT_CA_DER
from .tdx_policy import (
    DCAP_QVL_AUDITED_VERSION,
    PolicyCheck,
    TdxPolicyError,
    all_passed,
    check_collateral_freshness,
    evaluate_tdx_verdict,
    failed,
    is_audited_platform_tcb_error,
    resolve_tcb_via_module_identity,
)

COLLATERAL_SOURCE_ENV = "TDX_COLLATERAL_SOURCE"
DEFAULT_COLLATERAL_SOURCE = "intel-pcs"
NAMED_COLLATERAL_SOURCES = ("intel-pcs", "phala-pccs")
# The subject CN of the certificate Intel signs TCB Info and QE Identity with.
TCB_SIGNING_COMMON_NAME = "Intel SGX TCB Signing"
_SIGNER_CHAIN_PEM = re.compile(
    r"\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----"
    r"\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*",
    re.ASCII,
)


class VerifierUnavailable(RuntimeError):
    """No verdict: the verifier's own inputs (library, collateral, NVIDIA verifier) cannot decide.

    Never a verdict against the TD: the manifest path exits 2 "verification could not complete"
    and the receipt path reports a failing ``runtime_evidence`` row.
    """


class TdxQuoteRejected(ValueError):
    """Intel DCAP verification refused the quote: a refusal, not an outage."""


@dataclass(frozen=True)
class TdxVerdict:
    """A dcap-qvl verified report (JSON form) and the TDX policy's checks on it."""

    verified: dict
    checks: List[PolicyCheck]
    freshness: List[PolicyCheck] = field(default_factory=list)
    fallback: bool = False
    # The SHA-256 of the canonical JSON of the collateral the verdict was reached under
    # (``collateral_sha256``); ``None`` only when the library's collateral has no JSON form.
    collateral_sha256: Optional[str] = None
    # That collateral as canonical JSON text, kept with the evidence so the verdict can be
    # re-checked offline (``verify_tdx_quote_with_collateral``).
    collateral_json: Optional[str] = None

    @property
    def status(self) -> str:
        return str(self.verified.get("status", "Unknown"))

    @property
    def advisory_ids(self) -> List[str]:
        value = self.verified.get("advisory_ids") or []
        return list(value) if isinstance(value, list) else []

    @property
    def td10(self) -> dict:
        report = self.verified.get("report")
        td10 = report.get("TD10") if isinstance(report, dict) else None
        return td10 if isinstance(td10, dict) else {}

    @property
    def passed(self) -> bool:
        return all_passed(self.checks)


def resolve_collateral_source(source: Optional[str] = None) -> str:
    """The collateral source: the explicit value, else ``TDX_COLLATERAL_SOURCE``, else Intel PCS."""
    value = source if source is not None else os.environ.get(COLLATERAL_SOURCE_ENV)
    value = (value or DEFAULT_COLLATERAL_SOURCE).strip()
    if value in NAMED_COLLATERAL_SOURCES:
        return value
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "TDX collateral source must be intel-pcs, phala-pccs or an https:// PCCS URL "
            "without credentials, query or fragment"
        )
    return value


def _library():
    try:
        import dcap_qvl  # type: ignore[import-untyped]
    except ImportError as exc:
        raise VerifierUnavailable(
            f"dcap-qvl {DCAP_QVL_AUDITED_VERSION} is required to verify Intel TDX quotes"
        ) from exc
    version = getattr(dcap_qvl, "__version__", None)
    if version != DCAP_QVL_AUDITED_VERSION:
        raise VerifierUnavailable(
            f"installed dcap-qvl {version!r} is not the pinned {DCAP_QVL_AUDITED_VERSION}; "
            "install the pinned version (the module-identity fallback is valid only for it)"
        )
    return dcap_qvl


async def _fetch_collateral(raw: bytes, source: str):
    """The one collateral seam: Intel PCS, Phala's PCCS or an explicit https:// PCCS."""
    dcap_qvl = _library()
    if source == "intel-pcs":
        return await dcap_qvl.get_collateral_from_pcs(raw)
    if source == "phala-pccs":
        return await dcap_qvl.get_collateral(dcap_qvl.PHALA_PCCS_URL, raw)
    return await dcap_qvl.get_collateral(source, raw)


# dcap-qvl 0.5.3 reports every ``get_collateral`` failure as a ``ValueError`` whose text names the
# step that failed. These texts (the library's own, each observed against a loopback stub) say
# nothing about the quote: the verifier could not ask, or the answer was not usable collateral.
_FETCH_FAILED = "Failed to get collateral: "
_FETCH_CLIENT_FAILED = "Failed to build HTTP client: "
_FETCH_TRANSPORT_FAILURES = (
    "error sending request for url (",
    "error decoding response body",
    "error following redirect for url (",
    "request or response body error",
    "builder error",
)
_FETCH_STATUS = re.compile(r"Failed to fetch (\S+): HTTP (\d{3})")
# The requests whose URL the quote chooses (its platform's FMSPC, its encrypted PPID).
_FETCH_QUOTE_KEYED_PATHS = ("/certification/v4/tcb", "/certification/v4/pckcert")
_FETCH_UNUSABLE_ANSWERS = frozenset(
    {
        "Missing SGX-PCK-CRL-Issuer-Chain",
        "Missing TCB-Info-Issuer-Chain",
        "Missing SGX-TCB-Info-Issuer-Chain",
        "Missing SGX-Enclave-Identity-Issuer-Chain",
        "TCB Info response body is not valid UTF-8",
        "TCB Info should be valid JSON",
        "TCB Info signature must be valid hex",
        "QE Identity response body is not valid UTF-8",
        "QE Identity should be valid JSON",
        "QE Identity signature must be valid hex",
        "Failed to convert hex-encoded CRL to string",
        "Failed to decode hex-encoded root CA CRL",
        "No certificate found in QE identity issuer chain",
        "Failed to extract certificates from QE identity issuer chain",
        "Failed to parse certificate",
        "Failed to parse CRL Distribution Points",
        "Could not find CRL distribution point in root certificate",
    }
)
_FETCH_HEADER_NOT_ASCII = re.compile(r"Header [a-z0-9-]+ has non-ASCII value: .*")


def collateral_fetch_is_no_verdict(message: str) -> bool:
    """Whether a ``get_collateral`` failure of dcap-qvl 0.5.3 says nothing about the quote.

    No verdict: the HTTP client could not be built; a transport failure (connect, TLS, the
    library's 180 s timeout, a truncated body, a redirect loop) or an unusable source URL; HTTP
    429 or 5xx from any URL; any status from a URL the quote does not choose (PCK CRL, QE
    Identity, root CA CRL); a 2xx answer that is not collateral. Everything else is decided, so
    an unknown text stays a refusal: the quote itself (it does not parse, its PCK chain names no
    platform) and any other status for a request the quote keys (``tcb?fmspc=``: with 404 the
    service states it has no TCB Info for the platform the quote names).
    """
    if message.startswith(_FETCH_CLIENT_FAILED):
        return True
    if not message.startswith(_FETCH_FAILED):
        return False
    inner = message[len(_FETCH_FAILED) :]
    if inner.startswith(_FETCH_TRANSPORT_FAILURES):
        return True
    answered = _FETCH_STATUS.fullmatch(inner)
    if answered is not None:
        path, status = answered.group(1).partition("?")[0], int(answered.group(2))
        return (
            status == 429
            or 500 <= status <= 599
            or not path.endswith(_FETCH_QUOTE_KEYED_PATHS)
        )
    return (
        inner in _FETCH_UNUSABLE_ANSWERS
        or _FETCH_HEADER_NOT_ASCII.fullmatch(inner) is not None
    )


def canonical_collateral_json(collateral) -> Optional[str]:
    """dcap-qvl's ``QuoteCollateralV3.to_json()`` (the TCB info, QE identity, CRLs, issuer chains
    and signatures one verdict used) as canonical JSON text: sorted, compact ASCII. ``None``
    when the object has no JSON form."""
    to_json = getattr(collateral, "to_json", None)
    if not callable(to_json):
        return None
    try:
        return json.dumps(
            json.loads(to_json()),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError):
        return None


def collateral_json_sha256(text: str) -> str:
    """The SHA-256 of the canonical collateral JSON text plus one trailing newline."""
    return hashlib.sha256(text.encode("ascii") + b"\n").hexdigest()


def collateral_sha256(collateral) -> Optional[str]:
    """``collateral_json_sha256`` of ``collateral``; ``None`` when it has no JSON form."""
    text = canonical_collateral_json(collateral)
    return None if text is None else collateral_json_sha256(text)


def _signer_chain_der(chain: Any) -> List[bytes]:
    """The two certificates (DER) of a collateral issuer chain, leaf first.

    dcap-qvl takes the contents of every PEM block of the chain, whatever its label, and the first
    as the signer, while ``cryptography``'s PEM loaders skip blocks that are not labelled
    ``CERTIFICATE``. So the text must be exactly two ``CERTIFICATE`` blocks of canonical base64
    with only whitespace around them: the DER judged here is the DER dcap-qvl verifies.
    """
    match = _SIGNER_CHAIN_PEM.fullmatch(chain) if isinstance(chain, str) else None
    if match is None:
        raise ValueError("it is not exactly two PEM certificates")
    ders = []
    for block in match.groups():
        body = "".join(block.split())
        der = base64.b64decode(body, validate=True)
        if base64.b64encode(der).decode("ascii") != body:
            raise ValueError("a certificate is not canonical base64")
        ders.append(der)
    return ders


def _valid_at(certificate: x509.Certificate, now_secs: int) -> bool:
    return (
        certificate.not_valid_before_utc.timestamp()
        <= now_secs
        <= certificate.not_valid_after_utc.timestamp()
    )


def check_collateral_signers(collateral, now_secs: int) -> None:
    """Refuse collateral whose TCB Info or QE Identity Intel's TCB Signing certificate did not sign.

    dcap-qvl 0.5.3 verifies the signer of either document with the chain helper it uses for the
    PCK leaf, so any end-entity certificate under the Intel SGX Root CA would do, a platform's
    PCK certificate included. Each issuer chain (``tcb_info_issuer_chain``,
    ``qe_identity_issuer_chain``) must therefore be exactly two certificates: a leaf whose
    subject CN is ``Intel SGX TCB Signing``, issued by and verified under the pinned Intel SGX
    Root CA, then that root itself, both valid at ``now_secs``. Anything else is
    ``TdxQuoteRejected``: a refusal, not an outage.
    """
    root = x509.load_der_x509_certificate(INTEL_SGX_ROOT_CA_DER)
    for document, attribute in (
        ("TCB Info", "tcb_info_issuer_chain"),
        ("QE Identity", "qe_identity_issuer_chain"),
    ):
        try:
            leaf_der, root_der = _signer_chain_der(getattr(collateral, attribute, None))
            if root_der != INTEL_SGX_ROOT_CA_DER:
                raise ValueError("it does not end in the pinned Intel SGX Root CA")
            leaf = x509.load_der_x509_certificate(leaf_der)
            names = [
                name.value
                for name in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            ]
            if names != [TCB_SIGNING_COMMON_NAME]:
                raise ValueError(
                    f"its signer is {names!r}, not {TCB_SIGNING_COMMON_NAME!r}"
                )
            try:
                leaf.verify_directly_issued_by(root)
            except InvalidSignature:
                raise ValueError(
                    "its signer's signature does not verify under the pinned root"
                ) from None
            if not _valid_at(leaf, now_secs) or not _valid_at(root, now_secs):
                raise ValueError("a certificate of it is not valid at the judged time")
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise TdxQuoteRejected(
                f"the TDX collateral's {document} is not signed by Intel's TCB Signing "
                f"certificate under the pinned Intel SGX Root CA: {exc}"
            ) from exc


def _hex(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, str):
        return value.lower()
    raise TdxQuoteRejected(
        f"cannot interpret {type(value).__name__} as TD report bytes"
    )


def _verified_pck_extension(dcap_qvl, parsed, collateral):
    """The SGX extension (CPUSVN, PCESVN) of the PCK leaf whose chain dcap-qvl verified.

    dcap-qvl 0.5.3 verifies the collateral's ``pck_certificate_chain`` in place of the quote's
    embedded chain whenever the collateral carries one (verify.rs ``verify_pck_cert_chain``); the
    embedded leaf is then bytes nothing verified, so the platform SVNs are never read from it.
    The collateral object has no getter for that chain: it is read from the library's own JSON
    form, and collateral without one cannot say which leaf was verified (``TdxQuoteRejected``).
    """
    text = canonical_collateral_json(collateral)
    document = None if text is None else json.loads(text)
    if not isinstance(document, dict):
        raise TdxQuoteRejected(
            "the TDX collateral has no JSON form to name the verified PCK certificate chain"
        )
    chain = document.get("pck_certificate_chain")
    if chain is None:
        return parsed.pck_extension()
    if not isinstance(chain, str):
        raise TdxQuoteRejected(
            "the TDX collateral's PCK certificate chain is not PEM text"
        )
    try:
        return dcap_qvl.parse_pck_extension_from_pem(chain.encode("utf-8"))
    except ValueError as exc:
        raise TdxQuoteRejected(
            f"unable to parse the verified PCK certificate's extension: {exc}"
        ) from exc


def _fallback_report(dcap_qvl, raw: bytes, collateral, original: ValueError) -> dict:
    """The module-identity fallback: the verified report with Intel's TCB verdict."""
    try:
        parsed = dcap_qvl.Quote.parse(raw)
    except ValueError as exc:
        raise TdxQuoteRejected(f"unable to parse the verified quote: {exc}") from exc
    if not parsed.is_tdx():
        raise TdxQuoteRejected(f"Intel DCAP verification failed: {original}")
    report = parsed.report
    pck = _verified_pck_extension(dcap_qvl, parsed, collateral)
    if pck is None:
        raise TdxQuoteRejected("unable to parse the verified quote's PCK extension")
    try:
        status, advisory_ids = resolve_tcb_via_module_identity(
            tcb_info_json=collateral.tcb_info,
            qe_identity_json=collateral.qe_identity,
            tee_tcb_svn=list(report.tee_tcb_svn),
            cpu_svn=list(pck.cpu_svn),
            pce_svn=pck.pce_svn,
            mr_signer_seam=report.mr_signer_seam,
            seam_attributes=report.seam_attributes,
            raw_quote=raw,
        )
    except TdxPolicyError as exc:
        raise TdxQuoteRejected(f"TDX TCB resolution failed: {exc}") from exc
    return {
        "status": status,
        "advisory_ids": advisory_ids,
        "report": {
            "TD10": {
                "mr_td": _hex(report.mr_td),
                "rt_mr0": _hex(report.rt_mr0),
                "rt_mr1": _hex(report.rt_mr1),
                "rt_mr2": _hex(report.rt_mr2),
                "rt_mr3": _hex(report.rt_mr3),
                "report_data": _hex(report.report_data),
                "td_attributes": _hex(report.td_attributes),
            }
        },
    }


async def verify_tdx_quote_bytes(
    raw: bytes,
    *,
    allow_advisories: bool = False,
    accepted_advisory_ids: Iterable[str] = (),
    now: Optional[int] = None,
    collateral_source: Optional[str] = None,
) -> TdxVerdict:
    """Verify a raw TDX quote under the TDX policy; see the module docstring.

    ``now`` is Unix seconds (default: the wall clock); the same instant feeds collateral freshness
    and dcap-qvl.  Raises ``VerifierUnavailable`` (no verdict) or ``TdxQuoteRejected`` (decided).
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise TdxQuoteRejected("TDX quote bytes are required")
    raw = bytes(raw)
    if isinstance(now, bool) or (now is not None and not isinstance(now, int)):
        raise ValueError("now must be integer Unix seconds")
    now_secs = int(time.time()) if now is None else now
    source = resolve_collateral_source(collateral_source)
    dcap_qvl = _library()
    try:
        collateral = await _fetch_collateral(raw, source)
    except VerifierUnavailable:
        raise
    except ValueError as exc:
        # dcap-qvl raises ValueError for an outage as for a quote it cannot use.
        if collateral_fetch_is_no_verdict(str(exc)):
            raise VerifierUnavailable(
                f"TDX collateral from {source} is unavailable: {exc}"
            ) from exc
        raise TdxQuoteRejected(
            f"TDX quote/collateral request is invalid: {exc}"
        ) from exc
    except Exception as exc:
        raise VerifierUnavailable(
            f"TDX collateral from {source} is unavailable: {type(exc).__name__}: {exc}"
        ) from exc
    # CPU-bound signature and collateral checks run off the event loop (the receipt path and the
    # e2e-keys sidecar verify concurrently).
    return await asyncio.to_thread(
        _verify_with_collateral,
        dcap_qvl,
        raw,
        collateral,
        now_secs=now_secs,
        source=source,
        allow_advisories=allow_advisories,
        accepted_advisory_ids=accepted_advisory_ids,
    )


def _verify_with_collateral(
    dcap_qvl,
    raw: bytes,
    collateral,
    *,
    now_secs: int,
    source: str,
    allow_advisories: bool = False,
    accepted_advisory_ids: Iterable[str] = (),
) -> TdxVerdict:
    """Steps 3-6 of the module docstring over collateral already in hand (synchronous).

    Shared by ``verify_tdx_quote_bytes`` (collateral fetched from ``source``) and
    ``offline.verify_tdx_quote_offline`` (collateral supplied by the caller): freshness at
    ``now_secs``, the collateral signers, ``verify_with_root_ca`` against the pinned Intel root at
    ``now_secs``, the module-identity fallback and the TDX policy's verdict. ``source`` only names
    the collateral in messages.
    """
    try:
        freshness = check_collateral_freshness(
            collateral.tcb_info, collateral.qe_identity, now=now_secs
        )
    except (AttributeError, TdxPolicyError) as exc:
        raise VerifierUnavailable(f"TDX collateral from {source} is malformed") from exc
    if not all_passed(freshness):
        raise VerifierUnavailable(
            f"stale TDX collateral from {source}: "
            + "; ".join(f"{check.name}: {check.detail}" for check in failed(freshness))
        )
    return _decide(
        dcap_qvl,
        raw,
        collateral,
        now_secs,
        freshness,
        allow_advisories,
        accepted_advisory_ids,
    )


def _decide(
    dcap_qvl,
    raw: bytes,
    collateral,
    now_secs: int,
    freshness,
    allow_advisories: bool,
    accepted_advisory_ids: Iterable[str],
) -> TdxVerdict:
    """The verdict under ``collateral`` at ``now_secs``: the collateral signers, the quote against
    the pinned Intel root, the module-identity fallback, then the TDX policy."""
    # Before the only call that hands the collateral to dcap-qvl, on every path.
    check_collateral_signers(collateral, now_secs)
    fallback = False
    try:
        verified = dcap_qvl.verify_with_root_ca(
            raw,
            collateral,
            INTEL_SGX_ROOT_CA_DER,
            now_secs,
        )
    except ValueError as exc:
        # Only the known error of the pinned version may be resolved; every other refusal
        # (signature, chain, policy) is Intel's refusal.
        if not is_audited_platform_tcb_error(str(exc), dcap_qvl.__version__):
            raise TdxQuoteRejected(f"Intel DCAP verification failed: {exc}") from exc
        document = _fallback_report(dcap_qvl, raw, collateral, exc)
        fallback = True
    except Exception as exc:
        raise VerifierUnavailable(
            f"Intel DCAP verifier failed before a verdict: {type(exc).__name__}: {exc}"
        ) from exc
    else:
        try:
            document = json.loads(verified.to_json())
        except Exception as exc:
            raise VerifierUnavailable(
                "Intel DCAP verifier returned an unreadable report"
            ) from exc
    if not isinstance(document, dict):
        raise VerifierUnavailable("Intel DCAP verifier returned a malformed report")
    checks = evaluate_tdx_verdict(
        document,
        allow_advisories=allow_advisories,
        accepted_advisory_ids=accepted_advisory_ids,
    )
    return TdxVerdict(
        verified=document,
        checks=checks,
        freshness=freshness,
        fallback=fallback,
        collateral_sha256=collateral_sha256(collateral),
        collateral_json=canonical_collateral_json(collateral),
    )


def verify_tdx_quote_with_collateral(
    raw: bytes,
    collateral_json: str,
    *,
    now: int,
    allow_advisories: bool = False,
    accepted_advisory_ids: Iterable[str] = (),
) -> TdxVerdict:
    """Re-check a captured quote offline under its kept collateral (the verdict's
    ``collateral_json``) at ``now``, its capture time in Unix seconds: the same freshness,
    signature, fallback and policy steps, with no fetch."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise TdxQuoteRejected("TDX quote bytes are required")
    dcap_qvl = _library()
    try:
        collateral = dcap_qvl.QuoteCollateralV3.from_json(collateral_json)
    except Exception as exc:
        raise TdxQuoteRejected(
            f"the kept TDX collateral does not parse: {exc}"
        ) from exc
    try:
        freshness = check_collateral_freshness(
            collateral.tcb_info, collateral.qe_identity, now=now
        )
    except (AttributeError, TdxPolicyError) as exc:
        raise TdxQuoteRejected("the kept TDX collateral is malformed") from exc
    if not all_passed(freshness):
        raise TdxQuoteRejected(
            "the kept TDX collateral was not fresh at the capture time: "
            + "; ".join(f"{check.name}: {check.detail}" for check in failed(freshness))
        )
    return _decide(
        dcap_qvl,
        bytes(raw),
        collateral,
        now,
        freshness,
        allow_advisories,
        accepted_advisory_ids,
    )
