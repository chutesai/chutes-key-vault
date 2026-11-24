"""Verification of a Chutes confidential instance (Intel TDX or AMD SEV-SNP) by its user.

Trust base: Intel (the quote signature chain, checked by dcap-qvl) or AMD (the VCEK->ASK->ARK
chain), plus the signed measurement manifest. Neither the Chutes validator (the service that places
instances and relays their evidence) nor the host is trusted.

On GCP SEV-SNP the image identity is the GCE vTPM measured boot, so Google's pinned EK/AK CA root
joins the trust base, and the customer's exact instance identity (project id, zone, numeric
instance id; ``expected_gcp_identity``) is compared with the Google-signed AK: an AK of any other
project or instance is refused.

On GCP TDX a non-zero MROWNER is admitted only under a signed manifest that names
``gcp_tdx.identity_key_ids``, with the instance identity token the validator signs
(``model_a_identity``) verified under them and bound to the attested TLS key. The token only names
the instance; Google vouches for it (``gcp_tdx_provenance``, Google's documented TDX provenance
check): the quote's MR_OWNER, which Google's host sets, must be SHA-384 of that instance's PZID,
and the PPID of the PCK leaf that certified the dcap-verified quote must be a Google host in the
instance's region in Google's host registry (row ``gcp_identity``). A name Google does not vouch
for is refused.

Flow (verify_instance):
  1. Open TLS to the instance and pin the leaf certificate's public key.
  2. GET /tdx/quote?nonce=<fresh 32-byte random> over a channel pinned to that exact certificate.
  3. dcap-qvl 0.5.3 verifies the Intel signature chain against the pinned Intel root on fresh
     collateral; the tdx_policy verdict requires UpToDate, no advisories, production TD
     attributes and not debug (tdx_verify).
  4. REPORTDATA == sha256(public-quote tag || nonce) || sha256(pinned cert pubkey)
     (freshness and channel binding). A quote carrying the raw nonce is refused.
  5. MRTD/RTMR0-3 equal the manifest (the expected image).
  6. The dcap-verified measurements equal the locally parsed ones (consistency).

Every check must pass for ``VerificationResult.passed``. On success the pinned certificate PEM is
returned so the caller can keep talking to this attested TEE (for provisioning or SSH bootstrap)
over a channel that terminates inside it.
"""

import base64
import hashlib
import json
import re
import secrets
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Optional

import httpx
from chutes_attest.manifest import MeasurementManifest
from chutes_attest.quote import ParsedQuote, parse_quote
from chutes_attest.snp_quote import ParsedSnpReport, parse_snp_report
from chutes_attest.snp_verify import verify_snp_report
from cryptography import x509
from cryptography.hazmat.primitives import serialization

_SNP_TEE_TYPES = ("sev-snp", "snp", "amd-snp")

# Intel TDX: bit 0 of td_attributes is the DEBUG bit (Linux TDX_ATTR_DEBUG_BIT). A debug TD offers
# no confidentiality, so it is refused (tdx_policy.debug_enabled, via _is_debug).
_NONCE_HEX_LEN = 64  # 32 bytes; REPORTDATA = nonce(32B) || cert_hash(32B)
_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_TDX_MEASUREMENT_FIELDS = {
    "mrtd": "mr_td",
    "rtmr0": "rt_mr0",
    "rtmr1": "rt_mr1",
    "rtmr2": "rt_mr2",
    "rtmr3": "rt_mr3",
}


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""
    # A permitted skip examined nothing: Check(name, True, detail=..., skipped=True). It renders
    # SKIPPED, never PASS; a check an intent requires but that examined nothing is a FAIL.
    skipped: bool = False


@dataclass
class VerificationResult:
    passed: bool
    checks: list[Check]
    quote: Optional[ParsedQuote] = None
    snp_report: Optional[ParsedSnpReport] = None
    tee_type: str = "tdx"
    pinned_cert_pem: Optional[str] = None
    pinned_cert_pubkey_sha256: Optional[str] = None
    tdx_status: Optional[str] = None
    advisory_ids: list[str] = field(default_factory=list)
    gpu_placement_binding: Optional[dict] = None
    # The Google-signed GCE instance identity, set only after it was compared with the
    # customer's expected_gcp_identity on the GCP SEV-SNP vTPM step.
    gcp_instance_identity: Optional[dict] = None
    # The verified instance identity token (``ModelAIdentity.summary()``: server, project
    # number, zone, instance, enrollment generation, key id; unassured), set only when the token
    # verified under the manifest's anchored key ids and names this attested TLS key.
    model_a_identity: Optional[dict] = None
    # Google's provenance of a GCP TDX instance (``gcp_tdx_provenance.Provenance.summary()``:
    # project number, zone, instance id, PPID, registry zone and entry), set only when the
    # ``gcp_identity`` row passed: MR_OWNER is the named instance's PZID and its host is a
    # registered Google host in that zone's region.
    gcp_tdx_provenance: Optional[dict] = None

    def check(self, name: str) -> Optional[Check]:
        return next((c for c in self.checks if c.name == name), None)


def _public_quote_slot(nonce: str) -> str:
    """report_data[0:32] every network-reachable quote route binds: sha256(tag || nonce)."""
    from chutes_attest.report_data_tags import report_data_nonce

    return report_data_nonce("public-quote", nonce)


def _nonce_freshness(evidence: str, observed: str, nonce: str) -> Check:
    """Tagged-slot freshness; a raw-nonce slot is reported as an outdated image, not a replay."""
    if observed == _public_quote_slot(nonce):
        return Check(
            "nonce_freshness",
            True,
            f"{evidence} is bound to our fresh nonce (tagged public-quote slot)",
        )
    if observed == nonce:
        return Check(
            "nonce_freshness",
            False,
            "instance quoted the RAW nonce: its image does not use the tagged public-quote "
            "slot, the only one chutes-attest verifies -- rebuild/upgrade the image",
        )
    return Check("nonce_freshness", False, "slot mismatch (possible replay)")


def _pubkey_sha256_from_der(cert_der: bytes) -> str:
    """sha256 of the certificate's public key in DER SubjectPublicKeyInfo form, the value the
    guest binds into REPORTDATA:
        openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
    """
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


def _fetch_leaf_cert_der(host: str, port: int, timeout: float) -> bytes:
    """Open a TLS connection and return the server's leaf certificate (DER).

    The instance presents a self-signed, ephemeral certificate generated inside the TEE, so CA
    and hostname validation are off here: trust comes from binding the certificate's public-key
    hash to the verified quote (step 4), not from a CA.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError(f"{host}:{port} presented no TLS certificate")
    return der


_SINGLE_CERTIFICATE_PEM = re.compile(
    rb"\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*"
)


def single_certificate(cert_pem) -> x509.Certificate:
    """The certificate of a PEM that holds exactly one: a single ``CERTIFICATE`` block with
    nothing but whitespace around it. ``ValueError`` for anything else.

    ``x509.load_pem_x509_certificate`` (so ``statement.cert_identity``) reads the first block and
    ignores whatever follows, while ``ssl`` loads every block of a ``cadata`` string as a trust
    anchor: a PEM that is checked and then pinned must hold only the certificate that was checked.
    """
    if isinstance(cert_pem, str):
        data = cert_pem.encode("ascii")
    elif isinstance(cert_pem, (bytes, bytearray)):
        data = bytes(cert_pem)
    else:
        raise ValueError("a PEM certificate is required")
    if not _SINGLE_CERTIFICATE_PEM.fullmatch(data):
        raise ValueError(
            "expected exactly one PEM certificate, with no other block or data"
        )
    return x509.load_pem_x509_certificate(data)


def pinned_ssl_context(cert_pem: str) -> ssl.SSLContext:
    """An SSL context that trusts only the given leaf certificate (self-signed or CA-signed).

    Pinning the leaf as the sole trust anchor means the quote-fetch connection must present the
    same certificate that was measured, so nothing can swap it between capture and fetch.
    Hostname checking stays off (the SANs are the instance's internal names and addresses).

    ``cert_pem`` must be exactly one certificate (``single_certificate``; ``ValueError``
    otherwise), and only its re-encoding is loaded: a second certificate in the string would be a
    second trust anchor that no check of the first one covers.

    PARTIAL_CHAIN lets OpenSSL accept the pinned leaf as a trust anchor even when it is itself
    CA-signed: the in-TD attestation certificate is signed by the Chutes attestation CA so it can
    also serve as the validator's mTLS client certificate, and without this flag OpenSSL would
    reject it ("unable to get local issuer certificate"). The quote's REPORTDATA binds
    sha256(leaf public key), so the leaf itself, not any issuer, is the trust anchor.

    ``keylog_filename`` is always None: ``create_default_context`` takes ``SSLKEYLOGFILE`` from
    the environment when Python does not run with ``-I``, and this channel carries the owner's
    image key and provisioning secrets, so its TLS secrets are never written to a key log.
    """
    pinned = single_certificate(cert_pem).public_bytes(serialization.Encoding.PEM)
    ctx = ssl.create_default_context(cadata=pinned.decode("ascii"))
    ctx.keylog_filename = None
    ctx.check_hostname = False
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


async def _fetch_evidence_b64(
    host: str, port: int, path: str, nonce: str, cert_pem: str, timeout: float
) -> str:
    url = f"https://{host}:{port}/{path}"
    async with httpx.AsyncClient(
        verify=pinned_ssl_context(cert_pem), timeout=timeout
    ) as client:
        resp = await client.get(url, params={"nonce": nonce})
        resp.raise_for_status()
        body = resp.json()
    if not isinstance(body, str):
        raise RuntimeError(
            f"unexpected /{path} response type {type(body).__name__}; expected base64 string"
        )
    return body


# The placement owner's token (``provision_token`` in the instance's connection details) is a
# compact JWS; it is presented only on the GPU owner-evidence request.
OWNER_TOKEN_MAX_BYTES = 8192
OWNER_TOKEN_LEEWAY_SECONDS = 60
_OWNER_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
OWNER_EVIDENCE_PATH = "gpu/owner-evidence"


def owner_evidence_headers(token: str) -> dict:
    """The only place the owner token is ever put on the wire."""
    return {"Authorization": "Bearer " + token}


def _unverified_exp(token: str) -> Optional[int]:
    payload = token.split(".")[1]
    try:
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (ValueError, TypeError):
        return None
    exp = claims.get("exp") if isinstance(claims, dict) else None
    return exp if type(exp) is int else None


def check_owner_token(token, *, now: Optional[float] = None) -> str:
    """Refuse a malformed or client-clock-expired owner token before any connection.

    The grammar is a full match (never ``^...$``, whose ``$`` admits a trailing newline); the
    expiry check reads the unverified ``exp`` leniently (an undecodable payload is left to the
    TD, the only authority). No error text ever contains the token.
    """
    if (
        not isinstance(token, str)
        or len(token) > OWNER_TOKEN_MAX_BYTES
        or not _OWNER_TOKEN_RE.fullmatch(token)
    ):
        raise ValueError(
            "the owner token is not a compact JWS of at most "
            f"{OWNER_TOKEN_MAX_BYTES} bytes"
        )
    exp = _unverified_exp(token)
    if exp is not None and exp + OWNER_TOKEN_LEEWAY_SECONDS <= (
        time.time() if now is None else now
    ):
        raise ValueError("the owner token has expired; request a fresh connection")
    return token


def _owner_token_rule(manifest, owner_token) -> Optional[str]:
    """Before any connection: a GPU manifest needs the owner token; nothing else carries it."""
    gpu = manifest is not None and manifest.gpu is not None
    if owner_token is None:
        if gpu:
            raise ValueError(
                "GPU owner verification requires the placement owner's token (the "
                "provision_token field of the instance's connection details)"
            )
        return None
    if not gpu:
        raise ValueError(
            "the owner token is used only by manifest verification of a GPU manifest"
        )
    return check_owner_token(owner_token)


async def _fetch_evidence_json(
    host: str,
    port: int,
    path: str,
    nonce: str,
    cert_pem: str,
    timeout: float,
    *,
    bearer: Optional[str] = None,
) -> dict:
    if bearer is not None and path != OWNER_EVIDENCE_PATH:
        raise ValueError(
            "the owner token is presented only on the owner-evidence request"
        )
    url = f"https://{host}:{port}/{path}"
    headers = owner_evidence_headers(bearer) if bearer is not None else None
    async with httpx.AsyncClient(
        verify=pinned_ssl_context(cert_pem),
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        limit = 4 * 1024 * 1024 if path == OWNER_EVIDENCE_PATH else 32 * 1024 * 1024
        async with client.stream(
            "GET", url, params={"nonce": nonce}, headers=headers
        ) as resp:
            resp.raise_for_status()
            raw = bytearray()
            async for chunk in resp.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > limit:
                    raise RuntimeError(
                        "attestation evidence response exceeds its limit"
                    )
            body = json.loads(raw)
    if not isinstance(body, dict):
        raise RuntimeError(
            f"unexpected /{path} response type {type(body).__name__}; expected JSON object"
        )
    return body


async def _fetch_quote_b64(
    host: str, port: int, nonce: str, cert_pem: str, timeout: float
) -> str:
    return await _fetch_evidence_b64(host, port, "tdx/quote", nonce, cert_pem, timeout)


def _td10_report(verified_json: dict) -> dict:
    report = verified_json.get("report") or {}
    return report.get("TD10") or report.get("td10") or {}


def _is_debug(td_attributes: str) -> bool:
    """DEBUG bit (0) set, or missing/unparseable (fail closed): the tdx_policy rule."""
    from chutes_attest.tdx_policy import debug_enabled

    return debug_enabled(td_attributes)


_TD_IDENTITY_DCAP_FIELDS = (
    "xfam",
    "mr_config_id",
    "mr_owner",
    "mr_owner_config",
    "mr_seam",
)
_ZERO_MR = "0" * 96


def dcap_identity_match(td10: dict, parsed) -> bool:
    """The TD identity fields dcap-qvl authenticated (its TD10 names) equal the parsed bytes,
    whenever the verdict carries them.

    ``td10`` is the TD report of a dcap-qvl verdict (``TdxVerdict.td10``) and ``parsed`` the
    ``ParsedQuote`` of the same bytes. A caller that composes ``verify_tdx_quote_bytes`` with its
    own measurement policy runs this and ``dcap_measurements_match`` before it trusts the parsed
    quote."""
    for name in _TD_IDENTITY_DCAP_FIELDS:
        dcap_value = td10.get(name)
        if dcap_value is None:
            continue
        if (
            not isinstance(dcap_value, str)
            or dcap_value.upper() != str(getattr(parsed, name, "")).upper()
        ):
            return False
    return True


def td_identity_check(parsed, expected) -> Check:
    """TD identity policy: every pinned `td_identity` key equals the quote; an MR* register the pin
    does not name (all three without a pin) must be all-zero; XFAM without a pin is recorded.
    """
    pinned = expected.td_identity.pinned() if expected.td_identity is not None else {}
    actual = parsed.td_identity
    problems = [
        f"{name} differs from the pin" if name in pinned else f"{name} is non-zero"
        for name in ("mr_config_id", "mr_owner", "mr_owner_config")
        if actual[name].upper() != pinned.get(name, _ZERO_MR)
    ]
    if "xfam" in pinned and actual["xfam"].upper() != pinned["xfam"]:
        problems.insert(0, "xfam differs from the pin")
    if problems:
        return Check("td_identity", False, detail="; ".join(problems))
    return Check(
        "td_identity",
        True,
        detail=(f"pinned {', '.join(sorted(pinned))} match; " if pinned else "no pin: ")
        + f"MR* as required, XFAM={actual['xfam'] or 'unknown'} recorded",
    )


def gcp_td_identity_check(parsed, expected, identity) -> Check:
    """The ``td_identity`` row under a ``provider: gcp`` TDX manifest that names
    ``gcp_tdx.identity_key_ids``. The GCP TDX rule replaces the all-zero default: every pinned
    key equals the quote, MRCONFIGID and MROWNERCONFIG are all-zero and MROWNER is non-zero and
    equal to the MROWNER the verified instance identity token binds. ``identity`` is that verified
    token (``model_a_identity.ModelAIdentity``) or None when it did not verify (FAIL: nothing
    binds a non-zero MROWNER). Every other manifest keeps ``td_identity_check``."""
    from chutes_attest.model_a_identity import gcp_tdx_owner_problems

    if identity is None:
        return Check(
            "td_identity",
            False,
            detail="GCP TDX rule: no verified instance identity token binds this TD's MROWNER",
        )
    pinned = expected.td_identity.pinned() if expected.td_identity is not None else {}
    problems = gcp_tdx_owner_problems(parsed.td_identity, identity.td_mr_owner, pinned)
    if problems:
        return Check(
            "td_identity", False, detail="GCP TDX rule: " + "; ".join(problems)
        )
    return Check(
        "td_identity",
        True,
        detail=(f"pinned {', '.join(sorted(pinned))} match; " if pinned else "")
        + "GCP TDX rule: MRCONFIGID and MROWNERCONFIG zero, MROWNER "
        + f"{identity.td_mr_owner[:16]}... equals the validator-signed binding, "
        + f"XFAM={parsed.td_identity['xfam'] or 'unknown'} recorded",
    )


async def _gcp_tdx_provenance_check(quote_bytes, verdict, identity, result) -> Check:
    """The ``gcp_identity`` row of a GCP TDX manifest naming identity key ids: Google's provenance
    (``gcp_tdx_provenance.verify``) of the instance the verified instance identity token names,
    read from the quote dcap-qvl verified in this run (never a second quote): MR_OWNER = SHA-384 of
    its PZID and the PCK leaf's PPID a Google host in its region. FAIL when the quote did not
    verify or no verified token names an instance; ``ProvenanceUnavailable`` propagates (no
    verdict).
    """
    from chutes_attest import gcp_tdx_provenance

    if verdict is None:
        return Check(
            "gcp_identity",
            False,
            "Google's provenance not checked: the quote did not verify under the pinned Intel "
            "root, so its PPID and MR_OWNER are not used",
        )
    if identity is None:
        return Check(
            "gcp_identity",
            False,
            "Google's provenance not checked: no verified instance identity token names the "
            "instance",
        )
    try:
        named = gcp_tdx_provenance.instance(
            identity.project_number, identity.zone, identity.instance_id
        )
        provenance = await gcp_tdx_provenance.verify(
            quote_bytes, named, now=gcp_tdx_provenance.utc(None)
        )
    except gcp_tdx_provenance.ProvenanceRefused as exc:
        return Check("gcp_identity", False, str(exc))
    result.gcp_tdx_provenance = provenance.summary()
    return Check("gcp_identity", True, provenance.detail())


def _model_a_identity_check(token, key_ids, pinned_pubkey_sha256):
    """``(row, verified identity or None)``. The token must verify under the manifest's
    anchored launch key ids (``model_a_identity.verify_token``) and name this attested TLS key, the
    one the quote's report_data binds (the `channel_binding` row checks that binding).
    """
    from chutes_attest.model_a_identity import ModelAIdentityError, verify_token

    try:
        identity = verify_token(token, key_ids)
    except ModelAIdentityError as exc:
        return (
            Check(
                "model_a_identity",
                False,
                f"validator-signed instance identity token refused ({exc.code}): {exc}",
            ),
            None,
        )
    if identity.attested_spki_sha256 != pinned_pubkey_sha256.lower():
        return (
            Check(
                "model_a_identity",
                False,
                "the instance identity token names another TD key than this attested TLS key",
            ),
            None,
        )
    return (
        Check(
            "model_a_identity",
            True,
            "validator-signed instance identity token (names the instance; Google's provenance is "
            "the gcp_identity row): server "
            f"{identity.server_id}, project {identity.project_number}, zone {identity.zone}, "
            f"instance {identity.instance_id}, enrollment generation "
            f"{identity.enrollment_generation}, launch key {identity.key_id[:16]}...; bound to "
            "this attested TLS key",
        ),
        identity,
    )


def dcap_measurements_match(td10: dict, parsed_meas: dict[str, str]) -> bool:
    """Require every DCAP-authenticated TDX measurement to match the raw quote.

    ``parsed_meas`` is ``{"mrtd": ..., "rtmr0": ..., ..., "rtmr3": ...}`` from the parsed quote;
    every one must be present in ``td10`` and equal (case-insensitive hex)."""
    for parsed_name, dcap_name in _TDX_MEASUREMENT_FIELDS.items():
        dcap_value = td10.get(dcap_name)
        parsed_value = parsed_meas.get(parsed_name)
        if not isinstance(dcap_value, str) or not dcap_value:
            return False
        if not isinstance(parsed_value, str) or not parsed_value:
            return False
        if dcap_value.upper() != parsed_value.upper():
            return False
    return True


async def verify_instance(
    host: str,
    port: int = 8443,
    manifest: Optional[MeasurementManifest] = None,
    nonce: Optional[str] = None,
    allow_advisories: bool = False,
    timeout: float = 30.0,
    tee_type: Optional[str] = None,
    crl_outage_grace_seconds: int = 0,
    accepted_advisory_ids: Iterable[str] = (),
    tdx_collateral_source: Optional[str] = None,
    expected_gcp_identity: Optional[Mapping] = None,
    require_gpu: bool = False,
    *,
    owner_token: Optional[str] = None,
    model_a_identity: Optional[str] = None,
) -> VerificationResult:
    """Verify a confidential instance end to end. See the module docstring for the trust model.

    ``manifest`` pins the expected measurements; without it the hardware and binding are still
    checked but the image cannot be, so the result does not pass. ``nonce`` is a 64-hex-char
    (32-byte) value; a fresh one is generated when omitted. ``allow_advisories`` admits exactly
    Intel's three "Needed" TCB statuses (SWHardeningNeeded, ConfigurationNeeded,
    ConfigurationAndSWHardeningNeeded; TDX only); a non-empty advisory list also needs every id
    in ``accepted_advisory_ids``. ``tdx_collateral_source`` is intel-pcs (default), phala-pccs or
    an https:// PCCS (else TDX_COLLATERAL_SOURCE). Stale collateral, another dcap-qvl version or
    an unreachable collateral service raise ``tdx_verify.VerifierUnavailable`` (no verdict), and
    so does an NVIDIA verification that could not complete (the CLI's canonical exit 2, another
    verifier build, a result that contradicts the request). ``tee_type`` ("tdx" or "sev-snp")
    selects the verifier; when omitted it is taken from the manifest, else "tdx".

    ``expected_gcp_identity`` ({expected_project_id, expected_zone, expected_instance_id[,
    expected_project_number, expected_instance_name]}) is required exactly when the manifest's
    SEV-SNP path runs the GCE vTPM step (every GCP SNP manifest pins vTPM PCRs) and refused
    otherwise; GCP TDX has no such identity to compare. Both are input errors raised before any
    connection.

    ``require_gpu`` demands native NVIDIA verification: a manifest without a ``gpu`` block then
    FAILs ``nvidia_evidence``; otherwise such a manifest yields an explicit SKIPPED
    ``nvidia_evidence`` row. ``owner_token``
    (required for, and accepted only with, a manifest carrying a ``gpu`` block) is presented once,
    as ``Authorization: Bearer``, on the owner-evidence request, and only after every earlier
    check of the run passed; it is never stored on the result or rendered in a check.

    ``model_a_identity`` is the instance identity token the validator signs for a GCP TDX instance
    (``model_a_identity`` in its connection details): required for, and accepted only with, a
    ``provider: gcp`` TDX manifest that names ``gcp_tdx.identity_key_ids`` (both are input errors
    raised before any connection). It must verify under those key ids and name the attested TLS key
    (the ``model_a_identity`` row), and the ``td_identity`` row then applies the GCP TDX rule
    against the MROWNER it binds instead of the all-zero default. The ``gcp_identity`` row requires
    Google's provenance of the named instance (``gcp_tdx_provenance``: MR_OWNER = SHA-384 of its
    PZID, the quote's host a Google host in its region); Google's host registry not answering
    raises ``gcp_tdx_provenance.ProvenanceUnavailable`` (a ``VerifierUnavailable``: no verdict,
    retry). That row is decided after every other row: when any other row failed, the registry is
    not asked and the row fails ("not checked"), so a registry outage never turns a decided FAIL
    into a retry.
    """
    if nonce is None:
        nonce = secrets.token_hex(32)
    nonce = nonce.strip().lower()
    if len(nonce) != _NONCE_HEX_LEN or not _HEX_RE.match(nonce):
        raise ValueError(
            f"nonce must be {_NONCE_HEX_LEN} hex chars (32 bytes); got {len(nonce)} chars"
        )
    # An invalid collateral source (explicit or TDX_COLLATERAL_SOURCE) is an input error before
    # any connection.
    from chutes_attest.tdx_verify import resolve_collateral_source

    tdx_collateral_source = resolve_collateral_source(tdx_collateral_source)

    effective_tee_type = (
        (tee_type or (manifest.tee_type if manifest else "tdx")).strip().lower()
    )
    gcp_identity, gcp_tdx = _gcp_identity_rule(
        manifest, effective_tee_type, expected_gcp_identity
    )
    identity_key_ids = _model_a_identity_rule(
        manifest, effective_tee_type, model_a_identity
    )
    # The GPU policy row is decided before the TEE dispatch so that every path carries exactly
    # one `nvidia_evidence` row: the policy row of a manifest without a `gpu` block, or the
    # native GPU owner verification of a bare-metal TDX or SEV-SNP manifest with one.
    gpu_policy = _gpu_policy_check(manifest, require_gpu)
    owner_token = _owner_token_rule(manifest, owner_token)
    if effective_tee_type in _SNP_TEE_TYPES:
        # The owner token exists only for a GPU manifest (``_owner_token_rule``).
        owner_kwargs = {} if owner_token is None else {"owner_token": owner_token}
        snp_result = await _verify_snp_instance(
            host,
            port,
            manifest,
            nonce,
            timeout,
            crl_outage_grace_seconds,
            gcp_identity=gcp_identity,
            **owner_kwargs,
        )
        if gpu_policy is not None:
            snp_result.checks.append(gpu_policy)
            snp_result.passed = snp_result.passed and gpu_policy.passed
        return snp_result

    # dcap-qvl is imported lazily (inside tdx_verify) so the package imports before the compiled
    # library is installed.
    from chutes_attest.tdx_verify import TdxQuoteRejected, verify_tdx_quote_bytes

    checks: list[Check] = []

    cert_der = _fetch_leaf_cert_der(host, port, timeout)
    cert = x509.load_der_x509_certificate(cert_der)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    pinned_pubkey_sha256 = _pubkey_sha256_from_der(cert_der)

    quote_b64 = await _fetch_quote_b64(host, port, nonce, cert_pem, timeout)
    quote_bytes = base64.b64decode(quote_b64)
    parsed = parse_quote(quote_bytes)

    result = VerificationResult(
        passed=False,
        checks=checks,
        quote=parsed,
        pinned_cert_pem=cert_pem,
        pinned_cert_pubkey_sha256=pinned_pubkey_sha256,
    )

    # 3. Intel signature chain and the TDX policy (tdx_verify: dcap-qvl 0.5.3 against the
    # pinned Intel SGX Root CA, never the library's built-in root, then the tdx_policy verdict).
    # The collateral must be fresh and signed under that same root.
    try:
        verdict = await verify_tdx_quote_bytes(
            quote_bytes,
            allow_advisories=allow_advisories,
            accepted_advisory_ids=accepted_advisory_ids,
            collateral_source=tdx_collateral_source,
        )
    except TdxQuoteRejected as exc:
        verdict = None
        checks.append(Check("intel_signature", False, str(exc)))
    if verdict is not None:
        td10 = verdict.td10
        result.tdx_status = verdict.status
        result.advisory_ids = verdict.advisory_ids
        checks.append(
            Check(
                "intel_signature",
                True,
                "quote verified against the pinned Intel SGX Root CA; TCB status="
                + verdict.status
                + (
                    " (resolved by the module-identity fallback)"
                    if verdict.fallback
                    else ""
                ),
            )
        )
        checks.extend(
            Check(policy.name, policy.passed, policy.detail)
            for policy in verdict.checks
        )
    else:
        td10 = {}

    # 6. The dcap-verified measurements must equal those parsed from the raw quote.
    parsed_meas = {"mrtd": parsed.mrtd, **parsed.rtmrs}
    consistent = dcap_measurements_match(td10, parsed_meas) and dcap_identity_match(
        td10, parsed
    )
    checks.append(
        Check(
            "quote_consistency",
            consistent,
            "dcap-verified measurements match the locally parsed quote",
        )
    )

    # 4. Freshness and channel binding
    # (REPORTDATA = sha256(public-quote tag || nonce) || sha256(pinned cert pubkey)).
    checks.append(_nonce_freshness("quote", parsed.nonce, nonce))
    checks.append(
        Check(
            "channel_binding",
            parsed.cert_hash == pinned_pubkey_sha256.lower(),
            (
                "quote is bound to the pinned TLS key"
                if parsed.cert_hash == pinned_pubkey_sha256.lower()
                else "cert hash mismatch (possible MITM/relay)"
            ),
        )
    )

    # The instance identity token (only for a GCP TDX manifest naming key ids).
    model_a_row = verified_identity = None
    if identity_key_ids is not None:
        model_a_row, verified_identity = _model_a_identity_check(
            model_a_identity, identity_key_ids, pinned_pubkey_sha256
        )
        if verified_identity is not None:
            result.model_a_identity = verified_identity.summary()

    # 5. Image identity (MRTD/RTMR0-3 against the manifest).
    if manifest is not None and manifest.measurements is not None:
        expected = manifest.measurements.as_upper()
        for field_name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"):
            actual = parsed_meas[field_name]
            variant = None
            if field_name == "rtmr0":
                # GCP TDX: the manifest's RTMR0 or one of its exact ACPI-variant values.
                variant = manifest.measurements.rtmr0_match(actual)
                ok = variant is not None
            else:
                ok = actual == expected[field_name]
            checks.append(
                Check(
                    field_name,
                    ok,
                    (
                        (
                            "matches manifest"
                            if not variant
                            else f"matches the manifest's ACPI host variant {variant}"
                        )
                        if ok
                        else f"expected {expected[field_name][:16]}..., got {actual[:16]}..."
                    ),
                )
            )
        # TD identity: pinned keys equal, MR* zero by default; under a GCP TDX manifest naming
        # identity key ids, the GCP TDX rule.
        if identity_key_ids is not None:
            checks.append(
                gcp_td_identity_check(parsed, manifest.measurements, verified_identity)
            )
        else:
            checks.append(td_identity_check(parsed, manifest.measurements))
    else:
        checks.append(
            Check(
                "measurements",
                False,
                "no manifest provided -- hardware + binding verified, but image identity is UNVERIFIED",
            )
        )

    if model_a_row is not None:
        checks.append(model_a_row)
    provenance_at = None
    if gcp_tdx and identity_key_ids is not None:
        # Placeholder for the gcp_identity row; it is decided after every other row (below).
        provenance_at = len(checks)
    elif gcp_tdx:
        checks.append(
            Check(
                "gcp_identity",
                True,
                detail="no instance named: a GCP TDX manifest without gcp_tdx.identity_key_ids "
                "names no GCE instance, so Google's provenance is not checked (the TDX quote "
                "proves Intel TDX and the image measurements only)",
                skipped=True,
            )
        )

    # Exactly one `nvidia_evidence` row: the policy row above, or the native GPU verification.
    if gpu_policy is not None:
        checks.append(gpu_policy)
    if manifest is not None and manifest.gpu is not None:
        await _verify_owner_gpu(
            host,
            port,
            manifest,
            nonce,
            cert_pem,
            pinned_pubkey_sha256,
            timeout,
            owner_token,
            result,
        )
    if provenance_at is not None:
        # Google vouches for the instance the verified token names, or the row fails. Google's
        # registry not answering raises ProvenanceUnavailable (no verdict). Every other row
        # decides first: after any failure the registry is not asked, so its outage never turns
        # a decided FAIL into a retry.
        from chutes_attest import gcp_tdx_provenance

        failed = [c.name for c in checks if not c.passed]
        if failed:
            row = Check("gcp_identity", False, gcp_tdx_provenance.not_checked(failed))
        else:
            row = await _gcp_tdx_provenance_check(
                quote_bytes, verdict, verified_identity, result
            )
        checks.insert(provenance_at, row)
    result.passed = all(c.passed for c in checks)
    return result


async def _fetch_owner_document(host, port, nonce, cert_pem, timeout, owner_token):
    """The token-bearing request. Returns ``(document, None)`` or ``(None, fixed detail)``: its
    errors are rendered by status code or exception class only, never ``str(exc)``, because
    such messages can carry request data (an illegal header value is echoed by h11)."""
    try:
        document = await _fetch_evidence_json(
            host,
            port,
            OWNER_EVIDENCE_PATH,
            nonce,
            cert_pem,
            timeout,
            bearer=owner_token,
        )
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status == 401:
            return None, (
                "the TD refused the owner token (HTTP 401): wrong, expired or superseded "
                "placement token; request a fresh connection"
            )
        return None, f"GPU owner evidence request failed: HTTP {status}"
    except Exception as exc:  # noqa: BLE001 - never str(exc) on this request
        return None, f"GPU owner evidence request failed ({type(exc).__name__})"
    return document, None


async def _verify_owner_gpu(
    host,
    port,
    manifest,
    nonce,
    cert_pem,
    pinned_pubkey_sha256,
    timeout,
    owner_token,
    result,
) -> None:
    """The native GPU owner verification of a bare-metal manifest with a `gpu` block (the one
    GPU tail of the TDX and the SEV-SNP path)."""
    from chutes_attest.gpu_verify import validate_owner_document, verify_nvidia
    from chutes_attest.tdx_verify import VerifierUnavailable

    checks = result.checks
    if not all(check.passed for check in checks):
        # The owner token is an owner capability: never hand it to a TD whose quote, channel
        # binding or measurements did not verify in this run.
        checks.append(
            Check(
                "nvidia_evidence",
                False,
                "GPU owner evidence not requested: the checks above failed; the owner token "
                "is never presented to an unverified TD",
            )
        )
        return
    # The same independently pinned TLS key serves the measured collector; NVIDIA separately
    # authenticates every fresh device evidence item.
    document, failure = await _fetch_owner_document(
        host, port, nonce, cert_pem, timeout, owner_token
    )
    if failure is not None:
        checks.append(Check("nvidia_evidence", False, failure))
        return
    try:
        result.gpu_placement_binding = validate_owner_document(
            document, manifest.gpu, nonce, pinned_pubkey_sha256
        )
        # The TD's switch list selects the CLI's multi-GPU mode; verify_nvidia
        # applies its own bound and returns the attested mode.
        attested_mode = await verify_nvidia(
            document["evidence"],
            document["gpu_nonce"],
            timeout,
            nvswitch_evidence=document["nvswitch_evidence"],
        )
        checks.append(
            Check(
                "nvidia_evidence",
                True,
                "fresh NVIDIA verdict covers the exact native GPU profile, device count and "
                f"TLS-bound placement; attested multi-GPU mode: {attested_mode}",
            )
        )
    except VerifierUnavailable:
        # No verdict (the CLI's canonical exit 2, another verifier build, a result that
        # contradicts the request): exit 2, "could not complete", never a decided NVIDIA FAIL.
        raise
    except (
        OSError,
        ValueError,
        RuntimeError,
        TimeoutError,
        httpx.HTTPError,
    ) as exc:
        checks.append(Check("nvidia_evidence", False, str(exc)))


def _gpu_policy_check(manifest, require_gpu: bool) -> Optional[Check]:
    """The `nvidia_evidence` row for a manifest without a `gpu` block (None when it has one:
    the TEE's path then fetches and verifies the native GPU owner evidence)."""
    if manifest is not None and manifest.gpu is not None:
        return None
    if require_gpu:
        return Check(
            "nvidia_evidence",
            False,
            detail="GPU verification required but the manifest carries no gpu block (native "
            "GPU owner verification needs a bare-metal manifest with one)",
        )
    return Check(
        "nvidia_evidence",
        True,
        detail="manifest declares no GPU policy; NVIDIA evidence not requested",
        skipped=True,
    )


def _gcp_identity_rule(manifest, tee_type: str, expected_gcp_identity):
    """Decide, before any connection, what the GCE identity rule is for this manifest.

    Returns ``(validated identity or None, gcp_tdx)``. A GCP SEV-SNP manifest (whose path runs the
    vTPM step) requires the identity; a GCP TDX manifest refuses one (its instance is the one the
    verified instance identity token names, and Google's provenance checks that one); any other
    manifest refuses one too (nothing to compare it with).
    """
    from chutes_attest.intent import validate_gcp_identity

    snp = manifest.snp if manifest is not None else None
    runs_vtpm = tee_type in _SNP_TEE_TYPES and snp is not None and bool(snp.vtpm_pcrs)
    gcp_tdx = (
        tee_type not in _SNP_TEE_TYPES
        and manifest is not None
        and manifest.provider.strip().lower() == "gcp"
    )
    if runs_vtpm:
        if expected_gcp_identity is None:
            raise ValueError(
                "GCP SEV-SNP verification requires expected_gcp_identity (project id, zone, "
                "numeric instance id)"
            )
        return validate_gcp_identity(expected_gcp_identity), False
    if expected_gcp_identity is not None:
        if gcp_tdx:
            raise ValueError(
                "expected_gcp_identity applies only to a GCP SEV-SNP manifest: on GCP TDX the "
                "instance is the one the verified instance identity token names, and Google's "
                "provenance checks it"
            )
        raise ValueError(
            "expected_gcp_identity applies only to a GCP SEV-SNP manifest (its vTPM step); "
            "this manifest has nothing to compare it with"
        )
    return None, gcp_tdx


def _model_a_identity_rule(manifest, tee_type: str, token) -> Optional[tuple]:
    """Decide, before any connection, whether the GCP TDX rule applies. Selected from the
    signed manifest, never from the guest: a ``provider: gcp`` TDX manifest that names
    ``gcp_tdx.identity_key_ids`` requires the instance identity token and anchors
    its launch key ids (returned); every other manifest refuses a token and keeps the all-zero
    default (None). Both refusals are input errors."""
    key_ids = None
    named = getattr(manifest, "gcp_tdx", None) if manifest is not None else None
    if (
        named is not None
        and tee_type not in _SNP_TEE_TYPES
        and manifest.provider.strip().lower() == "gcp"
    ):
        key_ids = tuple(named.identity_key_ids)
    if key_ids is not None and token is None:
        raise ValueError(
            "this GCP TDX manifest names gcp_tdx.identity_key_ids: verification requires the "
            "validator-signed instance identity token (model_a_identity)"
        )
    if key_ids is None and token is not None:
        raise ValueError(
            "the instance identity token applies only to a provider 'gcp' TDX manifest that "
            "names gcp_tdx.identity_key_ids"
        )
    if token is not None and not isinstance(token, str):
        raise ValueError("the instance identity token must be a string (a compact JWS)")
    return key_ids


async def _verify_gcp_vtpm(
    host,
    port,
    nonce,
    pinned_pubkey_sha256,
    cert_pem,
    manifest,
    checks,
    timeout,
    identity=None,
) -> Optional[dict]:
    """Fetch and verify the GCE vTPM quote (GCP SNP image identity) and compare it with the
    manifest's PCRs.

    The AK-signed, Google-rooted vTPM quote is fetched over the pinned channel and verified by
    gcp_vtpm: the AK chains to the pinned Google EK/AK CA Root, the signature verifies, extraData
    == sha256(public-quote slot || pinned cert pubkey hash) with the slot sha256(public-quote tag
    || nonce), and pcrDigest == sha256(PCRs). The channel binding stops a victim image's vTPM
    quote from being relayed behind a different TLS identity for the same nonce. The verified
    PCRs must then equal the manifest's vtpm_pcrs. With ``identity`` (the customer's expected
    GCE instance) the Google-signed AK must name exactly that project, zone and instance; the
    verified identity is returned (None when not compared or not verified).
    """
    import base64

    from chutes_attest.gcp_vtpm import verify_vtpm_quote

    try:
        body = await _fetch_evidence_json(
            host, port, "vtpm/quote", nonce, cert_pem, timeout
        )
        ak = base64.b64decode(body["ak_cert"])
        msg = base64.b64decode(body["quote_msg"])
        sig = base64.b64decode(body["quote_sig"])
        pcrs = {int(k): bytes.fromhex(v) for k, v in body["pcrs"].items()}
    except Exception as exc:  # noqa: BLE001
        checks.append(
            Check("vtpm_quote", False, f"could not fetch/parse GCE vTPM quote: {exc}")
        )
        return None

    # The quoter's qualifying data binds the same tagged slot the SNP report carries plus the
    # pinned TLS key: sha256(slot || sha256(SPKI)).
    expected_qualifying_data = hashlib.sha256(
        bytes.fromhex(_public_quote_slot(nonce)) + bytes.fromhex(pinned_pubkey_sha256)
    ).digest()
    res = await verify_vtpm_quote(
        ak,
        msg,
        sig,
        pcrs,
        expected_qualifying_data,
        expected_security_flags={
            int(tag): value
            for tag, value in (manifest.snp.vtpm_security_flags or {}).items()
        },
        **(identity or {}),
    )
    checks.append(
        Check(
            "vtpm_quote",
            res.is_valid,
            (
                "GCE vTPM quote verified (AK->Google root + signature + nonce)"
                if res.is_valid
                else "; ".join(res.errors)
            ),
        )
    )
    for name, status in res.revocation_status.items():
        checks.append(
            Check(
                f"{name}_revocation",
                status in {"good", "revocation_not_advertised"},
                (
                    "good"
                    if status == "good"
                    else "revocation_not_advertised (warning): revocation was not checked; "
                    "pinned SPKI, validity, key usage, and Google attestation-extension "
                    "constraints were enforced"
                ),
            )
        )
    if not res.is_valid:
        return None
    for idx, expected in manifest.snp.vtpm_pcrs.items():
        actual = res.pcrs.get(str(int(idx)))
        ok = actual is not None and actual.upper() == expected.upper()
        checks.append(
            Check(
                f"pcr{idx}",
                ok,
                (
                    "matches manifest"
                    if ok
                    else f"expected {expected[:16]}..., got {(actual or '')[:16]}..."
                ),
            )
        )
    return res.instance_identity if identity is not None else None


# Pin-identity rows the verifier reports itself; the platform-policy module's identical rows
# are not repeated (same fields, same verdict).
_SNP_PIN_IDENTITY_ROWS = frozenset(
    {"measurement", "not_debug", "policy", "vmpl", "id_key_digest"}
)


def _snp_report_fields(parsed: ParsedSnpReport):
    """The whole signed body as the policy module parses it (also for hand-built reports)."""
    from chutes_attest.snp_policy import extract_report_fields

    if parsed.fields is not None:
        return parsed.fields
    return extract_report_fields(
        bytes(parsed.signed_data) + b"\x00" * (1184 - len(parsed.signed_data))
    )


def snp_report_names_model(parsed: ParsedSnpReport, model: str) -> bool:
    """Whether the report's signed CPUID agrees with the pinned processor model.

    Checked before the AMD chain is verified, so a pin of another family never reads the report
    in that family's TCB layout to build a KDS VCEK request; the policy's ``processor_model``
    check repeats it on the verified report.
    """
    from chutes_attest.snp_policy import cpuid_matches_model

    fields = _snp_report_fields(parsed)
    return cpuid_matches_model(fields.cpuid_fam_id, fields.cpuid_mod_id, model)


def _snp_platform_baseline(snp):
    """Built-in floor for the pinned model merged with the manifest's baseline (stricter wins)."""
    from chutes_attest.snp_policy import SNP_PLATFORM_BASELINES

    code = SNP_PLATFORM_BASELINES.get(snp.processor_model)
    served = snp.served_platform_baseline()
    if code is not None and served is not None:
        return code.merged_with(served)
    return code if code is not None else served


def verify_snp_manifest_constraints(
    parsed: ParsedSnpReport,
    manifest: Optional[MeasurementManifest],
    *,
    verification=None,
) -> list[Check]:
    """Evaluate every manifest-bound SNP security field without network dependencies.

    The pin rows (measurement, policy, VMPL, ID-key) are followed by the platform policy of the
    SNP policy module (``snp_policy.evaluate_snp_policy``): the effective floor
    ``max(built-in baseline, manifest platform_baseline, pin min_tcb)`` on REPORTED, COMMITTED,
    CURRENT and LAUNCH TCB, the mitigation vectors, the PLATFORM_INFO masks, the report version,
    the VCEK signing key and the processor-model binding (``verification.matched_model`` and
    ``vcek_product_name`` are the authenticated facts snp_verify established).
    """
    from chutes_attest.snp_policy import (
        SNP_POLICY_MODULE_VERSION,
        SnpPinPolicy,
        evaluate_snp_policy,
        platform_tables_measured,
    )

    checks: list[Check] = []
    if manifest is None or manifest.snp is None:
        return [
            Check(
                "measurements",
                False,
                "no manifest provided -- hardware + binding verified, but image identity is "
                "UNVERIFIED",
            )
        ]

    snp = manifest.snp
    measurement_ok = parsed.measurement == snp.measurement_upper()
    checks.append(
        Check(
            "measurement",
            measurement_ok,
            (
                "matches manifest"
                if measurement_ok
                else f"expected {snp.measurement_upper()[:16]}..., got {parsed.measurement[:16]}..."
            ),
        )
    )
    policy_ok = parsed.policy == snp.policy
    checks.append(
        Check(
            "policy",
            policy_ok,
            f"policy=0x{parsed.policy:x}"
            + ("" if policy_ok else f" != expected 0x{snp.policy:x}"),
        )
    )
    vmpl_ok = parsed.vmpl == snp.expected_vmpl
    checks.append(
        Check(
            "vmpl",
            vmpl_ok,
            f"VMPL {parsed.vmpl}"
            + ("" if vmpl_ok else f" != expected {snp.expected_vmpl}"),
        )
    )
    if snp.id_key_digest is not None:
        id_key_ok = parsed.id_key_digest.upper() == snp.id_key_digest.upper()
        checks.append(
            Check(
                "id_key_digest",
                id_key_ok,
                (
                    "matches manifest"
                    if id_key_ok
                    else "SNP owner id-key digest does not match the manifest"
                ),
            )
        )
    if snp.policy_module_version is not None:
        version_ok = snp.policy_module_version == SNP_POLICY_MODULE_VERSION
        checks.append(
            Check(
                "policy_module_version",
                version_ok,
                f"manifest served under SNP policy module {snp.policy_module_version}; "
                f"this verifier applies {SNP_POLICY_MODULE_VERSION}",
            )
        )
    if snp.platform_tables_measured is not None:
        if snp.platform_tables_measured == platform_tables_measured(manifest.tee_type):
            checks.append(
                Check(
                    "platform_tables",
                    True,
                    detail="host ACPI/SMBIOS/fw_cfg tables are not covered by the SNP launch "
                    "measurement -- documented limitation, docs/claims-and-evidence.md",
                    skipped=True,
                )
            )
        else:
            checks.append(
                Check(
                    "platform_tables",
                    False,
                    "the manifest claims the SNP launch measurement covers the host platform "
                    "tables; it never does",
                )
            )
    fields = _snp_report_fields(parsed)
    try:
        pin = SnpPinPolicy.from_mapping(snp)
        baseline = _snp_platform_baseline(snp)
    except ValueError as exc:
        checks.append(Check("snp_policy", False, f"SNP pin is malformed: {exc}"))
        return checks
    for policy in evaluate_snp_policy(
        fields,
        pin,
        baseline,
        matched_model=getattr(verification, "matched_model", None),
        vcek_product_name=getattr(verification, "vcek_product_name", None),
    ):
        if policy.name in _SNP_PIN_IDENTITY_ROWS:
            continue
        checks.append(Check(policy.name, policy.passed, detail=policy.detail))
    return checks


async def _verify_snp_instance(
    host: str,
    port: int,
    manifest: Optional[MeasurementManifest],
    nonce: str,
    timeout: float,
    crl_outage_grace_seconds: int,
    gcp_identity: Optional[dict] = None,
    owner_token: Optional[str] = None,
) -> VerificationResult:
    """AMD SEV-SNP counterpart of verify_instance. Trust base: AMD (VCEK->ASK->ARK) and the
    manifest.

    1-2. Pin the instance's TLS leaf and GET /snp/report?nonce=... over that pinned channel.
    3.   Verify the report's VCEK->ASK->ARK chain and ECDSA-P384 signature.
    4.   REPORTDATA == sha256(public-quote tag || nonce) || sha256(pinned cert pubkey)
         (freshness and channel binding).
    5.   Measurement, policy and minimum TCB equal the SNP manifest (the expected image).
    """
    checks: list[Check] = []
    cert_der = _fetch_leaf_cert_der(host, port, timeout)
    cert = x509.load_der_x509_certificate(cert_der)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    pinned_pubkey_sha256 = _pubkey_sha256_from_der(cert_der)

    report_b64 = await _fetch_evidence_b64(
        host, port, "snp/report", nonce, cert_pem, timeout
    )
    parsed = parse_snp_report(base64.b64decode(report_b64))
    # On GCP the VCEK->ASK->ARK chain is provided inline (the report's GHCB table); fetch it over
    # the same pinned channel so no AMD KDS round-trip is needed. Empty on bare metal (KDS).
    cert_chain: Optional[bytes] = None
    try:
        chain_b64 = await _fetch_evidence_b64(
            host, port, "snp/cert-chain", nonce, cert_pem, timeout
        )
        if chain_b64:
            cert_chain = base64.b64decode(chain_b64)
    except (
        Exception
    ):  # noqa: BLE001 - no inline chain (bare metal): fetch from KDS
        cert_chain = None

    result = VerificationResult(
        passed=False,
        checks=checks,
        snp_report=parsed,
        tee_type="sev-snp",
        pinned_cert_pem=cert_pem,
        pinned_cert_pubkey_sha256=pinned_pubkey_sha256,
    )

    # 3. AMD signature chain (VCEK->ASK->ARK pinned to the manifest's processor model), report
    # ECDSA-P384 signature and TCB binding. The inline chain is used when present (GCP); else the
    # VCEK comes from AMD KDS for the model. Without a manifest there is no model to pin and no KDS
    # request: the hardware identity stays unverified. A model the report's signed CPUID does not
    # name is never tried either.
    model = manifest.snp.processor_model if (manifest and manifest.snp) else None
    cpuid_ok = model is not None and snp_report_names_model(parsed, model)
    if not cpuid_ok:
        snp_res = None
    else:
        snp_res = await verify_snp_report(
            parsed,
            model=model,
            timeout=timeout,
            cert_chain=cert_chain,
            crl_outage_grace_seconds=crl_outage_grace_seconds,
        )

    # 3b. GCP image identity: when the manifest pins vTPM PCRs, the SNP report alone cannot
    # identify the image (GCP measures only Google's firmware), so fetch and verify the GCE vTPM
    # quote over the same pinned channel, bound to the pinned TLS key, and require its PCRs to
    # match the manifest.
    if manifest is not None and manifest.snp is not None and manifest.snp.vtpm_pcrs:
        result.gcp_instance_identity = await _verify_gcp_vtpm(
            host,
            port,
            nonce,
            pinned_pubkey_sha256,
            cert_pem,
            manifest,
            checks,
            timeout,
            identity=gcp_identity,
        )
    if snp_res is None:
        checks.append(
            Check(
                "amd_signature",
                False,
                (
                    "processor model unknown without a manifest -- hardware identity UNVERIFIED"
                    if model is None
                    else f"report CPUID does not name the pinned processor model {model!r} "
                    "-- hardware identity UNVERIFIED"
                ),
            )
        )
    else:
        checks.append(
            Check(
                "amd_signature",
                snp_res.valid,
                (
                    "VCEK->ASK->ARK + report signature verified"
                    if snp_res.valid
                    else "; ".join(snp_res.errors)
                ),
            )
        )
    for name, status in (snp_res.revocation_status if snp_res else {}).items():
        checks.append(
            Check(
                f"{name}_revocation",
                status in {"good", "authenticated_outage_grace"},
                (
                    status
                    if status == "good"
                    else f"{status} (warning; bounded configured KDS outage grace)"
                ),
            )
        )
    checks.append(
        Check("not_debug", not parsed.debug_enabled, f"policy=0x{parsed.policy:x}")
    )

    # 4. Freshness and channel binding
    # (REPORTDATA = sha256(public-quote tag || nonce) || sha256(pinned cert pubkey)).
    checks.append(_nonce_freshness("report", parsed.nonce, nonce))
    checks.append(
        Check(
            "channel_binding",
            parsed.cert_hash == pinned_pubkey_sha256.lower(),
            (
                "report is bound to the pinned TLS key"
                if parsed.cert_hash == pinned_pubkey_sha256.lower()
                else "cert hash mismatch (possible MITM/relay)"
            ),
        )
    )

    # 5. Image identity (launch measurement + policy + VMPL + ID-key) and the SNP platform
    # policy (TCB floors, PLATFORM_INFO, mitigation vectors, signing key, model binding).
    checks.extend(
        verify_snp_manifest_constraints(parsed, manifest, verification=snp_res)
    )

    # 6. A bare-metal SEV-SNP GPU manifest runs the same native GPU owner step as TDX (the token
    # is presented only after every check above passed).
    if manifest is not None and manifest.gpu is not None:
        await _verify_owner_gpu(
            host,
            port,
            manifest,
            nonce,
            cert_pem,
            pinned_pubkey_sha256,
            timeout,
            owner_token,
            result,
        )

    result.passed = all(c.passed for c in checks)
    return result


async def verify_instance_v2(*args, **kwargs):
    """Receipt and intent verification; the manifest path is unchanged."""
    from chutes_attest.runtime_verifier import verify_instance_v2 as verify

    return await verify(*args, **kwargs)
