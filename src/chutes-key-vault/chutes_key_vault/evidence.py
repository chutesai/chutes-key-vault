"""The guest's evidence, verified by the service itself against the signed catalog's entries.

The service accepts no verdict from the validator; it runs chutes-attest's verifiers itself:

- **Intel TDX (GCP).** dcap-qvl 0.5.3 under the pinned Intel root with fresh collateral and
  chutes-attest's TDX policy (TCB, DEBUG off, attributes); the authenticated TD report equals the
  parsed one; MRTD and RTMR0-3 equal an admitted entry's (RTMR0: its value or an ACPI-variant
  alternative); the instance identity token the validator signs for a GCP TDX instance in Chutes'
  own project (``model_a_identity``; chutes-attest calls that deployment "Model A") verifies under
  that entry's anchored key ids and names the TD key the quote binds and the context's server;
  MRCONFIGID and MROWNERCONFIG are zero and MROWNER is the token's; Google's provenance (MR_OWNER =
  SHA-384 of the named instance's PZID, the PCK PPID a Google host in its region) holds; the
  instance's project is a site container project.
- **AMD SEV-SNP (GCP).** The VCEK chain to the pinned ARK, the report signature, the CRL, debug off
  and every manifest constraint of an admitted entry; a GCE vTPM quote over sha256(slot || SPKI)
  whose AK chains to Google's root and names the stated instance in a site container project, its
  security flags and PCRs the entry's.

Both bind ``report_data = slot || attested_spki_sha256`` with
``slot = report_data_nonce("luks", nonce, sha256(context))``.

An entry whose signed manifest carries ``firmware_floor`` is compared against a copy with the
Google-endorsed firmware values the guest's own MRTD/RTMR0 or MEASUREMENT select
(``firmware.effective_document``); when no entry admits the evidence and a floor refused it, the
floor's code is the answer (``firmware_denied``, ``firmware_below_floor``,
``firmware_vcpu_mismatch``, ``firmware_unendorsed``), otherwise ``measurement_not_listed``.

An entry whose signed manifest names runtime events (``runtime_events_policy``) requires the
guest's event log, ``runtime_events``: on TDX the entry's RTMR3 is the boot-time value, the other
registers are compared as pinned, and the quoted RTMR3 must be that value extended by the log; on
SEV-SNP the log must replay over zero to PCR15 of the verified vTPM quote. Either way the log's
rules and its open placement must hold for this release. When no entry admits the evidence and
the log refused it for an entry whose other measurements matched, the protocol's code is the
answer (``event_log_missing``, ``guest_ops_seen``, ``placement_mismatch``, ...).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import Optional

from chutes_key_vault import firmware as firmware_mod
from chutes_key_vault import container_firmware as cf
from chutes_key_vault import runtime_events_policy as events_mod
from chutes_key_vault.catalog import ReleaseEntry
from chutes_guest_common import runtime_events as rt


class EvidenceRefused(ValueError):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


class EvidenceUnavailable(RuntimeError):
    """A verifier dependency (Intel PCS, AMD KDS, Google's registry) gave no verdict."""


@dataclass(frozen=True)
class Admission:
    entry: str
    tee_type: str
    detail: str


EVIDENCE_KEYS = frozenset(
    {
        "quote",
        "tee_type",
        "snp_cert_chain",
        "vtpm_quote",
        "model_a_identity",
        "gcp_identity",
        "runtime_events",
    }
)
MAX_QUOTE_BYTES = 64 * 1024


def _b64(value, what: str, maximum: int = MAX_QUOTE_BYTES) -> bytes:
    if not isinstance(value, str) or len(value) > maximum * 2:
        raise EvidenceRefused("evidence_invalid", f"{what} is not base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceRefused("evidence_invalid", f"{what} is not base64") from exc
    if not raw or len(raw) > maximum:
        raise EvidenceRefused("evidence_invalid", f"{what} is empty or too large")
    return raw


@dataclass
class _Admitted:
    """The entries of one TEE type, each as ``(entry, effective manifest, how, records runtime
    events)``, what the floor said, and the first refusal of a runtime event log."""

    manifests: list
    floor_code: Optional[str] = None
    unavailable: Optional[str] = None
    events_refusal: Optional[rt.RuntimeEventsRefused] = None

    def refuse_events(self, refused: rt.RuntimeEventsRefused) -> None:
        if self.events_refusal is None:
            self.events_refusal = refused

    def refusal(self, default_detail: str):
        if self.unavailable is not None:
            return EvidenceUnavailable(self.unavailable)
        if self.events_refusal is not None:
            return EvidenceRefused(
                self.events_refusal.code,
                f"runtime events: {self.events_refusal.detail}",
            )
        if self.floor_code is not None:
            return EvidenceRefused(
                self.floor_code,
                f"the firmware floor refused the guest's firmware ({self.floor_code})",
            )
        return EvidenceRefused("measurement_not_listed", default_detail)


def _admitted(entries, tee_type, *, value, observed_rtmr0, firmware, now) -> _Admitted:
    from chutes_attest.manifest import MeasurementManifest

    result = _Admitted(manifests=[])
    codes = set()
    when = firmware_mod.utc(now)
    for entry in entries:
        document = entry.document
        if document.get("tee_type") != tee_type:
            continue
        try:
            records_events = events_mod.required(document)
        except ValueError:
            continue
        how = "literal"
        if cf.FLOOR_KEY in document:
            if firmware is None:
                continue
            try:
                effective = firmware_mod.effective_document(
                    document,
                    tee=tee_type,
                    value=value,
                    observed_rtmr0=observed_rtmr0,
                    index=firmware,
                    now=when,
                )
            except cf.ContainerFirmwareRefusal as exc:
                if exc.code in firmware_mod.FLOOR_CODES:
                    codes.add(exc.code)
                continue
            except firmware_mod.FirmwareUnavailable as exc:
                result.unavailable = f"Google firmware endorsements: {exc}"[:300]
                continue
            how = firmware_mod.describe(document, effective)
        else:
            effective = document
        try:
            result.manifests.append(
                (entry, MeasurementManifest.model_validate(effective), how, records_events)
            )
        except ValueError:
            continue
    result.floor_code = next((c for c in firmware_mod.FLOOR_CODES if c in codes), None)
    return result


def check_shape(evidence) -> None:
    if not isinstance(evidence, dict) or not set(evidence) <= EVIDENCE_KEYS:
        raise EvidenceRefused("evidence_invalid", "the evidence has unknown fields")
    if evidence.get("tee_type") not in {"tdx", "sev-snp"}:
        raise EvidenceRefused("evidence_invalid", "tee_type is not tdx or sev-snp")
    log = evidence.get("runtime_events")
    if log is not None and not isinstance(log, dict):
        raise EvidenceRefused("evidence_invalid", "runtime_events is not an event log")


async def verify(
    evidence: dict,
    *,
    slot: str,
    spki_sha256: str,
    server_id: str,
    entries: list[ReleaseEntry],
    container_projects: frozenset,
    now: Optional[int] = None,
    firmware: Optional[firmware_mod.FirmwareIndex] = None,
    expected: Optional[events_mod.Expected] = None,
) -> Admission:
    """``expected``: the placement the guest's runtime event log must hold open for an entry
    that records runtime events (None: such an entry admits nothing)."""
    check_shape(evidence)
    if evidence["tee_type"] == "tdx":
        return await _verify_tdx(
            evidence,
            slot=slot,
            spki_sha256=spki_sha256,
            server_id=server_id,
            entries=entries,
            container_projects=container_projects,
            now=now,
            firmware=firmware,
            expected=expected,
        )
    return await _verify_snp(
        evidence,
        slot=slot,
        spki_sha256=spki_sha256,
        entries=entries,
        container_projects=container_projects,
        now=now,
        firmware=firmware,
        expected=expected,
    )


def _tdx_admits(manifest, records_events, measured, evidence, *, spki_sha256, expected, admitted):
    """Whether a TDX entry admits the quoted registers. Without runtime events every register is
    the pinned one; with them RTMR3 must be the pinned boot-time value extended by the guest's
    log, which must also keep the rules and hold this release's placement open."""
    if not records_events:
        return manifest.measurements.matches(measured)
    booted = manifest.measurements.model_copy(update={"rtmr3": measured["rtmr3"]})
    if not booted.matches(measured):
        return False
    try:
        events_mod.verify(
            evidence.get("runtime_events"),
            register=events_mod.TDX_REGISTER,
            baseline=manifest.measurements.rtmr3.lower(),
            quoted=measured["rtmr3"],
            agent_spki_sha256=spki_sha256,
            expected=expected,
        )
    except rt.RuntimeEventsRefused as refused:
        admitted.refuse_events(refused)
        return False
    return True


async def _verify_tdx(
    evidence,
    *,
    slot,
    spki_sha256,
    server_id,
    entries,
    container_projects,
    now,
    firmware,
    expected,
):
    from chutes_attest import gcp_tdx_provenance
    from chutes_attest.model_a_identity import (
        ModelAIdentityError,
        binding_problems,
        verify_token,
    )
    from chutes_attest.quote import QuoteParseError, parse_quote
    from chutes_attest.tdx_verify import (
        TdxQuoteRejected,
        VerifierUnavailable,
        verify_tdx_quote_bytes,
    )
    from chutes_attest.verifier import dcap_identity_match, dcap_measurements_match

    raw = _b64(evidence.get("quote"), "quote")
    try:
        parsed = parse_quote(raw)
    except QuoteParseError as exc:
        raise EvidenceRefused(
            "evidence_invalid", f"the quote does not parse: {exc}"
        ) from exc
    if parsed.nonce != slot or parsed.cert_hash != spki_sha256:
        raise EvidenceRefused(
            "evidence_invalid",
            "the quote's report data does not bind this open and this TD key",
        )
    measured = {"mrtd": parsed.mrtd, **parsed.rtmrs}
    admitted = await asyncio.to_thread(
        _admitted,
        entries,
        "tdx",
        value=parsed.mrtd,
        observed_rtmr0=parsed.rtmr0,
        firmware=firmware,
        now=now,
    )
    candidates = [
        (e, m, how)
        for e, m, how, records_events in admitted.manifests
        if _tdx_admits(
            m,
            records_events,
            measured,
            evidence,
            spki_sha256=spki_sha256,
            expected=expected,
            admitted=admitted,
        )
    ]
    if not candidates:
        raise admitted.refusal(
            "MRTD/RTMR0-3 are not those of any catalog entry that releases volume keys"
        )
    try:
        verdict = await verify_tdx_quote_bytes(raw, now=now)
    except TdxQuoteRejected as exc:
        raise EvidenceRefused(
            "evidence_invalid", f"Intel verification refused: {exc}"
        ) from exc
    except VerifierUnavailable as exc:
        raise EvidenceUnavailable(str(exc)) from exc
    failing = [c.name for c in verdict.checks if not c.passed]
    if failing:
        raise EvidenceRefused(
            "evidence_invalid", "TDX policy refused: " + ", ".join(failing)
        )
    td10 = verdict.td10
    if not (
        dcap_measurements_match(td10, measured)
        and dcap_identity_match(td10, parsed)
        and str(td10.get("report_data", "")).lower() == parsed.report_data.lower()
    ):
        raise EvidenceRefused(
            "evidence_invalid", "the verified report is not the parsed quote"
        )
    token = evidence.get("model_a_identity")
    refusals = []
    for entry, manifest, how in candidates:
        if manifest.gcp_tdx is None or manifest.provider != "gcp":
            refusals.append(f"{entry.name}: not a GCP TDX entry with identity key ids")
            continue
        try:
            identity = verify_token(token, manifest.gcp_tdx.identity_key_ids)
        except (ModelAIdentityError, ValueError) as exc:
            refusals.append(f"{entry.name}: instance identity token refused ({exc})")
            continue
        pinned = (
            manifest.measurements.td_identity.pinned()
            if manifest.measurements.td_identity
            else {}
        )
        problems = binding_problems(
            identity,
            attested_spki_sha256=spki_sha256,
            td_identity=parsed.td_identity,
            pinned=pinned,
            server_id=server_id,
        )
        if problems:
            raise EvidenceRefused("identity_refused", "; ".join(problems))
        if identity.project_number not in container_projects:
            raise EvidenceRefused(
                "identity_refused", "the instance is not in a site container project"
            )
        try:
            provenance = await gcp_tdx_provenance.verify(
                raw,
                gcp_tdx_provenance.instance(
                    identity.project_number, identity.zone, identity.instance_id
                ),
                now=gcp_tdx_provenance.utc(None),
            )
        except gcp_tdx_provenance.ProvenanceRefused as exc:
            raise EvidenceRefused(
                "provider_refused", f"Google provenance refused: {exc}"
            ) from exc
        except gcp_tdx_provenance.ProvenanceUnavailable as exc:
            raise EvidenceUnavailable(str(exc)) from exc
        return Admission(
            entry=entry.name,
            tee_type="tdx",
            detail=(
                f"TCB {verdict.status}; instance {identity.project_number}/{identity.zone}/"
                f"{identity.instance_id}; {provenance.detail()}; firmware {how}"
            ),
        )
    raise EvidenceRefused("identity_refused", "; ".join(refusals)[:500])


async def _verify_snp(
    evidence, *, slot, spki_sha256, entries, container_projects, now, firmware, expected
):
    from chutes_attest.gcp_vtpm import verify_vtpm_quote
    from chutes_attest.snp_quote import parse_snp_report
    from chutes_attest.snp_verify import verify_snp_report
    from chutes_attest.verifier import (
        snp_report_names_model,
        verify_snp_manifest_constraints,
    )

    raw = _b64(evidence.get("quote"), "quote")
    try:
        parsed = parse_snp_report(raw)
    except ValueError as exc:
        raise EvidenceRefused(
            "evidence_invalid", f"the SNP report does not parse: {exc}"
        ) from exc
    if parsed.nonce != slot or parsed.cert_hash != spki_sha256:
        raise EvidenceRefused(
            "evidence_invalid",
            "the report's report data does not bind this open and this key",
        )
    if parsed.debug_enabled:
        raise EvidenceRefused("evidence_invalid", "the guest policy allows debugging")
    identity = evidence.get("gcp_identity")
    if (
        not isinstance(identity, dict)
        or set(identity) != {"project_number", "zone", "instance_id"}
        or not all(isinstance(identity[k], str) and identity[k] for k in identity)
        or not identity["project_number"].isdigit()
        or not identity["instance_id"].isdigit()
    ):
        raise EvidenceRefused(
            "evidence_invalid",
            "gcp_identity is not {project_number, zone, instance_id}",
        )
    if identity["project_number"] not in container_projects:
        raise EvidenceRefused(
            "identity_refused", "the instance is not in a site container project"
        )
    vtpm = evidence.get("vtpm_quote")
    if not isinstance(vtpm, dict) or set(vtpm) != {
        "ak_cert",
        "quote_msg",
        "quote_sig",
        "pcrs",
    }:
        raise EvidenceRefused(
            "evidence_invalid", "the vTPM quote is missing or malformed"
        )
    chain = evidence.get("snp_cert_chain")
    cert_chain = _b64(chain, "snp_cert_chain") if chain else None
    verified_models: dict = {}
    admitted = await asyncio.to_thread(
        _admitted,
        entries,
        "sev-snp",
        value=parsed.measurement,
        observed_rtmr0=None,
        firmware=firmware,
        now=now,
    )
    for entry, manifest, how, records_events in admitted.manifests:
        model = manifest.snp.processor_model
        if not snp_report_names_model(parsed, model):
            continue
        if model not in verified_models:
            result = await verify_snp_report(
                parsed, model=model, timeout=30, cert_chain=cert_chain
            )
            if not result.valid:
                raise EvidenceRefused(
                    "evidence_invalid",
                    "AMD verification refused: " + "; ".join(result.errors)[:400],
                )
            bad = [
                n
                for n, s in result.revocation_status.items()
                if s not in {"good", "authenticated_outage_grace"}
            ]
            if bad:
                raise EvidenceRefused(
                    "evidence_invalid", "revocation: " + ", ".join(bad)
                )
            verified_models[model] = result
        result = verified_models[model]
        if not all(
            c.passed
            for c in verify_snp_manifest_constraints(
                parsed, manifest, verification=result
            )
        ):
            continue
        if not manifest.snp.vtpm_pcrs:
            continue
        try:
            pcrs = {int(k): bytes.fromhex(v) for k, v in vtpm["pcrs"].items()}
            vt = await verify_vtpm_quote(
                _b64(vtpm["ak_cert"], "ak_cert"),
                _b64(vtpm["quote_msg"], "quote_msg"),
                _b64(vtpm["quote_sig"], "quote_sig"),
                pcrs,
                hashlib.sha256(
                    bytes.fromhex(slot) + bytes.fromhex(spki_sha256)
                ).digest(),
                expected_security_flags={
                    int(k): v
                    for k, v in (manifest.snp.vtpm_security_flags or {}).items()
                },
                expected_project_number=int(identity["project_number"]),
                expected_zone=identity["zone"],
                expected_instance_id=int(identity["instance_id"]),
            )
        except (ValueError, AttributeError, TypeError) as exc:
            raise EvidenceRefused(
                "evidence_invalid", f"the vTPM quote is malformed: {exc}"
            ) from exc
        if not vt.is_valid:
            raise EvidenceRefused(
                "provider_refused", "vTPM refused: " + "; ".join(vt.errors)[:400]
            )
        if not all(
            vt.pcrs.get(str(int(k)), "").upper() == v.upper()
            for k, v in manifest.snp.vtpm_pcrs.items()
        ):
            continue
        if records_events:
            # The log replays over zero to PCR15 of the verified vTPM quote.
            try:
                events_mod.verify(
                    evidence.get("runtime_events"),
                    register=events_mod.SNP_REGISTER,
                    baseline=rt.default_baseline(events_mod.SNP_REGISTER),
                    quoted=vt.pcrs.get("15"),
                    agent_spki_sha256=spki_sha256,
                    expected=expected,
                )
            except rt.RuntimeEventsRefused as refused:
                admitted.refuse_events(refused)
                continue
        return Admission(
            entry=entry.name,
            tee_type="sev-snp",
            detail=f"AMD {model}; instance {identity['project_number']}/{identity['zone']}/"
            f"{identity['instance_id']}; firmware {how}",
        )
    raise admitted.refusal(
        "the report and vTPM PCRs are not those of any catalog entry that releases volume keys"
    )
