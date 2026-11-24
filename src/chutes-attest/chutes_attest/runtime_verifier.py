"""Receipt-mode verification: the customer's receipt and intent, then independent hardware checks."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import httpx
from chutes_attest.statement import (
    ENDPOINT_ISOLATION_ENFORCED,
    MAX_EVIDENCE_BYTES,
    cert_identity,
    validate_runtime_evidence,
    verify_bytes,
)
from chutes_attest.verifier import (
    Check,
    VerificationResult,
    _fetch_leaf_cert_der,
    pinned_ssl_context,
    single_certificate,
)
from cryptography import x509
from cryptography.hazmat.primitives import serialization


@dataclass
class RuntimeVerificationResult(VerificationResult):
    # Per root: "verified" (every row of the root ran and passed), "partial" (a row of it was
    # skipped) or "failed". There is deliberately no boolean form, so no renderer can show a
    # partial root as verified.
    trust_root_status: dict = field(default_factory=dict)
    # The attested E2E public key (statement.keys.e2e_pubkey) and serving leaf, and the
    # placement identity, set once the statement verified.
    e2e_pubkey: str | None = None
    # The verified statement's workload.image_encryption
    # ({scheme, config_digest, recipient_spki_sha256, key_state}), None for a plain image.
    image_encryption: dict | None = None
    # The verified statement's workload.endpoint_isolation ({mode, callers_sha256, enforced}),
    # None for any other workload or before the seal.
    endpoint_isolation: dict | None = None
    placement_identity: dict | None = None
    serving_certificate_pem: str | None = None
    # True for a result of the dial-free core alone (no live TLS pin; pinned_cert_pem is None).
    relay_only: bool = False
    reproduced_bare_metal: bool = False
    provider_dependent: bool = False
    model_weight_identity: str = "not-attested"
    receipt_id: str | None = None
    serving_spki_sha256: str | None = None
    serving_tls_observed: bool = False
    # The newest verified receipt-log checkpoint (chain mode), for --save-checkpoint.
    transparency_checkpoint: dict | None = None


_HEX96 = re.compile(r"[0-9A-Fa-f]{96}")


def measurement_manifest(pin, platform):
    from chutes_attest.manifest import MeasurementManifest

    source = pin.get("measurements", pin)
    document = {
        "image": platform.image_sha256,
        "image_version": platform.image_version,
        "provider": platform.provider,
        "tee_type": platform.tee_type,
    }
    if platform.tee_type == "tdx":
        # Fail closed: the runtime RTMR3 is required and never replaced by the boot value (zero
        # in most pins); every value is 96 hex characters.
        values = {
            "mrtd": source.get("mrtd"),
            "rtmr0": source.get("rtmr0"),
            "rtmr1": source.get("rtmr1"),
            "rtmr2": source.get("rtmr2"),
            "rtmr3": source.get("runtime_rtmr3"),
        }
        for name, value in values.items():
            if not isinstance(value, str) or not _HEX96.fullmatch(value):
                label = "runtime_rtmr3" if name == "rtmr3" else name
                raise ValueError(
                    f"receipt measurement pin {label} must be 96 hex characters "
                    "(runtime_rtmr3 is required; there is no boot-value fallback)"
                )
        document["measurements"] = values
        if source.get("td_identity") is not None:
            document["measurements"]["td_identity"] = source["td_identity"]
    else:
        document["snp"] = {
            key: source[key]
            for key in (
                "measurement",
                "policy",
                "processor_model",
                "min_tcb",
                "expected_vmpl",
                "id_key_digest",
                "vtpm_pcrs",
                "vtpm_security_flags",
            )
            if source.get(key) is not None
        }
    return MeasurementManifest.model_validate(document)


def _root_state(checks) -> str:
    """Tri-state of one trust root from the rows that decide it."""
    if not all(check.passed for check in checks):
        return "failed"
    if any(getattr(check, "skipped", False) for check in checks):
        return "partial"
    return "verified"


async def hardware_checks(
    bundle,
    manifest,
    *,
    allow_advisories=False,
    accepted_advisory_ids=(),
    timeout=30,
    crl_outage_grace_seconds=0,
    gcp_identity=None,
    now=None,
    tdx_collateral_source=None,
    gcp_tdx_identity=None,
):
    """Hardware rows for a verified statement bundle; ``roots`` maps each root to its tri-state.

    ``now`` is Unix seconds for the TDX collateral freshness rule and dcap-qvl (default: the
    wall clock).

    ``gcp_tdx_identity`` (a GCP TDX bundle only, else ``ValueError``) is the GCE instance a caller
    names, ``{"project_number", "zone", "instance_id"}`` (the triple of the verified instance
    identity token): the ``provider_root`` row is then Google's provenance of it, read from this
    bundle's quote (``gcp_tdx_provenance.verify``: MR_OWNER = SHA-384 of its PZID, the PCK leaf's
    PPID a Google host in its region), and ``roots["google"]`` is ``verified`` exactly when it
    passes. Google's host registry not answering raises
    ``gcp_tdx_provenance.ProvenanceUnavailable`` (no verdict). Without it a GCP TDX bundle keeps
    the failing ``provider_root`` row (nothing names an instance).
    """
    if gcp_tdx_identity is not None and (
        bundle.provider != "gcp" or bundle.tee_type != "tdx"
    ):
        raise ValueError("gcp_tdx_identity applies only to a GCP TDX bundle")
    from chutes_attest.verifier import (
        dcap_identity_match,
        dcap_measurements_match,
        snp_report_names_model,
        td_identity_check,
        verify_snp_manifest_constraints,
    )

    checks, roots = [], {}
    nonce, spki = (
        bundle.statement.binding.report_data_nonce,
        bundle.statement.keys.agent_spki_sha256,
    )
    raw = base64.b64decode(bundle.quote, validate=True)
    if bundle.tee_type == "tdx":
        from chutes_attest.quote import parse_quote
        from chutes_attest.tdx_verify import verify_tdx_quote_bytes

        parsed = parse_quote(raw)
        # dcap-qvl 0.5.3 against the pinned Intel root, fresh collateral, the tdx_policy
        # verdict. Stale collateral or another library version raises, which becomes a failing
        # runtime_evidence row (receipt mode has no no-verdict state).
        verdict = await verify_tdx_quote_bytes(
            raw,
            allow_advisories=allow_advisories,
            accepted_advisory_ids=accepted_advisory_ids,
            now=now,
            collateral_source=tdx_collateral_source,
        )
        intel = [
            Check(
                "hardware_signature",
                True,
                "quote verified against the pinned Intel SGX Root CA; TCB status="
                + verdict.status,
            ),
            *(
                Check(policy.name, policy.passed, policy.detail)
                for policy in verdict.checks
            ),
        ]
        roots["intel"] = _root_state(intel)
        checks.extend(intel)
        td = verdict.td10
        measured = {"mrtd": parsed.mrtd, **parsed.rtmrs}
        checks.append(
            Check(
                "quote_consistency",
                dcap_measurements_match(td, measured)
                and dcap_identity_match(td, parsed),
            )
        )
        authenticated_report_data = td.get("report_data")
        checks.append(
            Check(
                "report_data_consistency",
                isinstance(authenticated_report_data, str)
                and authenticated_report_data.lower() == parsed.report_data.lower(),
            )
        )
        expected = manifest.measurements.as_upper()
        checks.append(
            Check(
                "measurements",
                # RTMR0: the manifest's or one of its exact GCP ACPI-variant values.
                manifest.measurements.matches(measured),
            )
        )
        checks.append(td_identity_check(parsed, manifest.measurements))
        if bundle.provider == "bare-metal":
            from chutes_attest.rtmr_replay import verify_replay

            verify_replay(
                base64.b64decode(bundle.event_log or "", validate=True),
                measured,
                expected,
            )
            checks.append(
                Check(
                    "rtmr_replay",
                    True,
                    "event log agrees with quote and declared receipt predictions",
                )
            )
    else:
        from chutes_attest.snp_quote import parse_snp_report
        from chutes_attest.snp_verify import verify_snp_report

        parsed = parse_snp_report(raw)
        model = manifest.snp.processor_model
        # A model the report's signed CPUID does not name is never tried (no KDS request read
        # in that model's TCB layout); the policy's processor_model row fails too.
        result = None
        if snp_report_names_model(parsed, model):
            result = await verify_snp_report(
                parsed,
                model=model,
                timeout=timeout,
                cert_chain=(
                    base64.b64decode(bundle.snp_cert_chain, validate=True)
                    if bundle.snp_cert_chain
                    else None
                ),
                crl_outage_grace_seconds=crl_outage_grace_seconds,
            )
        valid = result is not None and result.valid
        roots["amd"] = "verified" if valid else "failed"
        checks.append(
            Check(
                "hardware_signature",
                valid,
                (
                    "; ".join(result.errors)
                    if result is not None
                    else f"report CPUID does not name the pinned processor model {model!r}"
                ),
            )
        )
        for name, status in (result.revocation_status if result else {}).items():
            checks.append(
                Check(
                    f"{name}_revocation",
                    status in {"good", "authenticated_outage_grace"},
                    status,
                )
            )
        checks.append(Check("not_debug", not parsed.debug_enabled))
        # The receipt-derived manifest carries no platform_baseline, so the built-in floor of the
        # pinned model and the pin's min_tcb apply here.
        checks.extend(
            verify_snp_manifest_constraints(parsed, manifest, verification=result)
        )
    checks.append(
        Check("statement_binding", parsed.nonce == nonce and parsed.cert_hash == spki)
    )
    if bundle.provider == "gcp":
        roots["google"] = "failed"
        if (
            bundle.tee_type == "sev-snp"
            and bundle.vtpm_quote is not None
            and manifest.snp.vtpm_pcrs
        ):
            from chutes_attest.gcp_vtpm import verify_vtpm_quote

            body = bundle.vtpm_quote
            result = await verify_vtpm_quote(
                base64.b64decode(body["ak_cert"], validate=True),
                base64.b64decode(body["quote_msg"], validate=True),
                base64.b64decode(body["quote_sig"], validate=True),
                {int(k): bytes.fromhex(v) for k, v in body["pcrs"].items()},
                hashlib.sha256(bytes.fromhex(nonce) + bytes.fromhex(spki)).digest(),
                expected_security_flags={
                    int(k): v
                    for k, v in (manifest.snp.vtpm_security_flags or {}).items()
                },
                **(gcp_identity or {}),
            )
            roots["google"] = "verified" if result.is_valid else "failed"
            checks.append(
                Check("provider_root", result.is_valid, "; ".join(result.errors))
            )
            checks.append(
                Check(
                    "provider_measurements",
                    all(
                        result.pcrs.get(str(int(k)), "").upper() == v.upper()
                        for k, v in manifest.snp.vtpm_pcrs.items()
                    ),
                )
            )
        elif bundle.tee_type == "tdx" and gcp_tdx_identity is not None:
            # Every other hardware row decides first: after any failure the registry is not
            # asked, so its outage never turns a decided FAIL into a retry.
            row = await _gcp_tdx_provider_root(
                raw,
                gcp_tdx_identity,
                now,
                failed=[c.name for c in checks if not c.passed],
            )
            roots["google"] = "verified" if row.passed else "failed"
            checks.append(row)
        else:
            checks.append(
                Check(
                    "provider_root",
                    False,
                    "this evidence does not independently prove Google image/instance identity",
                )
            )
    return checks, roots, parsed


async def _gcp_tdx_provider_root(raw, identity, now, *, failed=()):
    """The ``provider_root`` row of a GCP TDX bundle: Google's provenance of the named instance
    from the bundle's own quote (the bytes dcap-qvl verified above). A refusal is a failing row;
    ``ProvenanceUnavailable`` propagates (no verdict). ``failed`` names the hardware rows that
    already failed: then a failing row, without asking the registry."""
    from chutes_attest import gcp_tdx_provenance

    if not isinstance(identity, dict) or set(identity) != {
        "project_number",
        "zone",
        "instance_id",
    }:
        raise ValueError(
            "gcp_tdx_identity must be exactly {project_number, zone, instance_id}"
        )
    if failed:
        return Check("provider_root", False, gcp_tdx_provenance.not_checked(failed))
    try:
        named = gcp_tdx_provenance.instance(
            identity["project_number"], identity["zone"], identity["instance_id"]
        )
        provenance = await gcp_tdx_provenance.verify(
            raw, named, now=gcp_tdx_provenance.utc(now)
        )
    except gcp_tdx_provenance.ProvenanceRefused as exc:
        return Check("provider_root", False, str(exc))
    return Check("provider_root", True, provenance.detail())


def intent_checks(bundle, intent):
    s, checks = bundle.statement, []
    for name in (
        "owner",
        "chute_id",
        "job_id",
        "config_id",
        "instance_id",
        "container_manifest_digest",
    ):
        expected = getattr(intent, name, None)
        # job_id is always compared: null requires a statement of no job, not any job of the chute.
        if expected is not None or name == "job_id":
            checks.append(
                Check("workload_" + name, getattr(s.workload, name) == expected)
            )
    # Pins on the signed launch facts. An intent pin the statement lacks FAILs (never SKIPPED).
    for field_name, check_name, what in (
        ("code_sha256", "code_intent", "source hash (workload.code_sha256)"),
        ("validator_ss58", "validator_intent", "validator (workload.validator_ss58)"),
    ):
        expected = getattr(intent, field_name, None)
        if expected is not None:
            actual = getattr(s.workload, field_name, None)
            checks.append(
                Check(
                    check_name,
                    actual is not None and actual == expected,
                    detail=(
                        f"the statement carries no {what}"
                        if actual is None
                        else (
                            f"the statement's {what} is the one the intent pins"
                            if actual == expected
                            else f"the statement's {what} differs from the intent's pin"
                        )
                    ),
                )
            )
    # The isolation pin. A statement without the field, or isolated for another netuid, FAILs
    # (never SKIPPED); an intent without the pin adds no row.
    isolation = getattr(intent, "isolated_netuid", None)
    if isolation is not None:
        stated = getattr(s.workload, "isolated_netuid", None)
        checks.append(
            Check(
                "isolation_intent",
                stated is not None and stated == isolation,
                detail=(
                    "the statement carries no isolation (workload.isolated_netuid)"
                    if stated is None
                    else (
                        f"the statement is isolated for netuid {stated}, the one the intent "
                        "pins"
                        if stated == isolation
                        else f"the statement is isolated for netuid {stated}, not the "
                        f"intent's {isolation}"
                    )
                ),
            )
        )
    # Container rental: the container's root mode, always a row. A root statement
    # (workload.container_root true) passes only under an intent that pins container_root true;
    # under that pin a locked-down statement fails.
    pinned_root = getattr(intent, "container_root", None) is True
    stated_root = getattr(s.workload, "container_root", None) is True
    if stated_root:
        root_detail = (
            "the container runs as root in a user namespace (workload.container_root)"
        )
        root_detail += (
            ", as the intent pins"
            if pinned_root
            else "; the intent does not pin container_root"
        )
    else:
        root_detail = "the container is locked down (no workload.container_root)"
        if pinned_root:
            root_detail += "; the intent pins container_root"
    checks.append(
        Check("container_root_intent", stated_root == pinned_root, detail=root_detail)
    )
    image_encryption = image_encryption_check(s, intent)
    if image_encryption is not None:
        checks.append(image_encryption)
    endpoint_isolation = endpoint_isolation_check(s, intent)
    if endpoint_isolation is not None:
        checks.append(endpoint_isolation)
    floor = getattr(intent, "min_image_version", None)
    if floor is not None:
        checks.append(image_version_floor(s.platform.image_version, floor))
    checks.append(
        Check("provider_allowed", s.platform.provider in intent.providers_allowed)
    )
    for field_name, minimum_name in (
        ("boot_generation", "min_boot_generation"),
        ("lease_generation", "min_lease_generation"),
    ):
        minimum = getattr(intent, minimum_name, None)
        if minimum is not None:
            actual = getattr(s.generation, field_name)
            checks.append(
                Check(
                    "generation_" + field_name, actual is not None and actual >= minimum
                )
            )
    target = getattr(intent, "release_target_sha256", None)
    if target is not None:
        checks.append(
            Check("launch_target", s.platform.release_target_sha256 == target)
        )
    expected_spki = getattr(intent, "serving_spki_sha256", None)
    if expected_spki is not None:
        checks.append(
            Check("serving_key_intent", s.keys.serving_spki_sha256 == expected_spki)
        )
    # sha256 over the key's text encoding.
    expected_e2e = getattr(intent, "e2e_pubkey_sha256", None)
    if expected_e2e is not None:
        key = s.keys.e2e_pubkey
        pinned = (
            key is not None and hashlib.sha256(key.encode()).hexdigest() == expected_e2e
        )
        checks.append(
            Check(
                "e2e_key_intent",
                pinned,
                detail=(
                    "the statement's E2E key is the one the intent pins"
                    if pinned
                    else (
                        "the statement carries no E2E key"
                        if key is None
                        else "the statement's E2E key differs from the intent's pin"
                    )
                ),
            )
        )
    allowed_flags = set(getattr(intent, "allowed_statement_dev_flags", []))
    checks.append(
        Check(
            "statement_posture",
            s.posture.debug_attribute is not True
            and set(s.posture.dev_flags) <= allowed_flags,
        )
    )
    if getattr(intent, "require_agent_private_statement_key", True):
        checks.append(
            Check(
                "agent_private_key",
                not s.posture.serving_key_is_agent_key
                and not s.posture.statement_key_exported_to_workload,
            )
        )
    wanted = getattr(intent, "gpu_uuids", None)
    if wanted is not None:
        checks.append(
            Check("gpu_intent", s.gpu is not None and s.gpu.gpu_uuids == sorted(wanted))
        )
    # Verify the delegated serving certificate against the actual attested boot key.
    agent, _, _ = cert_identity(bundle.agent_certificate)
    leaf, _, _ = cert_identity(bundle.serving_certificate)
    try:
        verify_bytes(agent.public_key(), leaf.signature, leaf.tbs_certificate_bytes)
        from chutes_attest.workload_delegation import verify_runtime_leaf

        verify_runtime_leaf(leaf, agent, s)
    except ImportError:
        raise RuntimeError("workload delegation verifier is unavailable") from None
    checks.append(
        Check(
            "serving_key", True, "agent-issued leaf bound to current signed placement"
        )
    )
    return checks


def image_encryption_check(statement, intent) -> Check | None:
    """The ``image_encryption_intent`` row, or ``None`` (no row) for a plain statement under an
    intent without ``image_config_digest``.

    An encrypted statement (``workload.image_encryption``) passes only once the measured agent
    applied the owner's key (``key_state: "applied"``: the decrypted image's ID is the signed
    config digest); under an ``image_config_digest`` pin it must also name that digest. A pin the
    statement does not carry fails (never SKIPPED)."""
    pinned = getattr(intent, "image_config_digest", None)
    stated = getattr(statement.workload, "image_encryption", None)
    if stated is None:
        if pinned is None:
            return None
        return Check(
            "image_encryption_intent",
            False,
            detail="the statement names no encrypted image (workload.image_encryption)",
        )
    applied = stated.key_state == "applied"
    matches = pinned is None or stated.config_digest == pinned
    detail = (
        f"encrypted image ({stated.scheme}), config {stated.config_digest}, owner key "
        + ("applied" if applied else f"not applied (key_state {stated.key_state})")
    )
    if pinned is None:
        detail += "; the intent does not pin image_config_digest"
    elif matches:
        detail += ", the config the intent pins"
    else:
        detail += f"; the intent pins config {pinned}"
    return Check("image_encryption_intent", applied and matches, detail=detail)


def endpoint_isolation_check(statement, intent) -> Check | None:
    """The ``endpoint_isolation_intent`` row, or ``None`` (no row) for a statement without
    ``workload.endpoint_isolation`` under an intent without ``endpoint_callers_sha256``.

    Under the pin the statement must state the guest-enforced isolation of an isolated endpoint:
    mode ``isolated``, the pinned caller-set digest and every restriction of
    ``ENDPOINT_ISOLATION_ENFORCED``. A statement without the field fails (a guest that does not
    report it, or a placement whose egress the agent has not sealed). Without the pin a stated
    isolation is reported and passes (a stated set without every restriction fails)."""
    pinned = getattr(intent, "endpoint_callers_sha256", None)
    stated = getattr(statement.workload, "endpoint_isolation", None)
    if stated is None:
        if pinned is None:
            return None
        return Check(
            "endpoint_isolation_intent",
            False,
            detail="the statement states no guest-enforced endpoint isolation "
            "(workload.endpoint_isolation): a guest that does not report it, or a placement "
            "not sealed yet",
        )
    enforced = list(stated.enforced) == list(ENDPOINT_ISOLATION_ENFORCED)
    detail = (
        f"an isolated endpoint (callers sha256 {stated.callers_sha256}) whose guest enforces "
        + ", ".join(stated.enforced)
    )
    if not enforced:
        missing = sorted(set(ENDPOINT_ISOLATION_ENFORCED) - set(stated.enforced))
        detail += "; it does not enforce " + ", ".join(missing)
    if pinned is None:
        detail += "; the intent does not pin endpoint_callers_sha256"
        return Check("endpoint_isolation_intent", enforced, detail=detail)
    matches = stated.mode == "isolated" and stated.callers_sha256 == pinned
    detail += (
        ", the caller set the intent pins"
        if matches
        else f"; the intent pins callers sha256 {pinned}"
    )
    return Check("endpoint_isolation_intent", matches and enforced, detail=detail)


def image_version_floor(image_version, floor) -> Check:
    """``min_image_version``: the measured ``platform.image_version`` is at or above
    the intent's floor by semantic-version precedence; a version that is not one FAILs.
    """
    from chutes_attest.intent import semver_key

    try:
        passed = semver_key(image_version) >= semver_key(floor)
    except ValueError:
        return Check(
            "image_version_floor",
            False,
            f"platform.image_version {image_version!r} is not a semantic version",
        )
    return Check(
        "image_version_floor",
        passed,
        f"platform.image_version {image_version} {'>=' if passed else '<'} "
        f"min_image_version {floor}",
    )


RELEASE_STATUSES = ("active", "superseded", "retired")


def release_status_path(release_id) -> str:
    """``/releases/receipts/by-release/<id>/status`` with ``release_id`` as one inert path
    segment: every byte but ASCII letters, digits, ``_``, ``-`` and ``~`` percent-encoded (``.``
    too, so no id becomes a dot segment). The id is validator-chosen text of 1..128 characters
    with no grammar, so it never reaches a printed request line with a shell or URL
    metacharacter intact."""
    segment = quote(release_id, safe="").replace(".", "%2E")
    return f"/releases/receipts/by-release/{segment}/status"


def release_check(bundle, intent, release_status=None) -> Check:
    """The ``release_active`` row over the envelope's relayed ``release_status``: ``active``
    PASS; ``superseded`` PASS with the visible detail ``superseded by <id>; accepted until
    retired`` unless the intent sets ``require_active_release``, then FAIL; ``retired`` or an
    unknown status FAIL under every intent. ``release_status`` (the CLI's ``--release-status``)
    supplies the status only for a direct bundle whose envelope carries none; it never overrides
    a relayed status (a value supplied against a non-null status FAILs, naming both). The
    no-status FAIL names the status path of ``release_status_path``."""
    relayed = bundle.release_status
    release_id = bundle.statement.platform.release_id
    if release_status is not None and release_status not in RELEASE_STATUSES:
        return Check(
            "release_active", False, f"unknown release status {release_status!r}"
        )
    if release_status is not None and relayed is not None:
        return Check(
            "release_active",
            False,
            f"--release-status {release_status} supplied for a bundle whose envelope carries "
            f"release_status {relayed}: a relayed status is never overridden",
        )
    status = relayed if relayed is not None else release_status
    if status is None:
        return Check(
            "release_active",
            False,
            "the bundle carries no release status (a direct bundle): supply it with "
            f"--release-status from GET {release_status_path(release_id)}",
        )
    if status == "active":
        return Check("release_active", True, f"release {release_id} is active")
    if status == "superseded":
        detail = (
            f"superseded by {bundle.superseded_by_release_id or '<unnamed successor>'}; "
            "accepted until retired"
        )
        if getattr(intent, "require_active_release", False):
            return Check(
                "release_active",
                False,
                detail + " -- refused: the intent requires an active release",
            )
        return Check("release_active", True, detail)
    if status == "retired":
        return Check("release_active", False, f"release {release_id} is retired")
    return Check("release_active", False, f"unknown release status {status!r}")


def selected_launch_profile(document, pin) -> dict:
    """The receipt's one launch profile for the selected measurement ``pin``."""
    profiles = [
        row
        for row in document["launch_profiles"]
        if row["measurement_name"] == pin["name"] and row["role"] == pin["role"]
    ]
    if len(profiles) != 1:
        raise ValueError(
            "receipt must contain one launch profile for the selected measurement"
        )
    return profiles[0]


def receipt_platform_checks(bundle, document, pin):
    """An authenticated statement must still describe this receipt's launch shape."""
    statement = bundle.statement
    profile = selected_launch_profile(document, pin)
    # A CPU reservation's profile_id is the full admitted measurement name. The receipt also
    # records its shorter resource shape; that is not a launch ID.
    expected_profile = (
        (profile.get("shape_id") or profile.get("profile_id"))
        if document["compute_type"] == "gpu"
        else pin["name"]
    )
    checks = [
        Check("launch_profile", statement.platform.profile_id == expected_profile)
    ]
    count = profile.get("gpu_count")
    if type(count) is not int or count < 0:
        raise ValueError("receipt launch profile has an invalid GPU count")
    if document["compute_type"] == "gpu":
        gpu = statement.gpu
        checks.append(
            Check(
                "gpu_evidence_required",
                count > 0
                and gpu is not None
                and len(gpu.gpu_uuids) == count
                and len(gpu.assigned_device_certificate_sha256s) == count
                and len(bundle.nvidia_evidence) == count,
            )
        )
    elif document["compute_type"] == "cpu":
        checks.append(
            Check(
                "cpu_device_scope",
                count == 0 and statement.gpu is None and not bundle.nvidia_evidence,
            )
        )
    else:
        raise ValueError("unsupported receipt compute type")
    return checks


def placement_identity(bundle) -> dict:
    """``chutes.cpu-placement.v1`` for a verified bundle: the top-level identity plus every
    non-null statement generation field, for every compute type.
    """
    s = bundle.statement
    return {
        "schema": "chutes.cpu-placement.v1",
        "server_id": _leaf_server(bundle.serving_certificate),
        "config_id": s.workload.config_id,
        "instance_id": s.workload.instance_id,
        "deployment_model": s.platform.deployment_model,
        "cert_spki_sha256": s.keys.agent_spki_sha256,
        "serving_spki_sha256": s.keys.serving_spki_sha256,
        "generation": {
            name: value
            for name, value in s.generation.model_dump(mode="json").items()
            if value is not None
        },
    }


async def verify_runtime_bundle(
    bundle: dict,
    *,
    nonce,
    intent,
    receipts,
    receipt_pubkey,
    provenance_pubkey,
    l0_publisher_registry=None,
    transparency_checkpoint=None,
    transparency_entries=None,
    allow_advisories=False,
    timeout=120,
    crl_outage_grace_seconds=0,
    now=None,
    tdx_collateral_source=None,
    release_status=None,
) -> RuntimeVerificationResult:
    """The dial-free core: verify an already fetched evidence-v2 ``bundle``.

    Runs the statement validation (``validate_runtime_evidence(bundle, nonce, now=now)``),
    receipt selection and verification, the platform, intent, hardware and NVIDIA checks, and
    never connects to the instance (collateral and certificate services may still be reached).
    ``now`` is an aware ``datetime`` (default: the wall clock); the same instant, as Unix
    seconds ``int(now.timestamp())``, is the ``now`` of the TDX collateral freshness rule. The
    result has ``relay_only=True`` and ``pinned_cert_pem=None``: nothing tied it to a live TLS
    endpoint. Every exception becomes a failing ``runtime_evidence`` row (NOT VERIFIED).
    ``release_status`` supplies the release status of a direct bundle only (``release_check``).
    """
    from chutes_attest.intent import select_receipt
    from chutes_attest.receipt import verify_receipt

    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    result = RuntimeVerificationResult(False, [], relay_only=True)
    try:
        verified_bundle = validate_runtime_evidence(bundle, nonce, now=now)
        # The statement validation read only the first PEM block of each envelope certificate;
        # a caller may pin the whole field, so it must hold nothing else.
        single_certificate(verified_bundle.agent_certificate)
        single_certificate(verified_bundle.serving_certificate)
        s = verified_bundle.statement
        selected = select_receipt(
            receipts,
            s.model_dump(mode="json", by_alias=True),
            intent,
            envelope_receipt_id=verified_bundle.receipt_id,
        )
        verified = await asyncio.to_thread(
            verify_receipt,
            selected,
            provenance_pubkey=provenance_pubkey,
            receipt_pubkey=receipt_pubkey,
            l0_publisher_registry=l0_publisher_registry,
            transparency_checkpoint=transparency_checkpoint,
            transparency_entries=transparency_entries,
            require_transparency=getattr(intent, "require_transparency", True),
        )
        # One row per named receipt check; the result's `passed`/`checkpoint` are not rows.
        receipt_rows = [
            Check(
                name,
                state in ("passed", "skipped"),
                detail=(
                    "transparency mode none, waived by the intent (require_transparency: "
                    "false): receipt-log inclusion NOT verified"
                    if state == "skipped"
                    else ""
                ),
                skipped=state == "skipped",
            )
            for name, state in verified["checks"].items()
        ]
        result.checks.extend(receipt_rows)
        result.transparency_checkpoint = verified["checkpoint"]
        result.checks.append(Check("receipt_selected", True))
        document = selected.document
        if hasattr(document, "model_dump"):
            document = document.model_dump(mode="json", by_alias=True)
        pin = next(
            value
            for value in document["expected_measurements"]
            if value["name"] == s.platform.measurement_name
            and value["image_sha256"] == s.platform.image_sha256
        )
        manifest = measurement_manifest(pin, s.platform)
        platform_checks = receipt_platform_checks(verified_bundle, document, pin)
        result.checks.extend(platform_checks)
        if not all(check.passed for check in platform_checks):
            raise ValueError(
                "runtime device scope or launch profile differs from selected receipt"
            )
        if intent.require_hardware_qualified:
            result.checks.append(
                Check(
                    "hardware_qualified",
                    any(
                        row.get("measurement_name") == pin["name"]
                        and row.get("status") == "hardware-captured"
                        for row in document["qualification"]["records"]
                    ),
                )
            )
        result.checks.extend(intent_checks(verified_bundle, intent))
        result.checks.append(release_check(verified_bundle, intent, release_status))
        checks, roots, parsed = await hardware_checks(
            verified_bundle,
            manifest,
            allow_advisories=allow_advisories,
            accepted_advisory_ids=getattr(intent, "accepted_advisory_ids", ()),
            timeout=timeout,
            crl_outage_grace_seconds=crl_outage_grace_seconds,
            gcp_identity=getattr(intent, "gcp_identity", None),
            now=int(now.timestamp()),
            tdx_collateral_source=tdx_collateral_source,
        )
        result.checks.extend(checks)
        if s.gpu:
            from chutes_attest.gpu_verify import (
                evidence_identities,
                gpu_nonce,
                launch_profile_architectures,
                verify_nvidia,
            )

            identities = evidence_identities(verified_bundle.nvidia_evidence)
            certs = [value["attestation_certificate_sha256"] for value in identities]
            if certs != s.gpu.assigned_device_certificate_sha256s:
                raise ValueError(
                    "NVIDIA certificate set differs from the placement statement"
                )
            # As on the manifest path: the architectures the selected launch profile's
            # expected_gpus pin (the receipt key signs them with or without a signed shape). Read
            # before the verifier runs: a profile naming none, or an identifier without an
            # attested architecture, fails here, whatever NVIDIA's service answers.
            pinned_architectures = launch_profile_architectures(
                selected_launch_profile(document, pin)
            )
            # The bundle's switch list selects the CLI's multi-GPU mode: protected-pcie with its
            # switch evidence, from-evidence for an empty list (the none and nvle placements
            # alike); the passing row names the attested mode.
            attested_mode = await verify_nvidia(
                verified_bundle.nvidia_evidence,
                gpu_nonce(s.gpu.nvidia_nonce, s.keys.agent_spki_sha256),
                timeout,
                nvswitch_evidence=verified_bundle.nvswitch_evidence,
            )
            # The verdict repeats every device's evidence architecture (NRAS authenticates it,
            # ``validate_verifier_result``); the devices' set of architectures must be exactly
            # the set the receipt profile pins.
            if {item["architecture"] for item in identities} != pinned_architectures:
                raise ValueError(
                    "GPU evidence architecture differs from the architecture of the selected "
                    "receipt launch profile's expected_gpus"
                )
            roots["nvidia"] = "verified"
            result.checks.append(
                Check(
                    "nvidia_devices", True, f"attested multi-GPU mode: {attested_mode}"
                )
            )
            result.gpu_placement_binding = {
                "server_id": _leaf_server(verified_bundle.serving_certificate),
                "config_id": s.workload.config_id,
                "lease_id": s.generation.lease_id,
                "lease_generation": s.generation.lease_generation,
                "host_boot_generation": s.generation.boot_generation,
                "process_incarnation": s.generation.process_incarnation,
                "cert_spki_sha256": s.keys.agent_spki_sha256,
            }
        result.trust_root_status = {
            **roots,
            "chutes_receipt": _root_state(receipt_rows),
        }
        result.provider_dependent = (
            verified_bundle.provider == "gcp" or s.gpu is not None
        )
        result.receipt_id = selected.receipt_id
        result.serving_spki_sha256 = s.keys.serving_spki_sha256
        result.serving_certificate_pem = verified_bundle.serving_certificate
        result.e2e_pubkey = s.keys.e2e_pubkey
        result.image_encryption = (
            s.workload.image_encryption.model_dump(mode="json")
            if s.workload.image_encryption is not None
            else None
        )
        result.endpoint_isolation = (
            s.workload.endpoint_isolation.model_dump(mode="json")
            if s.workload.endpoint_isolation is not None
            else None
        )
        result.placement_identity = placement_identity(verified_bundle)
        result.tee_type = verified_bundle.tee_type
        if verified_bundle.tee_type == "tdx":
            result.quote = parsed
        else:
            result.snp_report = parsed
        result.passed = all(check.passed for check in result.checks)
        result.reproduced_bare_metal = bool(
            result.passed
            and verified_bundle.provider == "bare-metal"
            and document["reproduction"]["matched"]
        )
    except Exception as exc:
        result.checks.append(Check("runtime_evidence", False, str(exc)))
        result.passed = False
    return result


class EvidenceTooLarge(ValueError):
    """The evidence answer exceeded ``MAX_EVIDENCE_BYTES`` (a fixed text, no request data)."""


def credentialed_request_failure(what: str, exc: BaseException) -> str:
    """How a failure of a request that carries a credential is rendered: its HTTP status or the
    exception class, never the exception's message. Transport and protocol errors can carry
    request data (h11 refuses an illegal header value with the value in its text).
    """
    if isinstance(exc, httpx.HTTPStatusError):
        return f"{what} answered HTTP {exc.response.status_code}"
    return f"{what} failed ({type(exc).__name__})"


async def _fetch_evidence_bytes(url, verify, headers, nonce, timeout) -> bytearray:
    async with httpx.AsyncClient(
        verify=verify, timeout=timeout, trust_env=False, follow_redirects=False
    ) as client:
        async with client.stream(
            "GET",
            url,
            params={"nonce": nonce, "schema": 2},
            headers=headers,
        ) as response:
            response.raise_for_status()
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > MAX_EVIDENCE_BYTES:
                    raise EvidenceTooLarge("evidence exceeds size limit")
    return raw


async def verify_instance_v2(
    host,
    port=8443,
    *,
    intent,
    receipts,
    receipt_pubkey,
    provenance_pubkey,
    l0_publisher_registry=None,
    transparency_checkpoint=None,
    transparency_entries=None,
    nonce=None,
    evidence_url=None,
    evidence_headers=None,
    serving_port=None,
    allow_advisories=False,
    timeout=120,
    crl_outage_grace_seconds=0,
    tdx_collateral_source=None,
    release_status=None,
):
    """Pin the instance's attestation TLS leaf, fetch its evidence-v2 bundle (from the relay
    ``evidence_url`` or directly from ``https://host:port/statement``), run the dial-free core
    and add the live checks: the connected endpoint must own the signed statement, and with
    ``serving_port`` the serving port's TLS leaf must be the attested serving key.
    ``evidence_headers`` are sent only on the relay request (never to the instance)."""
    nonce = nonce or secrets.token_hex(32)

    def failed(detail):
        return RuntimeVerificationResult(
            False, [Check("runtime_evidence", False, detail)]
        )

    from chutes_attest.tdx_verify import resolve_collateral_source

    try:
        # Input errors before any connection: an invalid collateral source (explicit or
        # TDX_COLLATERAL_SOURCE) is reported before the evidence fetch.
        tdx_collateral_source = resolve_collateral_source(tdx_collateral_source)
    except ValueError as exc:
        return failed(str(exc))
    try:
        cert_der = await asyncio.to_thread(_fetch_leaf_cert_der, host, port, timeout)
        certificate = x509.load_der_x509_certificate(cert_der)
        agent_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
        if evidence_url:
            parsed_url = urlsplit(evidence_url)
            if (
                parsed_url.scheme != "https"
                or not parsed_url.hostname
                or parsed_url.username
                or parsed_url.password
                or parsed_url.fragment
            ):
                raise ValueError(
                    "evidence URL must be HTTPS without userinfo or fragment"
                )
            url, verify, headers = evidence_url, True, evidence_headers
        else:
            host_url = f"[{host}]" if ":" in host else host
            # ``/statement`` is the route every user-facing attestation listener serves.
            url, verify, headers = (
                f"https://{host_url}:{port}/statement",
                pinned_ssl_context(agent_pem),
                None,
            )
    except Exception as exc:
        return failed(str(exc))
    try:
        raw = await _fetch_evidence_bytes(url, verify, headers, nonce, timeout)
    except EvidenceTooLarge as exc:
        return failed(str(exc))
    except Exception as exc:
        # A relay request carrying a credential is rendered by status or class only.
        return failed(
            credentialed_request_failure("the evidence relay request", exc)
            if headers
            else str(exc)
        )
    try:
        value = json.loads(raw)
    except Exception as exc:
        return failed(str(exc))
    result = await verify_runtime_bundle(
        value,
        nonce=nonce,
        intent=intent,
        receipts=receipts,
        receipt_pubkey=receipt_pubkey,
        provenance_pubkey=provenance_pubkey,
        l0_publisher_registry=l0_publisher_registry,
        transparency_checkpoint=transparency_checkpoint,
        transparency_entries=transparency_entries,
        allow_advisories=allow_advisories,
        timeout=timeout,
        crl_outage_grace_seconds=crl_outage_grace_seconds,
        tdx_collateral_source=tdx_collateral_source,
        release_status=release_status,
    )
    result.relay_only = False
    if result.placement_identity is None:
        # The core refused the bundle before trusting its statement: nothing to pin.
        return result
    statement_spki = result.placement_identity["cert_spki_sha256"]
    owned = cert_identity(agent_pem)[1] == statement_spki
    result.checks.append(
        Check(
            "statement_endpoint",
            owned,
            (
                "the connected attestation endpoint's TLS key is the statement's agent key"
                if owned
                else "connected attestation endpoint does not own the signed statement"
            ),
        )
    )
    if owned:
        result.pinned_cert_pem, result.pinned_cert_pubkey_sha256 = (
            agent_pem,
            statement_spki,
        )
        if serving_port is not None:
            from chutes_attest.verifier import _pubkey_sha256_from_der

            try:
                live = await asyncio.to_thread(
                    _fetch_leaf_cert_der, host, serving_port, timeout
                )
                result.serving_tls_observed = (
                    _pubkey_sha256_from_der(live) == result.serving_spki_sha256
                )
                detail = (
                    "the serving port presents the attested serving key"
                    if result.serving_tls_observed
                    else "the serving port presents a key other than the attested one"
                )
            except Exception as exc:
                result.serving_tls_observed = False
                detail = f"serving port unreachable: {exc}"
            result.checks.append(
                Check("serving_tls", result.serving_tls_observed, detail)
            )
    result.passed = all(check.passed for check in result.checks)
    result.reproduced_bare_metal = result.reproduced_bare_metal and result.passed
    return result


def _leaf_server(pem):
    from chutes_attest.workload_delegation import leaf_claims

    cert, _, _ = cert_identity(pem)
    return leaf_claims(cert)["server_id"]
