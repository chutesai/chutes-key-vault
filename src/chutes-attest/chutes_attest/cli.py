"""`chutes-attest` command line: verify a Chutes confidential instance yourself.

    chutes-attest verify --host <ip> --port 8443 --manifest measurements.json \
        --manifest-signature measurements.json.sig --manifest-key publisher.pem

A manifest is trusted only with a verified cosign signature: exactly one of keyless mode
(--manifest-bundle + --manifest-identity + --manifest-oidc-issuer, Rekor-logged) or key mode
(--manifest-signature + --manifest-key, which does not check the Rekor transparency log).
Exit code 0 only if every check passes. With --save-cert the pinned, attested TLS certificate is
written out so you can keep talking to this TEE (for example, to provision an SSH key) over a
channel that terminates inside it.
"""

import asyncio
import hashlib
import json
import os
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import typer
from chutes_attest.manifest import (
    ManifestSignatureError,
    MeasurementManifest,
    private_manifest_copy,
    read_manifest_bytes,
    verify_manifest_key_signature,
    verify_manifest_signature,
)
from chutes_attest.verifier import Check, verify_instance
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)
# emoji=False: Rich would otherwise replace ``:name:`` codes in served text (a validator-chosen
# ``config_id`` of ``cfg:cross_mark:x`` is not an emoji), even with markup off.
console = Console(emoji=False)
err_console = Console(stderr=True, emoji=False)


@app.callback()
def _main() -> None:
    """Verify a Chutes TDX or SEV-SNP instance yourself. See `verify --help`."""
    # Present so typer keeps `verify` as a named subcommand (a single command would otherwise
    # become the implicit root: `chutes-attest --host ...` instead of `chutes-attest verify`).


@app.command()
def verify(
    host: str = typer.Option(
        ..., help="Instance host/IP presenting the attestation TLS endpoint."
    ),
    port: int = typer.Option(8443, help="Attestation TLS port on the instance."),
    manifest: Optional[str] = typer.Option(
        None,
        help="Path to the expected-measurements manifest (JSON). Required to verify image identity.",
    ),
    nonce: Optional[str] = typer.Option(
        None,
        help="64-hex-char (32-byte) nonce. A fresh random one is generated when omitted.",
    ),
    allow_advisories: bool = typer.Option(
        False,
        help=(
            "Accept exactly Intel's three 'Needed' TCB statuses (SWHardeningNeeded, "
            "ConfigurationNeeded, ConfigurationAndSWHardeningNeeded); still reported. "
            "Advisory ids additionally need --accept-advisory-id."
        ),
    ),
    accept_advisory_id: Optional[List[str]] = typer.Option(
        None,
        "--accept-advisory-id",
        help=(
            "Intel security advisory id to tolerate (repeatable). A report listing any "
            "advisory not named here fails `advisories`. Receipt mode reads the intent's "
            "accepted_advisory_ids instead."
        ),
    ),
    tdx_collateral_source: Optional[str] = typer.Option(
        None,
        help=(
            "TDX collateral source: intel-pcs (default), phala-pccs or an https:// PCCS URL "
            "(else TDX_COLLATERAL_SOURCE); an invalid value exits 2 before any connection. "
            "Stale collateral, or a source that cannot be reached or fails (timeout, HTTP 429 "
            "or 5xx), is never a verdict against the TD: manifest mode exits 2 "
            "(could not complete), receipt mode reports a failing runtime_evidence row "
            "(NOT VERIFIED)."
        ),
    ),
    timeout: float = typer.Option(30.0, help="Per-request timeout (seconds)."),
    crl_outage_grace_seconds: int = typer.Option(
        0,
        min=0,
        max=3600,
        help=(
            "Permit an authenticated AMD CRL past nextUpdate only after a KDS transport "
            "outage, capped at 3600 seconds (default: fail closed immediately)."
        ),
    ),
    save_cert: Optional[str] = typer.Option(
        None,
        help="On success, write the pinned attested TLS certificate (PEM) to this path.",
    ),
    receipt: Optional[str] = typer.Option(
        None, help="Customer-approved release receipt JSON."
    ),
    intent: Optional[str] = typer.Option(
        None, help="Customer-authored verification intent JSON."
    ),
    receipt_key: Optional[str] = typer.Option(
        None, help="Trusted receipt signing public key."
    ),
    provenance_key: Optional[str] = typer.Option(
        None, help="Trusted build provenance public key."
    ),
    l0_publisher_keys: Optional[str] = typer.Option(
        None,
        help=(
            "Trusted publisher keys of L0, the signed host image that boots a bare-metal host "
            "(chutes.l0-publisher-keys v1). Required in receipt mode: every receipt carries an "
            "L0 publication."
        ),
    ),
    transparency_checkpoint: Optional[str] = typer.Option(
        None, help="Saved receipt-log checkpoint."
    ),
    transparency_entries: Optional[str] = typer.Option(
        None, help="Receipt-log consistency entries JSON (up to 4 MiB)."
    ),
    save_checkpoint: Optional[str] = typer.Option(
        None,
        help=(
            "Receipt mode: after a VERIFIED run whose receipt-log chain verified, write the "
            "newest verified checkpoint here (use it as --transparency-checkpoint next time)."
        ),
    ),
    evidence_url: Optional[str] = typer.Option(
        None, help="HTTPS validator evidence relay URL."
    ),
    evidence_api_key_env: Optional[str] = typer.Option(
        None,
        help=(
            "Receipt mode with --evidence-url: read the relay's API key from environment "
            "variable NAME and send it only on the relay request (Authorization: Bearer), "
            "never to the instance and never printed. It must be an unrestricted API key of "
            "an account with access to the chute."
        ),
    ),
    serving_port: Optional[int] = typer.Option(
        None,
        min=1,
        max=65535,
        help=(
            "Receipt mode: also connect to this port and require its TLS leaf to be the "
            "attested serving key (serving_tls)."
        ),
    ),
    release_status: Optional[str] = typer.Option(
        None,
        help=(
            "Receipt mode, a direct development bundle only (its envelope carries no "
            "release_status): active, superseded or retired, as read from GET "
            "/releases/receipts/by-release/{release_id}/status; judged by the release_active "
            "rule. It never overrides a relayed status: refused with --evidence-url."
        ),
    ),
    save_serving_cert: Optional[str] = typer.Option(
        None,
        help=(
            "Receipt mode: on success, write the attested serving certificate (PEM) here; "
            "pin every data-plane connection to it."
        ),
    ),
    require_isolated: Optional[int] = typer.Option(
        None,
        min=1,
        max=65535,
        help=(
            "Receipt mode: require the statement to name isolation for this integrated "
            "subnet's netuid (workload.isolated_netuid; the isolation_intent row). Merged into "
            "the intent; an intent pinning another netuid exits 2 before any connection."
        ),
    ),
    expected_spki_sha256: Optional[str] = typer.Option(
        None,
        help=(
            "Require the pinned agent key (manifest mode: the attestation TLS key; receipt "
            "mode: the statement's agent key) to have this SPKI sha256 (expected_spki)."
        ),
    ),
    require_receipt: bool = typer.Option(
        False, help="Require a receipt and explicit intent."
    ),
    # Mandatory manifest signature: exactly one cosign mode (keyless or key).
    manifest_bundle: Optional[str] = typer.Option(
        None,
        help=(
            "Keyless mode: cosign bundle for the manifest; verifies its sigstore signature "
            "and Rekor inclusion (with --manifest-identity and --manifest-oidc-issuer)."
        ),
    ),
    manifest_identity: Optional[str] = typer.Option(
        None,
        help="Expected cosign certificate identity (e.g. the publishing workflow).",
    ),
    manifest_oidc_issuer: Optional[str] = typer.Option(
        None, help="Expected cosign certificate OIDC issuer."
    ),
    manifest_signature: Optional[str] = typer.Option(
        None,
        help=(
            "Key mode: detached cosign signature of the manifest, verified with "
            "--manifest-key. Key mode does NOT check the Rekor transparency log."
        ),
    ),
    manifest_key: Optional[str] = typer.Option(
        None, help="Key mode: the trusted cosign public key of the manifest publisher."
    ),
    require_gpu: bool = typer.Option(
        False,
        help=(
            "Require native NVIDIA GPU verification: a manifest without a gpu block FAILs "
            "nvidia_evidence (receipt mode: the result must carry a GPU placement binding)."
        ),
    ),
    expected_binding: Optional[str] = typer.Option(
        None,
        help=(
            "JSON file with the expected GPU placement binding; any other attested binding "
            "(or none) is NOT VERIFIED (exit 1)."
        ),
    ),
    owner_token_env: Optional[str] = typer.Option(
        None,
        help=(
            "Manifest mode, GPU manifest: read the placement owner's token (the "
            "provision_token field of the instance's connection details) from environment "
            "variable NAME. "
            "It is presented only on the GPU owner-evidence request, after every earlier "
            "check passed, and is never printed."
        ),
    ),
    gcp_identity: Optional[str] = typer.Option(
        None,
        help=(
            "JSON file with your exact GCE instance identity: expected_project_id, "
            "expected_zone, expected_instance_id (optional expected_project_number, "
            "expected_instance_name). Required for a GCP SEV-SNP manifest (its Google-signed "
            "vTPM AK must name exactly this instance); refused for GCP TDX, whose instance the "
            "instance identity token (--model-a-identity) names and Google's provenance checks."
        ),
    ),
    model_a_identity: Optional[str] = typer.Option(
        None,
        help=(
            "Manifest mode: file holding the validator-signed instance identity token (the "
            "model_a_identity field of the instance's connection details). Required for, and "
            "accepted only with, a "
            "GCP TDX manifest naming gcp_tdx.identity_key_ids: verified under those launch key "
            "ids and bound to the attested TLS key, it names the GCE instance, and Google's "
            "provenance must vouch for it (MR_OWNER = SHA-384 of its PZID, the quote's host a "
            "Google host in its region)."
        ),
    ),
) -> None:
    receipt_mode = require_receipt or any(
        value is not None
        for value in (
            receipt,
            intent,
            receipt_key,
            provenance_key,
            l0_publisher_keys,
            transparency_checkpoint,
            transparency_entries,
            evidence_url,
            save_checkpoint,
        )
    )
    expected_gpu_binding = _load_expected_binding(expected_binding)
    expected_spki = _expected_spki(expected_spki_sha256)
    tdx_collateral_source = _collateral_source(tdx_collateral_source)
    owner_token = None
    if owner_token_env is not None:
        # The variable's name on argv, never the value (argv is visible to other users).
        if receipt_mode:
            err_console.print(
                "[red]--owner-token-env: the owner token is used only by manifest "
                "verification of a GPU manifest[/red]"
            )
            raise typer.Exit(code=2)
        owner_token = os.environ.get(owner_token_env, "")
        if not owner_token:
            err_console.print(
                f"[red]--owner-token-env: environment variable {owner_token_env} is unset "
                "or empty[/red]"
            )
            raise typer.Exit(code=2)
    if model_a_identity is not None and receipt_mode:
        # Receipt mode does not admit a GCP TDX instance's non-zero MROWNER.
        err_console.print(
            "[red]--model-a-identity: manifest mode only[/red] (receipt mode admits no GCP TDX "
            "MROWNER binding)"
        )
        raise typer.Exit(code=2)
    model_a_token = _load_model_a_identity(model_a_identity)
    if not receipt_mode:
        receipt_only = [
            flag
            for flag, value in (
                ("--serving-port", serving_port),
                ("--save-serving-cert", save_serving_cert),
                ("--evidence-api-key-env", evidence_api_key_env),
                ("--release-status", release_status),
                ("--require-isolated", require_isolated),
            )
            if value is not None
        ]
        if receipt_only:
            err_console.print(
                f"[red]{', '.join(receipt_only)}: receipt mode only[/red] (the serving leaf "
                "and the relay are part of the signed runtime statement's verification)"
            )
            raise typer.Exit(code=2)
    loaded_manifest: Optional[MeasurementManifest] = None
    if manifest and not receipt_mode:
        # Fail closed, before any network I/O: a manifest is trusted only once exactly one
        # cosign mode has verified its signature. There is no unsigned escape: an unsigned
        # manifest only proves that the TD matches numbers the caller supplied.
        keyless = (manifest_bundle, manifest_identity, manifest_oidc_issuer)
        keyed = (manifest_signature, manifest_key)
        keyless_mode = all(keyless) and not any(keyed)
        key_mode = all(keyed) and not any(keyless)
        if not (keyless_mode or key_mode):
            err_console.print(
                "[red]a signed manifest is required: choose exactly one cosign mode[/red] -- "
                "--manifest-bundle with --manifest-identity and --manifest-oidc-issuer "
                "(keyless, Rekor-logged), or --manifest-signature with --manifest-key (key "
                "mode, which does not check Rekor). An unsigned manifest is not an "
                "independent image-trust root."
            )
            raise typer.Exit(code=2)
        # The manifest is read ONCE: cosign verifies a private copy of exactly these bytes and
        # the parser reads the same bytes, so a writer of the caller's path (shared, network
        # mounted, a FIFO) cannot swap an unsigned manifest in between.
        try:
            data = read_manifest_bytes(manifest)
            with private_manifest_copy(data) as private_manifest:
                try:
                    if key_mode:
                        verify_manifest_key_signature(
                            private_manifest, manifest_signature, manifest_key
                        )
                        console.print(
                            "[green]manifest signature verified (cosign key mode; Rekor "
                            "NOT checked)[/green]"
                        )
                    else:
                        verify_manifest_signature(
                            private_manifest,
                            manifest_bundle,
                            manifest_identity,
                            manifest_oidc_issuer,
                        )
                        console.print(
                            "[green]manifest signature verified (cosign keyless/rekor)"
                            "[/green]"
                        )
                except ManifestSignatureError as exc:
                    raise ManifestSignatureError(
                        str(exc).replace(str(private_manifest), manifest)
                    ) from None
            loaded_manifest = MeasurementManifest.model_validate_json(data)
        except ManifestSignatureError as exc:
            err_console.print(
                "[red]manifest signature verification failed:[/red] "
                + console_text(exc)
            )
            raise typer.Exit(code=2)
        except (OSError, ValueError) as exc:
            err_console.print("[red]invalid manifest:[/red] " + console_text(exc))
            raise typer.Exit(code=2)

    try:
        if receipt_mode:
            # Every receipt carries its L0 publication (the signed host image manifest), so the
            # L0 publisher registry you approve is a required input, checked before any connection.
            if not all(
                (receipt, intent, receipt_key, provenance_key, l0_publisher_keys)
            ):
                raise ValueError(
                    "--receipt requires --intent, --receipt-key, --provenance-key and "
                    "--l0-publisher-keys"
                )
            if accept_advisory_id:
                raise ValueError(
                    "--accept-advisory-id is manifest-mode only; receipt mode reads the "
                    "intent's accepted_advisory_ids"
                )
            if gcp_identity:
                raise ValueError(
                    "--gcp-identity is manifest-mode only; receipt mode reads the intent's "
                    "gcp_identity"
                )
            if release_status is not None:
                # Checked before any connection: a relayed envelope carries its
                # own status, which a caller-supplied value never overrides.
                if release_status not in ("active", "superseded", "retired"):
                    raise ValueError(
                        "--release-status must be active, superseded or retired"
                    )
                if evidence_url:
                    raise ValueError(
                        "--release-status applies only to a direct bundle: a relayed "
                        "envelope (--evidence-url) carries its own release status"
                    )
            evidence_headers = None
            if evidence_api_key_env is not None:
                # Checked before any connection; the key is never echoed.
                if not evidence_url:
                    raise ValueError("--evidence-api-key-env requires --evidence-url")
                key = bearer_credential(evidence_api_key_env, "--evidence-api-key-env")
                evidence_headers = {"Authorization": f"Bearer {key}"}
            from chutes_attest.intent import VerificationIntent, load_intent
            from chutes_attest.receipt import (
                load_receipt,
                load_transparency_checkpoint,
                load_transparency_entries,
            )
            from chutes_attest.runtime_verifier import verify_instance_v2

            checkpoint = (
                load_transparency_checkpoint(transparency_checkpoint)
                if transparency_checkpoint
                else None
            )
            entries = (
                load_transparency_entries(transparency_entries)
                if transparency_entries
                else None
            )
            loaded_intent = load_intent(intent)
            if require_isolated is not None:
                # Merged into the loaded intent by re-validation, before any
                # connection; a conflicting pin is refused, never overridden.
                pinned = loaded_intent.isolated_netuid
                if pinned is not None and pinned != require_isolated:
                    raise ValueError(
                        f"--require-isolated {require_isolated} conflicts with the intent's "
                        f"isolated_netuid {pinned}"
                    )
                loaded_intent = VerificationIntent.model_validate(
                    {**loaded_intent.model_dump(), "isolated_netuid": require_isolated}
                )
            result = asyncio.run(
                verify_instance_v2(
                    host,
                    port,
                    intent=loaded_intent,
                    receipts=[load_receipt(receipt)],
                    receipt_pubkey=receipt_key,
                    provenance_pubkey=provenance_key,
                    l0_publisher_registry=l0_publisher_keys,
                    transparency_checkpoint=checkpoint,
                    transparency_entries=entries,
                    evidence_url=evidence_url,
                    evidence_headers=evidence_headers,
                    nonce=nonce,
                    serving_port=serving_port,
                    allow_advisories=allow_advisories,
                    timeout=timeout,
                    crl_outage_grace_seconds=crl_outage_grace_seconds,
                    tdx_collateral_source=tdx_collateral_source,
                    release_status=release_status,
                )
            )
        else:
            expected_gcp_identity = (
                _load_gcp_identity(gcp_identity) if gcp_identity else None
            )
            result = asyncio.run(
                verify_instance(
                    host=host,
                    port=port,
                    manifest=loaded_manifest,
                    nonce=nonce,
                    allow_advisories=allow_advisories,
                    timeout=timeout,
                    crl_outage_grace_seconds=crl_outage_grace_seconds,
                    accepted_advisory_ids=tuple(accept_advisory_id or ()),
                    tdx_collateral_source=tdx_collateral_source,
                    expected_gcp_identity=expected_gcp_identity,
                    require_gpu=require_gpu,
                    owner_token=owner_token,
                    model_a_identity=model_a_token,
                )
            )
    except (
        Exception
    ) as exc:  # network/parse/verification errors -> clean failure, not a traceback
        err_console.print(
            "[red]verification could not complete:[/red] " + console_text(exc)
        )
        raise typer.Exit(code=2)

    if expected_spki is not None:
        pinned = getattr(result, "pinned_cert_pubkey_sha256", None)
        matches = pinned is not None and pinned.lower() == expected_spki
        result.checks.append(
            Check(
                "expected_spki",
                matches,
                detail=(
                    "the pinned agent key is the expected one"
                    if matches
                    else f"expected {expected_spki[:16]}..., pinned {str(pinned)[:16]}..."
                ),
            )
        )
        result.passed = result.passed and matches

    table = Table(title=f"Attestation of {host}:{port}", show_lines=False)
    table.add_column("check", style="bold")
    table.add_column("result")
    table.add_column("detail", overflow="fold")
    for check in result.checks:
        if getattr(check, "skipped", False):
            mark = "[yellow]SKIPPED[/yellow]"
        else:
            mark = "[green]PASS[/green]" if check.passed else "[red]FAIL[/red]"
        # A detail can carry served text (an evidence field, a library error): never markup.
        table.add_row(
            check.name, mark, console_text(check.detail or "", keep_newlines=True)
        )
    console.print(table)
    # The tri-state per trust root (verified / partial / failed).
    roots = getattr(result, "trust_root_status", None)
    if roots:
        console.print(
            "Trust roots: "
            + ", ".join(f"{name}={state}" for name, state in sorted(roots.items()))
        )
        reproduced = getattr(result, "reproduced_bare_metal", False)
        provider_dependent = getattr(result, "provider_dependent", False)
        console.print(
            f"Reproduced bare-metal guest: {reproduced}; "
            f"provider-dependent components: {provider_dependent}"
        )

    if result.quote is not None:
        console.print(
            f"TDX status: [bold]{result.tdx_status}[/bold]"
            + (
                f"  advisories: {', '.join(result.advisory_ids)}"
                if result.advisory_ids
                else ""
            )
        )
        console.print(f"MRTD:  {result.quote.mrtd}")
        for name, value in result.quote.rtmrs.items():
            console.print(f"{name.upper()}: {value}")
        console.print(f"pinned TLS pubkey sha256: {result.pinned_cert_pubkey_sha256}")
    identity = getattr(result, "gcp_instance_identity", None)
    if identity:
        console.print(
            "GCE instance identity (Google-signed AK): " + console_text(identity)
        )
    # Validator-chosen claims, verified under the manifest's launch key ids: JSON, no markup.
    model_a = getattr(result, "model_a_identity", None)
    if model_a:
        console.print(
            "validator-signed instance identity (names the instance): "
            + json.dumps(model_a, sort_keys=True),
            markup=False,
        )
    # Google's provenance of that instance (registry text: JSON, no markup).
    provenance = getattr(result, "gcp_tdx_provenance", None)
    if provenance:
        console.print(
            "Google TDX provenance (MR_OWNER = SHA-384 of the PZID; the host in Google's "
            "registry): " + json.dumps(provenance, sort_keys=True),
            markup=False,
        )
    serving_spki = getattr(result, "serving_spki_sha256", None)
    if serving_spki:
        console.print(f"attested serving TLS key (spki sha256): {serving_spki}")
    e2e_pubkey = getattr(result, "e2e_pubkey", None)
    if e2e_pubkey:
        console.print(
            "attested E2E key sha256: "
            + hashlib.sha256(e2e_pubkey.encode()).hexdigest()
        )
    # Validator-chosen statement fields: JSON (control characters escaped), never markup.
    placement = getattr(result, "placement_identity", None)
    if placement:
        console.print(
            "attested placement identity: " + json.dumps(placement, sort_keys=True),
            markup=False,
        )
    binding = getattr(result, "gpu_placement_binding", None)
    if binding is not None:
        console.print(
            "attested GPU placement binding: " + json.dumps(binding, sort_keys=True),
            markup=False,
        )
    binding_ok = expected_gpu_binding is None or binding == expected_gpu_binding
    if not binding_ok:
        err_console.print(
            "[red]the attested GPU placement binding does not match --expected-binding[/red]"
        )
    gpu_ok = not (receipt_mode and require_gpu and binding is None)
    if not gpu_ok:
        err_console.print(
            "[red]--require-gpu: the verified result carries no GPU placement binding[/red]"
        )

    if result.passed and binding_ok and gpu_ok:
        console.print(
            Panel.fit(
                verified_panel_text(result),
                border_style="green",
            )
        )
        if save_cert and result.pinned_cert_pem:
            with open(save_cert, "w") as handle:
                handle.write(result.pinned_cert_pem)
            console.print(f"pinned attested certificate written to {save_cert}")
        if save_checkpoint:
            _save_checkpoint(
                save_checkpoint, getattr(result, "transparency_checkpoint", None)
            )
        serving_pem = getattr(result, "serving_certificate_pem", None)
        if save_serving_cert and serving_pem:
            with open(save_serving_cert, "w") as handle:
                handle.write(serving_pem)
            console.print(
                f"attested serving certificate written to {save_serving_cert}: pin every "
                "data-plane connection to it"
            )
            # The verified statement's config_id (set with the serving leaf once the
            # statement verified): the only name a printed command may carry.
            verified_config_id = (placement or {}).get("config_id")
            _print_serving_pin_command(
                serving_pem, save_serving_cert, host, serving_port, verified_config_id
            )
        raise typer.Exit(code=0)

    err_console.print(
        Panel.fit(
            "[bold red]NOT VERIFIED[/bold red] - do not trust this instance with secrets.",
            border_style="red",
        )
    )
    raise typer.Exit(code=1)


@app.command("e2e-keys")
def e2e_keys_command(
    api_base: str = typer.Option(..., help="The validator API origin (https://...)."),
    chute_id: Optional[str] = typer.Option(
        None,
        help=(
            "The chute whose instances to verify: required in file mode. With --serve, "
            "optional: given, the sidecar answers only for this chute (any other is refused "
            "without verifying); omitted, it answers for every chute the proxy names."
        ),
    ),
    intent: str = typer.Option(..., help="Customer-authored verification intent JSON."),
    receipt: List[str] = typer.Option(
        ..., help="An approved release receipt JSON (repeatable)."
    ),
    receipt_key: str = typer.Option(..., help="Trusted receipt signing public key."),
    provenance_key: str = typer.Option(
        ..., help="Trusted build provenance public key."
    ),
    l0_publisher_keys: Optional[str] = typer.Option(
        None,
        help=(
            "Customer-approved publisher keys of L0, the signed host image that boots a "
            "bare-metal host (chutes.l0-publisher-keys v1). Required: every receipt carries an "
            "L0 publication."
        ),
    ),
    api_key_env: str = typer.Option(
        "CHUTES_API_KEY",
        help=(
            "Environment variable holding the API key sent (Bearer) to the API origin "
            "only: the listing and the evidence relay. Never printed."
        ),
    ),
    transparency_checkpoint: Optional[str] = typer.Option(
        None, help="Saved receipt-log checkpoint."
    ),
    transparency_entries: Optional[str] = typer.Option(
        None, help="Receipt-log consistency entries JSON (up to 4 MiB)."
    ),
    max_age: int = typer.Option(
        900, min=1, max=86400, help="Seconds an entry stays valid (valid_until)."
    ),
    rounds: int = typer.Option(
        3,
        min=1,
        max=20,
        help=(
            "Listings to union (each lists a random sample of at most five instances "
            "and mints nonces): the file is best effort."
        ),
    ),
    out: Optional[str] = typer.Option(
        None, help="File mode: write the chutes.e2e-verified-keys.v1 document here."
    ),
    serve: bool = typer.Option(
        False, help="Sidecar mode: answer GET /verify on --socket (verify on demand)."
    ),
    socket: Optional[str] = typer.Option(None, help="Sidecar Unix socket path."),
    refresh_seconds: int = typer.Option(
        60, min=1, max=3600, help="Sidecar: seconds a refusal is cached."
    ),
    timeout: float = typer.Option(120.0, help="Per-instance verification timeout."),
) -> None:
    """Verify a chute's instances through the evidence relay and publish only their attested
    E2E keys for e2ee-proxy (file mode, or the --serve sidecar)."""
    from chutes_attest import e2e_keys
    from chutes_attest.intent import load_intent
    from chutes_attest.receipt import (
        load_receipt,
        load_transparency_checkpoint,
        load_transparency_entries,
    )

    try:
        # Input checks, all before any request.
        if not l0_publisher_keys:
            raise ValueError(
                "--l0-publisher-keys is required: every receipt carries an L0 publication"
            )
        if serve == (out is not None) or (serve and not socket):
            raise ValueError("choose file mode (--out FILE) or --serve --socket PATH")
        if chute_id is not None and not chute_id:
            # e.g. an unset "$CHUTE_ID": never a sidecar bound to no chute (both modes).
            raise ValueError("--chute-id must not be empty")
        if not serve and not chute_id:
            raise ValueError("--chute-id is required in file mode (--out FILE)")
        api_key = bearer_credential(api_key_env, "--api-key-env")
        e2e_keys.api_origin(api_base)
        trust = e2e_keys.TrustInputs(
            intent=load_intent(intent),
            receipts=[load_receipt(path) for path in receipt],
            receipt_pubkey=receipt_key,
            provenance_pubkey=provenance_key,
            l0_publisher_registry=l0_publisher_keys,
            transparency_checkpoint=(
                load_transparency_checkpoint(transparency_checkpoint)
                if transparency_checkpoint
                else None
            ),
            transparency_entries=(
                load_transparency_entries(transparency_entries)
                if transparency_entries
                else None
            ),
            timeout=timeout,
            max_age=max_age,
        )
    except Exception as exc:
        err_console.print("[red]e2e-keys could not start:[/red] " + console_text(exc))
        raise typer.Exit(code=2)

    if serve:
        asyncio.run(
            _serve_e2e_keys(
                e2e_keys,
                api_base,
                api_key,
                trust,
                socket,
                refresh_seconds,
                timeout,
                chute_id,
            )
        )
        raise typer.Exit(code=0)

    async def run():
        async with e2e_keys.api_client(api_base, api_key, timeout=timeout) as client:
            return await e2e_keys.collect(client, chute_id, trust, rounds=rounds)

    try:
        document, refused = asyncio.run(run())
    except e2e_keys.EvidenceV2Disabled as exc:
        e2e_keys.write_document(
            out,
            {
                "schema": e2e_keys.SCHEMA,
                "chute_id": chute_id,
                "verified_at": e2e_keys.iso_z(datetime.now(timezone.utc)),
                "instances": {},
            },
        )
        err_console.print(
            f"[red]evidence v2 disabled: nothing verified[/red] ({console_text(exc)}); "
            f"{out} now lists no instance, so the proxy refuses E2E requests"
        )
        raise typer.Exit(code=1)
    except Exception as exc:
        err_console.print(
            "[red]e2e-keys could not complete:[/red] " + console_text(exc)
        )
        raise typer.Exit(code=2)
    e2e_keys.write_document(out, document)
    for instance_id, reason in sorted(refused.items()):
        # Both come from the API's listing and the relayed evidence: inert text only.
        err_console.print(
            f"[yellow]refused[/yellow] {console_text(instance_id)}: "
            + console_text(reason)
        )
    console.print(
        f"{len(document['instances'])} instance(s) verified, {len(refused)} refused; "
        f"written to {out} (best effort over {rounds} listing(s))"
    )
    raise typer.Exit(code=0 if document["instances"] else 1)


async def _serve_e2e_keys(
    module, api_base, api_key, trust, socket_path, refresh, timeout, chute_id=None
):
    async with module.api_client(api_base, api_key, timeout=timeout) as client:
        cache = module.VerifiedKeyCache(
            client, trust, refresh_seconds=refresh, only_chute=chute_id
        )
        server = await module.serve(cache, socket_path)
        console.print(
            f"e2e-keys sidecar listening on {socket_path} "
            + (
                f"(only for chute {console_text(chute_id)})"
                if chute_id
                else "(for every chute the proxy names)"
            )
        )
        async with server:
            await server.serve_forever()


MAX_CONTRACT_BYTES = 16 * 1024 * 1024


@app.command("verify-platform-contract")
def verify_platform_contract_command(
    contract: str = typer.Option(
        ...,
        help=(
            "The platform contract JSON Chutes serves for bring-your-own VM images "
            "(GET /vm/platform-contracts)."
        ),
    ),
    tee: str = typer.Option(..., help="The platform to verify: tdx or sev-snp."),
    receipt_key: str = typer.Option(..., help="Trusted receipt signing public key."),
    provenance_key: str = typer.Option(
        ..., help="Trusted build provenance public key."
    ),
    l0_publisher_keys: Optional[str] = typer.Option(
        None,
        help=(
            "Customer-approved publisher keys of L0, the signed host image that boots a "
            "bare-metal host (chutes.l0-publisher-keys v1); required whenever the receipt "
            "carries an L0 publication (every served one)."
        ),
    ),
    transparency_checkpoint: Optional[str] = typer.Option(
        None, help="Saved receipt-log checkpoint."
    ),
    transparency_entries: Optional[str] = typer.Option(
        None, help="Receipt-log consistency entries JSON (up to 4 MiB)."
    ),
    allow_receipt_without_transparency: bool = typer.Option(
        False,
        help=(
            "Accept a receipt published under transparency mode none; its "
            "receipt_transparency row is SKIPPED (default: refused)."
        ),
    ),
    cosign: str = typer.Option("cosign", help="The cosign binary for provenance."),
) -> None:
    """Verify a platform contract: the platform pins Chutes serves for bring-your-own VM images.

    Verifies the release receipt the contract embeds and requires every served pin to equal exactly
    one entry of the receipt's signed expected_measurements (exit 0 VERIFIED, 1 NOT VERIFIED, 2
    could not complete).
    """
    from chutes_attest.receipt import (
        ReceiptVerificationError,
        _json,
        load_transparency_checkpoint,
        load_transparency_entries,
        verify_platform_contract,
    )

    if tee not in ("tdx", "sev-snp"):
        err_console.print("[red]--tee must be tdx or sev-snp[/red]")
        raise typer.Exit(code=2)
    try:
        with open(contract, "rb") as handle:
            raw = handle.read(MAX_CONTRACT_BYTES + 1)
        if len(raw) > MAX_CONTRACT_BYTES:
            raise ValueError("the contract exceeds 16 MiB")
        document = _json(raw)
        platform = document["platforms"][tee]
        receipt_document = platform["receipt_document"]
        if receipt_document.get("l0") is not None and not l0_publisher_keys:
            raise ValueError(
                "the receipt carries an L0 publication: --l0-publisher-keys is required"
            )
        checkpoint = (
            load_transparency_checkpoint(transparency_checkpoint)
            if transparency_checkpoint
            else None
        )
        entries = (
            load_transparency_entries(transparency_entries)
            if transparency_entries
            else None
        )
    except Exception as exc:  # input errors: no verdict
        err_console.print(
            "[red]verification could not complete:[/red] " + console_text(exc)
        )
        raise typer.Exit(code=2)
    try:
        result = verify_platform_contract(
            document,
            tee,
            receipt_pubkey=receipt_key,
            provenance_pubkey=provenance_key,
            l0_publisher_registry=l0_publisher_keys,
            transparency_checkpoint=checkpoint,
            transparency_entries=entries,
            require_transparency=not allow_receipt_without_transparency,
            cosign_binary=cosign,
        )
    except ReceiptVerificationError as exc:
        # The message can quote served contract fields (a pin's name): inert text only.
        err_console.print(f"[red]{console_text(exc)}[/red]")
        err_console.print(
            Panel.fit(
                "[bold red]NOT VERIFIED[/bold red] - the platform contract's receipt or "
                "served pins do not verify.",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)
    except Exception as exc:
        err_console.print(
            "[red]verification could not complete:[/red] " + console_text(exc)
        )
        raise typer.Exit(code=2)
    table = Table(title=f"Platform contract {tee}", show_lines=False)
    table.add_column("check", style="bold")
    table.add_column("result")
    for name, state in result["checks"].items():
        table.add_row(
            name,
            "[yellow]SKIPPED[/yellow]" if state == "skipped" else "[green]PASS[/green]",
        )
    console.print(table)
    # The signed release identity the receipt is bound to (channel, release and compute type
    # equal the contract's labels; tee_type the verified platform), so the owner sees which
    # channel's and release's receipt verified: one JSON line without markup, never wrapped.
    signed_document = platform["receipt_document"]
    console.print(
        "signed release identity: "
        + json.dumps(
            {
                field: signed_document.get(field)
                for field in ("channel", "release_id", "tee_type", "compute_type")
            },
            sort_keys=True,
        ),
        markup=False,
        soft_wrap=True,
    )
    console.print(
        Panel.fit(
            f"[bold green]VERIFIED[/bold green] - receipt {platform['receipt_id']} and "
            f"{len(platform['pins'])} served pin(s) of the {tee} platform.",
            border_style="green",
        )
    )
    raise typer.Exit(code=0)


def _save_checkpoint(path: str, checkpoint: Optional[dict]) -> None:
    """Write the newest verified receipt-log checkpoint (only after a VERIFIED run)."""
    if checkpoint is None:
        console.print(
            "[yellow]no receipt-log checkpoint was verified (transparency SKIPPED); "
            f"{path} was not written[/yellow]"
        )
        return
    import tempfile

    target = Path(path)
    handle, temporary = tempfile.mkstemp(
        prefix=".checkpoint-", dir=target.parent if str(target.parent) else "."
    )
    try:
        with os.fdopen(handle, "w", encoding="ascii") as stream:
            stream.write(json.dumps(checkpoint, sort_keys=True, indent=2) + "\n")
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    console.print(
        f"newest verified checkpoint (log index {checkpoint['log_index']}) written to "
        f"{path}"
    )


# A bearer credential read from the environment: one token of visible ASCII (checked with a full
# match; surrounding whitespace is stripped first). A value with an internal CR/LF, space, control
# or non-ASCII character is refused before any request, so no transport error can echo it.
BEARER_CREDENTIAL_RE = re.compile(r"[\x21-\x7e]{1,4096}")


def bearer_credential(env_name: str, flag: str) -> str:
    """The credential in environment variable ``env_name``; the error text never contains it."""
    value = os.environ.get(env_name, "").strip()
    if not value:
        raise ValueError(f"{flag}: environment variable {env_name} is unset or empty")
    if not BEARER_CREDENTIAL_RE.fullmatch(value):
        raise ValueError(
            f"{flag}: the value of environment variable {env_name} is not one token of "
            "visible ASCII characters (at most 4096); refused before any request"
        )
    return value


def console_text(value, *, keep_newlines: bool = False) -> str:
    """``value`` as inert console text for a Rich ``print`` or table cell.

    Text chosen by the API, the validator, an attested document or a certificate must never act
    on the console: every non-printable character (ESC, CR, a bidi override, ...; a newline too,
    unless ``keep_newlines``) is shown as its backslash escape, so no OSC 8 hyperlink, OSC 52
    clipboard write or forged transcript line reaches the terminal, and Rich markup is escaped,
    so no ``[link=...]`` tag, style or stray closing tag is interpreted.
    """
    text = "".join(
        (
            char
            if char.isprintable() or (keep_newlines and char == "\n")
            else char.encode("unicode_escape").decode("ascii")
        )
        for char in str(value)
    )
    return escape(text)


def serving_leaf_dns_names(pem: str) -> List[str]:
    """The DNS names the attested serving leaf answers to (its subject alternative names).

    The workload leaf names only ``chute-<config_id>`` and no IP address, so a data-plane
    client must connect by that name for the saved leaf to pin the session.
    """
    from cryptography import x509

    try:
        certificate = x509.load_pem_x509_certificate(pem.encode())
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except (ValueError, x509.ExtensionNotFound):
        return []
    return list(names.get_values_for_type(x509.DNSName))


# The only serving-leaf name the CLI turns into a copy-paste command: a plain DNS label (letters,
# digits, inner hyphens) behind the "chute-" prefix. config_id is assigned by the validator, which
# this tool does not trust, and has no character grammar of its own (the statement bounds only
# its length), so a name outside this grammar is never printed as a command.
PLAIN_SERVING_NAME_RE = re.compile(
    r"chute-[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
)
SERVING_NAME_WARNING = (
    "the serving leaf's name is not a plain DNS name equal to chute-<config_id>; no command "
    "is printed. Never type or paste that name (or its config_id) into a command; treat this "
    "placement as suspect -- if a connection is still wanted, pin serving_spki_sha256 with a "
    "key-pinning client (see the README)"
)


def serving_pin_command(
    serving_pem: str,
    path: str,
    host: str,
    serving_port: Optional[int],
    config_id: Optional[str],
) -> Optional[str]:
    """The shell-quoted data-plane command pinned to the saved leaf, or None.

    A command exists only when the leaf's only DNS name is ``chute-<config_id>`` of the
    verified statement AND a plain DNS name (``PLAIN_SERVING_NAME_RE``); every argument --
    the caller's path and host included -- is quoted with ``shlex.join``.
    """
    if not isinstance(config_id, str):
        return None
    name = f"chute-{config_id}"
    if serving_leaf_dns_names(serving_pem) != [name]:
        return None
    if not PLAIN_SERVING_NAME_RE.fullmatch(name):
        return None
    port = str(serving_port) if serving_port is not None else "<port>"
    address = f"[{host}]" if ":" in host else host
    return shlex.join(
        [
            "curl",
            "--cacert",
            path,
            "--resolve",
            f"{name}:{port}:{address}",
            f"https://{name}:{port}/",
        ]
    )


def _print_serving_pin_command(
    serving_pem: str,
    path: str,
    host: str,
    serving_port: Optional[int],
    config_id: Optional[str],
) -> None:
    """Print a data-plane command pinned to the saved leaf (connect by the leaf's name), or
    one warning and no command when the name is not the verified plain DNS name. Output
    hygiene only: the verification verdict is unchanged."""
    command = serving_pin_command(serving_pem, path, host, serving_port, config_id)
    if command is None:
        console.print(f"[yellow]{SERVING_NAME_WARNING}[/yellow]")
        return
    console.print(
        f"the serving leaf names chute-{config_id}, not the instance address: connect by "
        "that name:",
        markup=False,
        highlight=False,
    )
    # One line, never wrapped by the console, so a copy-paste is exactly this command.
    console.print(command, markup=False, highlight=False, emoji=False, soft_wrap=True)


def _collateral_source(value: Optional[str]) -> str:
    """The TDX collateral source (explicit, else TDX_COLLATERAL_SOURCE, else intel-pcs),
    validated before any network I/O whatever the TEE turns out to be."""
    from chutes_attest.tdx_verify import resolve_collateral_source

    try:
        return resolve_collateral_source(value)
    except ValueError as exc:
        err_console.print(
            f"[red]--tdx-collateral-source / TDX_COLLATERAL_SOURCE:[/red] {exc}"
        )
        raise typer.Exit(code=2)


def _expected_spki(value: Optional[str]) -> Optional[str]:
    """Validate --expected-spki-sha256 (64 hex) before any network I/O."""
    if value is None:
        return None
    normalized = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", normalized):
        err_console.print("[red]--expected-spki-sha256 must be 64 hex characters[/red]")
        raise typer.Exit(code=2)
    return normalized


def _load_expected_binding(path: Optional[str]) -> Optional[dict]:
    """Read --expected-binding FILE (a JSON object) before any network I/O."""
    if path is None:
        return None
    try:
        raw = Path(path).read_bytes()
        if len(raw) > 65536:
            raise ValueError("the file exceeds 64 KiB")
        binding = json.loads(raw)
        if not isinstance(binding, dict) or not binding:
            raise ValueError("expected a nonempty JSON object")
    except (OSError, ValueError) as exc:
        err_console.print(f"[red]invalid --expected-binding file:[/red] {exc}")
        raise typer.Exit(code=2)
    return binding


def _load_model_a_identity(path: Optional[str]) -> Optional[str]:
    """Read --model-a-identity FILE (one compact JWS, surrounding whitespace stripped) before any
    network I/O; the token's grammar, signature and claims are judged by the verifier.
    """
    from chutes_attest.model_a_identity import MAX_TOKEN_BYTES

    if path is None:
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_TOKEN_BYTES + 64)
        token = raw.decode("ascii").strip()
        if not token:
            raise ValueError("the file is empty")
        if len(token) > MAX_TOKEN_BYTES:
            raise ValueError(f"the token exceeds {MAX_TOKEN_BYTES} bytes")
    except (OSError, ValueError) as exc:
        err_console.print(
            "[red]invalid --model-a-identity file:[/red] " + console_text(exc)
        )
        raise typer.Exit(code=2)
    return token


def _load_gcp_identity(path: str) -> dict:
    from chutes_attest.intent import validate_gcp_identity

    raw = Path(path).read_bytes()
    if len(raw) > 65536:
        raise ValueError("--gcp-identity file exceeds 64 KiB")
    return validate_gcp_identity(json.loads(raw))


def verified_panel_text(result) -> str:
    """The VERIFIED panel; Google instance claims only when they were attested."""
    tee_label = (
        "AMD SEV-SNP"
        if getattr(result, "tee_type", "tdx") == "sev-snp"
        else "Intel TDX"
    )
    text = (
        f"[bold green]VERIFIED[/bold green] - genuine {tee_label} TEE, bound to this channel, "
        "running the expected image."
    )
    identity = getattr(result, "gcp_instance_identity", None)
    if identity:
        instance = "/".join(
            console_text(identity[key]) for key in ("project_id", "zone", "instance_id")
        )
        text += f" (GCP: Google-rooted vTPM, instance {instance})"
    elif getattr(result, "gcp_tdx_provenance", None):
        # Google vouches for the instance the verified instance identity token names.
        provenance = result.gcp_tdx_provenance
        instance = "/".join(
            console_text(provenance[key])
            for key in ("project_number", "zone", "instance_id")
        )
        text += (
            f" (GCP TDX: instance {instance}, Google provenance: MR_OWNER set by Google's host, "
            f"a Google host in {console_text(provenance['registry_zone'])})"
        )
    elif getattr(result, "model_a_identity", None):
        # A verified instance identity token without Google's provenance never passes (the
        # gcp_identity row).
        text += " (GCP TDX: instance NOT vouched for by Google)"
    elif any(
        check.name == "gcp_identity" and getattr(check, "skipped", False)
        for check in result.checks
    ):
        text += " (GCP TDX: instance identity NOT attested)"
    return text


def main() -> None:
    app()


if __name__ == "__main__":
    main()
