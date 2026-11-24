"""Owner-side NVIDIA GPU verification through ``chutes-nvattest``.

chutes-attest runs an external ``chutes-nvattest`` executable and accepts only its result
document version 2: the pinned policy digest and SDK version, every device's
authenticated claims, the device identity ``device_certificate_sha256`` and the multi-GPU
``fabric`` block. chutes-nvattest is not part of this package and is not published; without it on
PATH, GPU verification fails.

- The owner document and the statement bundle carry the TD's ``nvswitch_evidence`` (``[]``
  without switch evidence). A non-empty list runs ``--multi-gpu-mode protected-pcie
  --switch-evidence <file>``, an empty one ``--multi-gpu-mode from-evidence`` (the device-signed
  feature flag selects the ``none`` or ``nvle`` rules; PPCIe, ``0xAA`` or a mix is refused),
  always in a private per-run working directory.
- No verdict (``VerifierUnavailable``): the CLI's exit 2 with exactly one canonical
  ``chutes.nvidia-verification-unavailable`` v1 document for the nonce sent, a result of another
  verifier build (document version, policy digest, SDK version), or a result whose ``fabric``
  block contradicts the request.
- A decided failure: exit 1, any other exit, a CLI still running at its bound, unrecognised
  output, a result outside the exact key sets or value grammar, and every nonce, identity,
  uniqueness or disjointness miss. On the owner path also a device architecture other than the
  one the signed manifest's GPU identifiers pin (``ATTESTED_GPU_ARCHITECTURES``), refused before
  the CLI runs; in receipt mode (``runtime_verifier``) a device architecture other than the one
  the selected launch profile's ``expected_gpus`` pin, compared after the verdict.

The attested multi-GPU mode (``fabric.mode``; ``none`` for a null block) is returned to the caller.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import shutil
import tempfile
from uuid import UUID

from chutes_attest.manifest import ExpectedGpuManifest
from chutes_attest.tdx_verify import VerifierUnavailable

MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_NVSWITCH_ITEMS = 64
# The only banner the pinned remote GPU and switch flows print; the CLI keeps every other line
# off stdout.
_BANNERS = ("**** Attestation Successful ****",)

# The accepted verifier build. The policy pin is the sha256 of chutes-nvattest's
# ``policy/gpu_claims_v3.json`` (policy version 3: every NRAS token verifies through its key's
# ``x5c`` up to the pinned NVIDIA Attestation Service GPU Intermediates 004 and 005, and adds the
# explicit mode ``ppcie-per-gpu``).
NVIDIA_RESULT_SCHEMA = "chutes.nvidia-verification-result"
NVIDIA_RESULT_VERSION = 2
NVATTEST_POLICY_SHA256 = (
    "52db81ae2eee2a4a35910d1e1b946b628a2ec4c3fdf827f3a06fae81e02cce1e"
)
NVATTEST_AUDITED_SDK_VERSION = "2.7.3"
NVIDIA_UNAVAILABLE_SCHEMA = "chutes.nvidia-verification-unavailable"
NVIDIA_UNAVAILABLE_VERSION = 1
# The minimum bound on one CLI run. A GPU-only run (``from-evidence`` included) makes one NRAS
# request; a Protected-PCIe run makes two, whose own per-request bounds sum to about 135 s, so the
# CLI reports an NRAS stall on either request before this bound fires.
GPU_ONLY_BOUND_SECONDS = 110
FABRIC_BOUND_SECONDS = 180

# The architecture every device of a CC-capable GPU identifier must attest: the evidence ``arch``
# that NRAS authenticates (``x-nvidia-gpu-arch-check``) and that ``validate_verifier_result``
# requires the verdict to repeat per device. An identifier without an entry is refused.
ATTESTED_GPU_ARCHITECTURES = {
    "h100": "HOPPER",
    "h100_nvl": "HOPPER",
    "h100_sxm": "HOPPER",
    "h800": "HOPPER",
    "h20": "HOPPER",
    "h200": "HOPPER",
    "b200": "BLACKWELL",
    "b300": "BLACKWELL",
    "pro_6000": "BLACKWELL",
    "rtxpro6000": "BLACKWELL",
}

_SHA256 = re.compile(r"[0-9a-f]{64}")
_HEX = re.compile(r"[0-9a-f]*")
_PDI = re.compile(r"[0-9a-f]{16}")
_SERIAL = re.compile(r"[0-9A-F]{1,64}")
_LEAF_SERIAL = re.compile(r"[0-9]{1,60}")
# The origin grammar ``^https?://[^/?#\s]+$``, as pydantic matches it with Rust's regex,
# whose ``\s`` is Unicode White_Space; Python's ``\s`` also matches U+001C..U+001F, so the set is
# spelled out.
_ORIGIN = re.compile(
    r"https?://[^/?#\t\n\x0b\x0c\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+"
)

# The exact key sets of result v2, one per mode.
_RESULT_KEYS = frozenset(
    {"schema", "version", "nonce", "verifier", "eat", "devices", "fabric"}
)
_VERIFIER_KEYS = frozenset(
    {
        "url_origin",
        "claims_version",
        "policy_sha256",
        "policy_version",
        "sdk_version",
        "local_verifier_version",
    }
)
_EAT_KEYS = frozenset(
    {
        "jwks_origin",
        "kids",
        "signer_x5c_sha256s",
        "iss",
        "exp",
        "overall_result",
        "submods",
        "tokens",
    }
)
_IDENTITY_KEYS = frozenset(
    {
        "attestation_certificate_sha256",
        "evidence_sha256",
        "device_certificate_sha256",
        "device_serial",
        "identity_certificate_cn",
        "leaf_certificate_sha256",
        "leaf_certificate_serial",
    }
)
_DEVICE_KEYS = _IDENTITY_KEYS | {
    "architecture",
    "token_key",
    "claims",
    "bindings",
    "attested_mode",
}
_SWITCH_KEYS = _IDENTITY_KEYS | {
    "token_key",
    "device_pdi",
    "gpu_pdis",
    "protected_pcie_status",
    "lock_status",
    "disabled_ports",
    "claims",
    "bindings",
}
_OPTIONAL_CLAIMS = frozenset({"hwmodel", "ueid", "oemid"})
_CERT_REQUIRED = frozenset({"x-nvidia-cert-status", "x-nvidia-cert-ocsp-status"})
_CERT_OPTIONAL = frozenset(
    {"x-nvidia-cert-revocation-reason", "x-nvidia-cert-expiration-date"}
)
_BINDING_KEYS = frozenset({"hwmodel_matches_identity_cn", "ueid_matches_leaf_serial"})
_MODE_KEYS = frozenset({"feature_flag", "opaque_data_version", "protected_pcie_status"})
_NVLE_KEYS = frozenset({"mode", "gpu_count"})
_PPCIE_KEYS = frozenset({"mode", "switch_url_origin", "eat", "switches", "topology"})
_TOPOLOGY_KEYS = frozenset({"gpu_count", "switch_count", "switch_pdis", "gpu_pdis"})


def gpu_nonce(nonce, spki):
    return hashlib.sha256(
        b"chutes-gpu-owner-v1\0" + bytes.fromhex(nonce) + bytes.fromhex(spki)
    ).hexdigest()


def _validate_placement_binding(binding, spki):
    """Check a GPU placement binding: a container's field set, or an owner VM's
    (``chutes.vm-placement.v2``) with its own identity fields."""
    container = {
        "server_id",
        "config_id",
        "lease_id",
        "lease_generation",
        "host_boot_generation",
        "process_incarnation",
        "cert_spki_sha256",
    }
    owner_vm = {
        "schema",
        "compute_type",
        "server_id",
        "vm_id",
        "artifact_id",
        "launch_generation",
        "mount_declarations_sha256",
        "lease_id",
        "lease_generation",
        "host_boot_generation",
        "process_incarnation",
        "cert_spki_sha256",
    }
    if not isinstance(binding, dict):
        raise ValueError("GPU active placement has invalid boot/lease identity")
    if set(binding) == container:
        generations = ("lease_generation", "host_boot_generation")
        identities = ("server_id", "config_id", "lease_id", "process_incarnation")
    elif (
        set(binding) == owner_vm
        and binding["schema"] == "chutes.vm-placement.v2"
        and binding["compute_type"] == "gpu"
    ):
        generations = ("launch_generation", "lease_generation", "host_boot_generation")
        identities = (
            "server_id",
            "vm_id",
            "artifact_id",
            "lease_id",
            "process_incarnation",
        )
        try:
            if not all(
                isinstance(binding[key], str)
                and str(UUID(binding[key])) == binding[key]
                for key in ("vm_id", "artifact_id", "lease_id", "process_incarnation")
            ):
                raise ValueError("GPU owner VM requires canonical identity UUIDs")
        except (ValueError, AttributeError):
            raise ValueError("GPU owner VM requires canonical identity UUIDs") from None
        if not isinstance(
            binding["mount_declarations_sha256"], str
        ) or not re.fullmatch(r"[a-f0-9]{64}", binding["mount_declarations_sha256"]):
            raise ValueError(
                "GPU owner VM requires its signed mount declaration digest"
            )
    else:
        raise ValueError("GPU active placement has an unsupported identity schema")
    if (
        binding["cert_spki_sha256"] != spki
        or any(type(binding[key]) is not int or binding[key] < 1 for key in generations)
        or any(
            not isinstance(binding[key], str)
            or not 1 <= len(binding[key]) <= 128
            or any(ord(char) < 32 for char in binding[key])
            for key in identities
        )
    ):
        raise ValueError("GPU active placement has invalid boot/lease identity")


def _identifier_architectures(identifiers, what):
    """The NVIDIA architectures ``identifiers`` pin; an identifier without an attested
    architecture, or one that is not a string, is refused (a decided failure)."""
    for identifier in identifiers:
        if (
            not isinstance(identifier, str)
            or identifier not in ATTESTED_GPU_ARCHITECTURES
        ):
            raise ValueError(
                f"{what} {repr(identifier)[:80]} has no attested NVIDIA architecture"
            )
    return {ATTESTED_GPU_ARCHITECTURES[identifier] for identifier in identifiers}


def manifest_architectures(policy):
    """The NVIDIA architectures the signed manifest's GPU identifiers pin; an identifier
    without an attested architecture is refused (a decided failure)."""
    return _identifier_architectures(policy.identifiers, "GPU manifest identifier")


def launch_profile_architectures(profile):
    """The NVIDIA architectures a release receipt's selected launch profile pins: its
    ``expected_gpus``, which the receipt key signs with or without a signed shape. A GPU launch
    profile that names no ``expected_gpus`` (the key absent, null, empty or not a list), or an
    identifier without an attested architecture, is refused."""
    identifiers = profile.get("expected_gpus") if isinstance(profile, dict) else None
    if not isinstance(identifiers, list) or not identifiers:
        raise ValueError(
            "GPU receipt launch profile names no expected_gpus (a non-empty list of GPU "
            "identifiers)"
        )
    return _identifier_architectures(
        identifiers, "GPU receipt launch profile identifier"
    )


def validate_owner_document(document, policy, nonce, spki):
    if (
        not isinstance(document, dict)
        or set(document)
        != {
            "schema",
            "nonce",
            "gpu_nonce",
            "placement_binding",
            "gpu",
            "gpu_uuids",
            "evidence",
            "nvswitch_evidence",
        }
        or document["schema"] != "chutes.gpu-owner-evidence.v1"
    ):
        raise ValueError("GPU owner evidence has an unexpected shape")
    if document["nonce"] != nonce or document["gpu_nonce"] != gpu_nonce(nonce, spki):
        raise ValueError("GPU evidence nonce is not bound to this attested TLS key")
    observed_policy = ExpectedGpuManifest.model_validate(document["gpu"])
    if observed_policy != policy:
        raise ValueError("GPU active profile/shape differs from the signed manifest")
    binding = document["placement_binding"]
    _validate_placement_binding(binding, spki)
    uuids = document["gpu_uuids"]
    if (
        not isinstance(uuids, list)
        or any(not isinstance(item, str) for item in uuids)
        or len(uuids) != policy.count
        or uuids != sorted(set(uuids))
    ):
        raise ValueError("GPU owner evidence device UUID inventory differs")
    evidence = document["evidence"]
    if not isinstance(evidence, list) or len(evidence) != policy.count:
        raise ValueError("GPU evidence does not cover the signed device count")
    gpus = evidence_identities(evidence)
    # The manifest names identifiers as a sorted unique set (no per-device order), so the
    # per-device comparison is set-based: every device's architecture is one the identifiers pin
    # and every pinned architecture is some device's. The verdict check then requires NRAS's
    # authenticated per-device architecture to equal these evidence values.
    if {item["architecture"] for item in gpus} != manifest_architectures(policy):
        raise ValueError(
            "GPU evidence architecture differs from the architecture of the signed "
            "manifest's GPU identifiers"
        )
    # The required switch list of the same fabric run ([] without switch evidence).
    switches = switch_evidence_identities(document["nvswitch_evidence"])
    if {item["attestation_certificate_sha256"] for item in gpus} & {
        item["attestation_certificate_sha256"] for item in switches
    }:
        raise ValueError("NVSwitch evidence repeats a GPU certificate")
    return binding


def evidence_identities(evidence):
    result = []
    for item in evidence:
        if not isinstance(item, dict) or set(item) != {
            "certificate",
            "evidence",
            "arch",
        }:
            raise ValueError("GPU evidence item is not canonical")
        if any(not isinstance(value, str) for value in item.values()):
            raise ValueError("GPU evidence values must be strings")
        cert = base64.b64decode(item["certificate"], validate=True)
        signed = base64.b64decode(item["evidence"], validate=True)
        if not cert or not signed or not 1 <= len(item["arch"]) <= 64:
            raise ValueError("GPU evidence item is incomplete")
        result.append(
            {
                "attestation_certificate_sha256": hashlib.sha256(cert).hexdigest(),
                "evidence_sha256": hashlib.sha256(signed).hexdigest(),
                "architecture": item["arch"],
            }
        )
    result.sort(key=lambda value: value["attestation_certificate_sha256"])
    if len({value["attestation_certificate_sha256"] for value in result}) != len(
        result
    ):
        raise ValueError("GPU evidence repeats a device certificate")
    return result


def switch_evidence_identities(items):
    """The TD's NVSwitch items: at most 64 canonical ``{certificate, evidence}`` items (no
    ``arch``), no repeated certificate or report; ``[]`` without a fabric.
    """
    if not isinstance(items, (list, tuple)) or len(items) > MAX_NVSWITCH_ITEMS:
        raise ValueError("NVSwitch evidence is not a list of at most 64 items")
    result = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"certificate", "evidence"}:
            raise ValueError("NVSwitch evidence item is not canonical")
        if any(not isinstance(value, str) for value in item.values()):
            raise ValueError("NVSwitch evidence values must be strings")
        cert = base64.b64decode(item["certificate"], validate=True)
        signed = base64.b64decode(item["evidence"], validate=True)
        if not cert or not signed:
            raise ValueError("NVSwitch evidence item is incomplete")
        result.append(
            {
                "attestation_certificate_sha256": hashlib.sha256(cert).hexdigest(),
                "evidence_sha256": hashlib.sha256(signed).hexdigest(),
            }
        )
    result.sort(key=lambda value: value["attestation_certificate_sha256"])
    if len({value["attestation_certificate_sha256"] for value in result}) != len(
        result
    ) or len({value["evidence_sha256"] for value in result}) != len(result):
        raise ValueError("NVSwitch evidence repeats a certificate or report")
    return result


def _canonical_document(stdout):
    """The one JSON line of the CLI's stdout; any other line must be the banner."""
    documents = []
    for line in stdout.decode("utf-8", errors="strict").splitlines():
        line = line.strip()
        if line.startswith("{"):
            documents.append(line)
        elif line and not any(line.startswith(prefix) for prefix in _BANNERS):
            raise ValueError("unrecognized NVIDIA verifier output")
    if len(documents) != 1:
        raise ValueError("NVIDIA verifier did not return exactly one verdict")
    return documents[0]


def _unaudited_reason(result):
    """Why a result document is not from the accepted verifier build (``None`` when it is, or
    when it is not a result document at all: the shape check refuses that).
    """
    if not isinstance(result, dict) or result.get("schema") != NVIDIA_RESULT_SCHEMA:
        return None
    version = result.get("version")
    if type(version) is not int or version != NVIDIA_RESULT_VERSION:
        return f"result version {str(version)[:20]}"
    verifier = result.get("verifier")
    if not isinstance(verifier, dict):
        return "no verifier block"
    if verifier.get("policy_sha256") != NVATTEST_POLICY_SHA256:
        return f"policy {str(verifier.get('policy_sha256'))[:64]}"
    for key in ("sdk_version", "local_verifier_version"):
        if verifier.get(key) != NVATTEST_AUDITED_SDK_VERSION:
            return f"{key} {str(verifier.get(key))[:40]}"
    return None


def _exact(value, required, what, optional=frozenset()):
    if not isinstance(value, dict) or not required <= set(value) <= required | optional:
        raise ValueError(f"NVIDIA verdict {what} is outside its exact key set")
    return value


def _text(value, what, low=1, high=128):
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise ValueError(f"NVIDIA verdict {what} is malformed")


def _origin(value, what):
    _text(value, what, high=256)
    if not _ORIGIN.fullmatch(value):
        raise ValueError(f"NVIDIA verdict {what} is not an origin")


def _sorted_unique(items):
    return items == sorted(set(items))


def _count(value, what, high=64):
    if type(value) is not int or not 1 <= value <= high:
        raise ValueError(f"NVIDIA verdict {what} is malformed")


def _hex_or_none(value, what, high=64):
    if value is not None and (
        not isinstance(value, str) or len(value) > high or not _HEX.fullmatch(value)
    ):
        raise ValueError(f"NVIDIA verdict {what} is malformed")


def _check_identity(item, what):
    for key in (
        "attestation_certificate_sha256",
        "evidence_sha256",
        "device_certificate_sha256",
        "leaf_certificate_sha256",
    ):
        if not isinstance(item[key], str) or not _SHA256.fullmatch(item[key]):
            raise ValueError(f"NVIDIA verdict {what} {key} is malformed")
    if not isinstance(item["device_serial"], str) or not _SERIAL.fullmatch(
        item["device_serial"]
    ):
        raise ValueError(f"NVIDIA verdict {what} device serial is malformed")
    _text(item["identity_certificate_cn"], f"{what} identity certificate CN")
    if not isinstance(
        item["leaf_certificate_serial"], str
    ) or not _LEAF_SERIAL.fullmatch(item["leaf_certificate_serial"]):
        raise ValueError(f"NVIDIA verdict {what} leaf certificate serial is malformed")


def _check_claims(claims, version_keys, cert_names, what):
    """The authenticated NRAS claims as the policy requires them."""
    _exact(
        claims,
        frozenset({"measres", "secboot", "dbgstat", "cert_status", *version_keys}),
        f"{what} claims",
        _OPTIONAL_CLAIMS,
    )
    if (
        claims["measres"] != "success"
        or claims["secboot"] is not True
        or claims["dbgstat"] != "disabled"
    ):
        raise ValueError(f"NVIDIA verdict {what} claims are not the required values")
    for key in version_keys:
        _text(claims[key], f"{what} {key}", high=64)
    for key in _OPTIONAL_CLAIMS & set(claims):
        if claims[key] is not None:
            _text(claims[key], f"{what} {key}", low=0)
    statuses = _exact(
        claims["cert_status"], frozenset(cert_names), f"{what} cert status"
    )
    for name in cert_names:
        block = _exact(
            statuses[name], _CERT_REQUIRED, f"{what} {name} cert status", _CERT_OPTIONAL
        )
        if (
            block["x-nvidia-cert-status"] != "valid"
            or block["x-nvidia-cert-ocsp-status"] != "good"
        ):
            raise ValueError(
                f"NVIDIA verdict {what} {name} certificate is not valid/good"
            )
        for key in _CERT_OPTIONAL & set(block):
            if block[key] is not None:
                _text(block[key], f"{what} {name} {key}", low=0)


def _check_bindings(bindings, what):
    _exact(bindings, _BINDING_KEYS, f"{what} bindings")
    if any(
        value is not None and type(value) is not bool for value in bindings.values()
    ):
        raise ValueError(f"NVIDIA verdict {what} bindings are malformed")


def _check_eat(eat, token_pattern, what):
    _exact(eat, _EAT_KEYS, f"{what} EAT")
    _origin(eat["jwks_origin"], f"{what} EAT origin")
    _text(eat["iss"], f"{what} EAT issuer", high=256)
    if (
        eat["overall_result"] is not True
        or type(eat["exp"]) is not int
        or not isinstance(eat["kids"], list)
        or not 1 <= len(eat["kids"]) <= 16
        or any(
            not isinstance(kid, str) or not 1 <= len(kid) <= 256 for kid in eat["kids"]
        )
        or not _sorted_unique(eat["kids"])
        or not isinstance(eat["signer_x5c_sha256s"], list)
        or not 1 <= len(eat["signer_x5c_sha256s"]) <= 16
        or any(
            not isinstance(item, str) or not _SHA256.fullmatch(item)
            for item in eat["signer_x5c_sha256s"]
        )
        or not _sorted_unique(eat["signer_x5c_sha256s"])
        or not isinstance(eat["submods"], dict)
    ):
        raise ValueError(f"NVIDIA verdict {what} EAT is malformed")
    tokens = _exact(
        eat["tokens"], frozenset({"overall", "detached"}), f"{what} EAT tokens"
    )
    _text(tokens["overall"], f"{what} overall token", high=1 << 20)
    detached = tokens["detached"]
    if (
        not isinstance(detached, dict)
        or not 1 <= len(detached) <= 64
        or any(not token_pattern.fullmatch(key) for key in detached)
        or any(not isinstance(value, str) or not value for value in detached.values())
        or set(detached) != set(eat["submods"])
    ):
        raise ValueError(f"NVIDIA verdict {what} detached tokens are malformed")


def _check_device(device):
    _exact(device, _DEVICE_KEYS, "device")
    _check_identity(device, "device")
    _text(device["architecture"], "device architecture", high=64)
    if not isinstance(device["token_key"], str) or not re.fullmatch(
        r"GPU-[0-9]{1,2}", device["token_key"]
    ):
        raise ValueError("NVIDIA verdict device token key is malformed")
    _check_claims(
        device["claims"],
        ("driver_version", "vbios_version"),
        ("report", "driver_rim", "vbios_rim"),
        "device",
    )
    _check_bindings(device["bindings"], "device")
    mode = _exact(device["attested_mode"], _MODE_KEYS, "device attested mode")
    ordinal = mode["opaque_data_version"]
    if mode["feature_flag"] not in ("SPT", "MPT", "PPCIE", None) or (
        ordinal is not None and (type(ordinal) is not int or ordinal < 0)
    ):
        raise ValueError("NVIDIA verdict device attested mode is malformed")
    _hex_or_none(mode["protected_pcie_status"], "device protected-PCIe status")


def _check_switch(switch):
    _exact(switch, _SWITCH_KEYS, "switch")
    _check_identity(switch, "switch")
    if not isinstance(switch["token_key"], str) or not re.fullmatch(
        r"SWITCH-[0-9]{1,2}", switch["token_key"]
    ):
        raise ValueError("NVIDIA verdict switch token key is malformed")
    pdis = switch["gpu_pdis"]
    if (
        not isinstance(switch["device_pdi"], str)
        or not _PDI.fullmatch(switch["device_pdi"])
        or not isinstance(pdis, list)
        or not 1 <= len(pdis) <= 64
        or any(not isinstance(pdi, str) or not _PDI.fullmatch(pdi) for pdi in pdis)
        or pdis != sorted(set(pdis))
    ):
        raise ValueError("NVIDIA verdict switch PDIs are malformed")
    _hex_or_none(switch["protected_pcie_status"], "switch protected-PCIe status")
    _hex_or_none(switch["lock_status"], "switch lock status")
    _hex_or_none(switch["disabled_ports"], "switch disabled ports", high=256)
    _check_claims(switch["claims"], ("bios_version",), ("report", "bios_rim"), "switch")
    _check_bindings(switch["bindings"], "switch")


def _check_fabric(fabric):
    """``None``, exactly the ``nvle`` block or exactly the ``protected-pcie`` block; anything else
    is outside every mode's exact key set (a decided failure)."""
    if fabric is None:
        return
    if isinstance(fabric, dict) and fabric.get("mode") == "nvle":
        _exact(fabric, _NVLE_KEYS, "nvle fabric block")
        _count(fabric["gpu_count"], "nvle GPU count")
        return
    if isinstance(fabric, dict) and fabric.get("mode") == "protected-pcie":
        _exact(fabric, _PPCIE_KEYS, "protected-pcie fabric block")
        _origin(fabric["switch_url_origin"], "switch verifier origin")
        _check_eat(fabric["eat"], re.compile(r"SWITCH-[0-9]{1,2}"), "switch")
        switches = fabric["switches"]
        if not isinstance(switches, list) or not 1 <= len(switches) <= 64:
            raise ValueError("NVIDIA verdict switch list is malformed")
        for switch in switches:
            _check_switch(switch)
        topology = _exact(fabric["topology"], _TOPOLOGY_KEYS, "fabric topology")
        _count(topology["gpu_count"], "topology GPU count")
        _count(topology["switch_count"], "topology switch count")
        for key in ("switch_pdis", "gpu_pdis"):
            if (
                not isinstance(topology[key], list)
                or not 1 <= len(topology[key]) <= 64
                or any(
                    not isinstance(pdi, str) or not _PDI.fullmatch(pdi)
                    for pdi in topology[key]
                )
            ):
                raise ValueError("NVIDIA verdict fabric topology is malformed")
        return
    raise ValueError(
        "NVIDIA verdict fabric block is outside every mode's exact key set"
    )


def _check_switch_list(fabric, devices):
    """The Protected-PCIe block's own switch list, judged before any comparison with the request:
    switch blobs sorted and unique, identity certificates unique, both disjoint from the GPUs',
    token keys ``SWITCH-0`` .. ``SWITCH-(m-1)`` naming exactly the detached tokens."""
    switches = fabric["switches"]
    blobs = [switch["attestation_certificate_sha256"] for switch in switches]
    identities = {switch["device_certificate_sha256"] for switch in switches}
    if len(set(blobs)) != len(blobs) or len(identities) != len(switches):
        raise ValueError("NVIDIA verdict repeats a switch identity")
    if not _sorted_unique(blobs):
        raise ValueError("NVIDIA verdict switches are not in their identity order")
    if identities & {device["device_certificate_sha256"] for device in devices} or set(
        blobs
    ) & {device["attestation_certificate_sha256"] for device in devices}:
        raise ValueError(
            "NVIDIA verdict switch identities are not disjoint from the GPUs'"
        )
    keys = {switch["token_key"] for switch in switches}
    if keys != {f"SWITCH-{index}" for index in range(len(switches))} or keys != set(
        fabric["eat"]["tokens"]["detached"]
    ):
        raise ValueError("NVIDIA verdict switch token keys do not match its switches")


def _check_result_shape(result):
    """Result v2's exact key sets, values and own consistency, decided before any comparison with
    the request."""
    _exact(result, _RESULT_KEYS, "document")
    if result["schema"] != NVIDIA_RESULT_SCHEMA:
        raise ValueError("NVIDIA verdict is not a result document")
    verifier = _exact(result["verifier"], _VERIFIER_KEYS, "verifier block")
    if (
        verifier["claims_version"] != "3.0"
        or type(verifier["policy_version"]) is not int
        or verifier["policy_version"] < 1
    ):
        raise ValueError("NVIDIA verdict verifier block is malformed")
    _origin(verifier["url_origin"], "verifier origin")
    if not isinstance(result["nonce"], str) or not _SHA256.fullmatch(result["nonce"]):
        raise ValueError("NVIDIA verdict nonce is malformed")
    _check_eat(result["eat"], re.compile(r"GPU-[0-9]{1,2}"), "GPU")
    devices = result["devices"]
    if not isinstance(devices, list) or not 1 <= len(devices) <= 64:
        raise ValueError("NVIDIA verdict device list is malformed")
    for device in devices:
        _check_device(device)
    fabric = result["fabric"]
    _check_fabric(fabric)
    if fabric is not None and fabric["mode"] == "protected-pcie":
        _check_switch_list(fabric, devices)


def _fabric_mode(fabric, *, gpu_count, switch_count):
    """The attested mode, or ``VerifierUnavailable`` for a block that contradicts the request."""
    if switch_count == 0:
        if fabric is None:
            return "none"
        if fabric["mode"] == "nvle" and fabric["gpu_count"] == gpu_count:
            return "nvle"
        raise VerifierUnavailable(
            "NVIDIA verification could not complete: the verdict's fabric block contradicts "
            "the request (no switch evidence was sent)"
        )
    if (
        fabric is None
        or fabric["mode"] != "protected-pcie"
        or len(fabric["switches"]) != switch_count
        or fabric["topology"]["gpu_count"] != gpu_count
        or fabric["topology"]["switch_count"] != switch_count
    ):
        raise VerifierUnavailable(
            "NVIDIA verification could not complete: the verdict's fabric block contradicts "
            f"the request ({gpu_count} GPU and {switch_count} switch items were sent)"
        )
    return "protected-pcie"


def validate_verifier_result(stdout, evidence, nonce, *, nvswitch_evidence=()):
    """Judge the CLI's exit-0 stdout for the evidence sent; return the attested multi-GPU mode.

    Order: the accepted build (no verdict otherwise); the exact key sets, values and own
    consistency of the document, including its switch list's order, uniqueness, disjointness and
    token keys; then the nonce and the exact device identities (decided), the fabric block against
    the request (no verdict on a contradiction) and the switch identities against the switch items
    sent (decided).
    """
    result = json.loads(_canonical_document(stdout))
    reason = _unaudited_reason(result)
    if reason is not None:
        raise VerifierUnavailable(
            "NVIDIA verification could not complete: the verifier is not the accepted "
            f"chutes-nvattest build ({reason})"
        )
    _check_result_shape(result)
    devices = result["devices"]
    if result["nonce"] != nonce or [
        {
            "attestation_certificate_sha256": device["attestation_certificate_sha256"],
            "evidence_sha256": device["evidence_sha256"],
            "architecture": device["architecture"],
        }
        for device in devices
    ] != evidence_identities(evidence):
        raise ValueError(
            "NVIDIA authenticated verdict does not match the exact fresh evidence"
        )
    # The device identity is the NVIDIA identity certificate, one per device.
    identities = {device["device_certificate_sha256"] for device in devices}
    if len(identities) != len(devices):
        raise ValueError("NVIDIA verdict repeats a device identity certificate")
    if {device["token_key"] for device in devices} != {
        f"GPU-{index}" for index in range(len(devices))
    } or set(result["eat"]["tokens"]["detached"]) != {
        device["token_key"] for device in devices
    }:
        raise ValueError("NVIDIA verdict token keys do not match its devices")
    switches_sent = switch_evidence_identities(nvswitch_evidence)
    mode = _fabric_mode(
        result["fabric"], gpu_count=len(evidence), switch_count=len(switches_sent)
    )
    if (
        mode == "protected-pcie"
        and [
            {
                "attestation_certificate_sha256": switch[
                    "attestation_certificate_sha256"
                ],
                "evidence_sha256": switch["evidence_sha256"],
            }
            for switch in result["fabric"]["switches"]
        ]
        != switches_sent
    ):
        raise ValueError(
            "NVIDIA authenticated verdict does not match the exact fresh switch evidence"
        )
    return mode


def _unavailable_reason(stdout, nonce):
    """The reason of the CLI's exit-2 no-verdict document, or ``None`` unless stdout is exactly one
    canonical ``chutes.nvidia-verification-unavailable`` v1 document for ``nonce`` (anything
    ambiguous is a decided failure)."""
    try:
        document = json.loads(_canonical_document(stdout))
    except ValueError:
        return None
    if (
        not isinstance(document, dict)
        or document.get("schema") != NVIDIA_UNAVAILABLE_SCHEMA
        or type(document.get("version")) is not int
        or document.get("version") != NVIDIA_UNAVAILABLE_VERSION
        or document.get("nonce") != nonce
        or not isinstance(document.get("reason"), str)
    ):
        return None
    return document["reason"][:500]


async def _bounded_stream(stream):
    result = bytearray()
    while True:
        block = await stream.read(65536)
        if not block:
            return bytes(result)
        result.extend(block)
        if len(result) > MAX_EVIDENCE_BYTES:
            raise RuntimeError("NVIDIA verifier output exceeds its limit")


async def verify_nvidia(evidence, nonce, timeout, *, nvswitch_evidence=()):
    """Run ``chutes-nvattest`` on the TD's evidence; return the attested mode.

    ``--multi-gpu-mode protected-pcie --switch-evidence <file>`` iff switch items are given, else
    ``--multi-gpu-mode from-evidence``; a private per-run working directory; the bound is
    ``max(timeout, 180)`` with switch items and ``max(timeout, 110)`` without.
    """
    executable = shutil.which("chutes-nvattest")
    if not executable:
        raise RuntimeError(
            "GPU owner verification requires the chutes-nvattest verifier on PATH (not part "
            "of chutes-attest)"
        )
    switches = list(nvswitch_evidence)
    raw = json.dumps(evidence, allow_nan=False).encode()
    raw_switches = json.dumps(switches, allow_nan=False).encode()
    if len(raw) > MAX_EVIDENCE_BYTES or len(raw_switches) > MAX_EVIDENCE_BYTES:
        raise ValueError("GPU evidence exceeds its size limit")
    bound = max(timeout, FABRIC_BOUND_SECONDS if switches else GPU_ONLY_BOUND_SECONDS)
    with tempfile.TemporaryDirectory(prefix="chutes-attest-nvattest-") as workdir:
        evidence_path = os.path.join(workdir, "gpu-evidence.json")
        with open(evidence_path, "wb") as sink:
            sink.write(raw)
        argv = [executable, "--nonce", nonce, "--evidence", evidence_path]
        if switches:
            switch_path = os.path.join(workdir, "nvswitch-evidence.json")
            with open(switch_path, "wb") as sink:
                sink.write(raw_switches)
            argv += [
                "--multi-gpu-mode",
                "protected-pcie",
                "--switch-evidence",
                switch_path,
            ]
        else:
            argv += ["--multi-gpu-mode", "from-evidence"]
        # The NVIDIA SDK's log files never touch the caller's directory.
        run_directory = os.path.join(workdir, "run")
        os.mkdir(run_directory, 0o700)
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=run_directory,
        )
        try:
            try:
                stdout, _stderr, _ = await asyncio.wait_for(
                    asyncio.gather(
                        _bounded_stream(process.stdout),
                        _bounded_stream(process.stderr),
                        process.wait(),
                    ),
                    timeout=bound,
                )
            except asyncio.TimeoutError:
                raise RuntimeError(
                    f"NVIDIA verifier did not finish within {bound:g} s"
                ) from None
            if process.returncode == 2:
                reason = _unavailable_reason(stdout, nonce)
                if reason is not None:
                    raise VerifierUnavailable(
                        f"NVIDIA verification could not complete: {reason}"
                    )
            if process.returncode != 0:
                raise RuntimeError(
                    f"NVIDIA verifier rejected the evidence (exit {process.returncode})"
                )
            return validate_verifier_result(
                stdout, evidence, nonce, nvswitch_evidence=switches
            )
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
