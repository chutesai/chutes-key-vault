"""Customer-side verification of the agent-issued serving leaf."""

import json
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from chutes_attest.statement import canonical, verify_bytes

OID = x509.ObjectIdentifier("2.25.169120463441564571805523706989275744913")
FIELDS = {
    "schema",
    "version",
    "config_id",
    "chute_id",
    "user_id",
    "job_id",
    "server_id",
    "container_repository",
    "container_manifest_digest",
    "launch_token_sha256",
    "issuer_spki_sha256",
    "delegation_serial",
    "lease_id",
    "lease_generation",
    "process_incarnation",
    "issued_at",
}


def leaf_claims(leaf):
    raw = leaf.extensions.get_extension_for_oid(OID).value.value
    if len(raw) > 16384:
        raise ValueError("delegation claims exceed limit")
    claims = json.loads(raw)
    if (
        not isinstance(claims, dict)
        or set(claims) != FIELDS
        or raw != canonical(claims)
    ):
        raise ValueError("delegation claims are not canonical")
    if (
        claims["schema"] != "chutes.workload-delegation-claims"
        or type(claims["version"]) is not int
        or claims["version"] != 1
    ):
        raise ValueError("unsupported delegation claims")
    return claims


def verify_runtime_leaf(leaf, agent, statement):
    now = datetime.now(timezone.utc)
    if not (
        leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc
        and agent.not_valid_before_utc <= now < agent.not_valid_after_utc
        and leaf.not_valid_after_utc <= agent.not_valid_after_utc
    ):
        raise ValueError("expired or not-yet-valid delegated key")
    if leaf.issuer != agent.subject:
        raise ValueError("delegation issuer mismatch")
    verify_bytes(agent.public_key(), leaf.signature, leaf.tbs_certificate_bytes)
    if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("serving leaf cannot be a CA")
    ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    if not ku.digital_signature or ku.key_cert_sign or ku.crl_sign:
        raise ValueError("serving leaf has invalid key usage")
    eku = set(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    if eku != {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}:
        raise ValueError("serving leaf has invalid extended usage")
    claims = leaf_claims(leaf)
    names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names) != 1 or names[0].value != f"chute-{statement.workload.config_id}":
        raise ValueError("delegation subject does not identify the placement")
    issued_at = datetime.fromisoformat(claims["issued_at"].replace("Z", "+00:00"))
    if issued_at.tzinfo is None or not (agent.not_valid_before_utc <= issued_at <= now):
        raise ValueError(
            "delegation issuance is outside the authenticated boot certificate lifetime"
        )
    expected = {
        "config_id": statement.workload.config_id,
        "chute_id": statement.workload.chute_id,
        "user_id": statement.workload.owner,
        "job_id": statement.workload.job_id,
        "container_manifest_digest": statement.workload.container_manifest_digest,
        "issuer_spki_sha256": statement.keys.agent_spki_sha256,
        "lease_id": statement.generation.lease_id,
        "lease_generation": statement.generation.lease_generation,
    }
    if (
        statement.generation.lease_id is None
        and statement.platform.deployment_model == "model-b"
    ):
        expected["process_incarnation"] = statement.generation.process_incarnation
    if any(claims.get(key) != value for key, value in expected.items()):
        raise ValueError("delegation differs from the signed placement")
    if (
        type(claims["delegation_serial"]) is not int
        or claims["delegation_serial"] != leaf.serial_number
    ):
        raise ValueError("delegation serial mismatch")
    return claims
