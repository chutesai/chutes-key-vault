"""Fixtures of the key service's function tests: test-only keys, catalogs, claims and quotes."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

_SRC = Path(__file__).resolve().parents[3] / "src"
for _name in ("chutes-key-vault", "chutes-attest", "chutes-guest-common"):
    _path = str(_SRC / _name)
    if _path not in sys.path:
        sys.path.insert(0, _path)

from chutes_key_vault import approval as approval_mod  # noqa: E402
from chutes_key_vault import claim as claim_mod  # noqa: E402
from chutes_key_vault import crypto  # noqa: E402
from chutes_key_vault.catalog import CatalogStore  # noqa: E402
from chutes_key_vault.config import CatalogConfig  # noqa: E402
from chutes_key_vault.store import MemoryApprovalStore  # noqa: E402

ENVIRONMENT = "vms-test"
AUDIENCE = "https://vms.example.test"
IMAGE = "sha256:" + "1" * 64
OTHER_IMAGE = "sha256:" + "2" * 64


def pem(key) -> str:
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )


@pytest.fixture
def keys():
    return crypto.derive(bytes(range(32)))


@pytest.fixture
def approval_key():
    """The owner's approval key (from a fixed test phrase entropy)."""
    return approval_mod.approval_private_key(bytes(range(100, 132)))


@pytest.fixture
def approval_store():
    return MemoryApprovalStore()


def approval_b64(private_key) -> str:
    return approval_mod.public_b64url(private_key)


def ssh_line(seed: int = 1) -> str:
    from cryptography.hazmat.primitives import serialization

    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode()
    )


def approval_document(
    volume_id: str,
    owner_id: str,
    *,
    sequence: int = 1,
    images=(IMAGE,),
    ssh_keys=(),
    issued_at: int = 1795000000,
):
    return {
        "schema": approval_mod.APPROVAL_SCHEMA,
        "volume_id": volume_id,
        "owner_id": owner_id,
        "sequence": sequence,
        "images": sorted(images),
        "ssh_keys": sorted(ssh_keys),
        "issued_at": issued_at,
    }


def signed_approval(private_key, volume_id, owner_id, **kwargs):
    return approval_mod.sign_object(
        approval_document(volume_id, owner_id, **kwargs), private_key
    )


@pytest.fixture
def launch_key():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def publisher():
    return ed25519.Ed25519PrivateKey.generate()


def tdx_manifest(
    measurements: dict, *, image="chutes-cpu-tdx-test", version="1.0-test", key_ids=None
):
    document = {
        "schema_version": 1,
        "image": image,
        "image_version": version,
        "provider": "gcp",
        "tee_type": "tdx",
        "measurement_name": image + "-m",
        "measurements": {
            "mrtd": measurements["mrtd"],
            "rtmr0": measurements["rtmr0"],
            "rtmr1": measurements["rtmr1"],
            "rtmr2": measurements["rtmr2"],
            "rtmr3": measurements["rtmr3"],
            "td_identity": {"mr_owner_binding": "model-a-identity"},
        },
        "gcp_tdx": {"identity_key_ids": key_ids or ["a" * 64]},
    }
    return document


def catalog_entry(manifest: dict, manifest_key, *, release=True):
    raw = json.dumps(manifest, sort_keys=True).encode()
    entry = {
        "selector": {
            "runtime": "job",
            "tee_type": manifest["tee_type"],
            "image": manifest["image"],
            "image_version": manifest["image_version"],
        },
        "manifest": base64.b64encode(raw).decode(),
        "manifest_signature": base64.b64encode(manifest_key.sign(raw)).decode(),
        "manifest_key": pem(manifest_key),
    }
    if release:
        entry["volume_key_release"] = True
    return entry


def envelope(
    publisher_key,
    entries,
    *,
    issued_at=None,
    lifetime=86400,
    environment=ENVIRONMENT,
    audience=AUDIENCE,
    extra=None,
):
    issued_at = int(time.time()) - 10 if issued_at is None else issued_at
    catalog = {
        "schema": "chutes.connection-trust-catalog.v1",
        "environment": environment,
        "audience": audience,
        "issued_at": issued_at,
        "expires_at": issued_at + lifetime,
        "entries": entries,
        **(extra or {}),
    }
    payload = json.dumps(catalog, sort_keys=True).encode()
    return {
        "payload": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(publisher_key.sign(payload)).decode(),
    }


def catalog_config(publisher_key) -> CatalogConfig:
    return CatalogConfig(
        url=None,
        publisher_pem=pem(publisher_key).encode(),
        environment=ENVIRONMENT,
        audience=AUDIENCE,
        refresh_seconds=600,
    )


@pytest.fixture
def store(publisher):
    return CatalogStore(catalog_config(publisher))


def measurements(seed: int = 1) -> dict:
    return {
        name: (bytes([seed + i]) * 48).hex().upper()
        for i, name in enumerate(("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"))
    }


def synthetic_tdx_quote(
    meas: dict, report_data: bytes, *, mr_owner: bytes = b"\x11" * 48
) -> bytes:
    header = struct.pack("<HHIHH16s20s", 4, 2, 0x81, 0, 0, b"\0" * 16, b"\0" * 20)
    td = bytearray(584)
    td[136:184] = bytes.fromhex(meas["mrtd"])
    td[232:280] = mr_owner
    td[328:376] = bytes.fromhex(meas["rtmr0"])
    td[376:424] = bytes.fromhex(meas["rtmr1"])
    td[424:472] = bytes.fromhex(meas["rtmr2"])
    td[472:520] = bytes.fromhex(meas["rtmr3"])
    td[520:584] = report_data
    signature = b"\x01" * 64
    return header + bytes(td) + struct.pack("<I", len(signature)) + signature


def open_context(
    volume_id: str,
    recipient_public_raw: bytes,
    *,
    spki="ab" * 32,
    server_id="srv-1",
    image_digest=IMAGE,
    ssh_key_sha256=None,
):
    return {
        "version": 1,
        "purpose": "member_volume_open",
        "server_id": server_id,
        "storage_uuid": volume_id,
        "config_id": "cfg-1",
        "job_id": "job-1",
        "enrollment_generation": 1,
        "placement_generation": 1,
        "attested_spki_sha256": spki,
        "profile_id": "p1",
        "state": "uninitialized",
        "confirmed_generation": 0,
        "pinned_identity": None,
        "observation": None,
        "geometry": {"size_gb": 10, "target": "/data"},
        "recipient_key": crypto.b64url(recipient_public_raw),
        "image_digest": image_digest,
        "ssh_key_sha256": ssh_key_sha256,
    }


def release_claim(launch_private, context: dict, owner: str, *, now=None, **overrides):
    from chutes_guest_common.custody_crypto import canonical_sha256

    now = int(time.time()) if now is None else now
    payload = {
        "iss": "chutes",
        "aud": "chutes-key-vault",
        "iat": now,
        "exp": now + 60,
        "context_sha256": canonical_sha256(context),
        "volume_id": context["storage_uuid"],
        "server_id": context["server_id"],
        "config_id": context["config_id"],
        "job_id": context["job_id"],
        "volume_owner": owner,
        "job_owner": owner,
        "chute_owner": owner,
    }
    payload.update(overrides)
    return claim_mod.sign(launch_private, payload)


@pytest.fixture
def helpers():
    return SimpleNamespace(
        tdx_manifest=tdx_manifest,
        catalog_entry=catalog_entry,
        envelope=envelope,
        catalog_config=catalog_config,
        measurements=measurements,
        synthetic_tdx_quote=synthetic_tdx_quote,
        open_context=open_context,
        release_claim=release_claim,
        pem=pem,
        sha256=lambda raw: hashlib.sha256(raw).hexdigest(),
        approval_b64=approval_b64,
        ssh_line=ssh_line,
        approval_document=approval_document,
        signed_approval=signed_approval,
        IMAGE=IMAGE,
        OTHER_IMAGE=OTHER_IMAGE,
    )
