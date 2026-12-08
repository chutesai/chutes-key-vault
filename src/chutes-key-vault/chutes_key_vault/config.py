"""The key service's configuration, baked into its image (any change is a new image digest).

The image bakes it at ``/opt/kv/etc/config.json`` and sets ``CHUTES_KEY_VAULT_CONFIG`` to that
path; tests point the variable elsewhere. The Confidential Space launch policy admits no
environment override, so a running replica always reads the baked file.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

CONFIG_SCHEMA = "chutes.key-vault-config.v1"
# The accepted trust catalogs' records in the backup bucket (``store.py``).
CATALOG_PREFIX = "catalogs/"
DEFAULT_PATH = "/etc/chutes-key-vault/config.json"
CONFIG_KEYS = frozenset(
    {
        "schema",
        "environment",
        "kms_key",
        "wip_provider",
        "backup_bucket",
        "backup_object",
        "catalog",
        "launch_key_pem",
        "container_projects",
        "attestation_audience",
        "listen_port",
        "approval_prefix",
    }
)
CATALOG_KEYS = frozenset(
    {"url", "publisher_pem", "environment", "audience", "refresh_seconds"}
)
_KMS_KEY = re.compile(
    r"projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}"
    r"/cryptoKeys/[A-Za-z0-9_-]{1,63}"
)
_PROVIDER = re.compile(
    r"projects/[0-9]{1,20}/locations/global/workloadIdentityPools/[a-z0-9-]{4,32}"
    r"/providers/[a-z0-9-]{4,32}"
)
_BUCKET = re.compile(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]")
_OBJECT = re.compile(r"[A-Za-z0-9._/-]{1,256}")
_PROJECT_NUMBER = re.compile(r"[0-9]{1,20}")
_PREFIX = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}/")


@dataclass(frozen=True)
class CatalogConfig:
    url: Optional[str]
    publisher_pem: bytes
    environment: str
    audience: str
    refresh_seconds: int


@dataclass(frozen=True)
class VaultConfig:
    environment: str
    kms_key: str
    wip_provider: str
    backup_bucket: str
    backup_object: str
    catalog: CatalogConfig
    launch_key: ec.EllipticCurvePublicKey
    container_projects: frozenset
    attestation_audience: str
    listen_port: int
    approval_prefix: str

    @property
    def wip_audience(self) -> str:
        return "//iam.googleapis.com/" + self.wip_provider


def parse(document: dict) -> VaultConfig:
    """Validate the closed document; raises ``ValueError``."""
    if not isinstance(document, dict) or set(document) != CONFIG_KEYS:
        raise ValueError("config: not exactly the expected keys")
    if document["schema"] != CONFIG_SCHEMA:
        raise ValueError("config: schema")
    for name in ("environment", "attestation_audience"):
        if not isinstance(document[name], str) or not 0 < len(document[name]) <= 128:
            raise ValueError(f"config: {name}")
    if not isinstance(document["kms_key"], str) or not _KMS_KEY.fullmatch(
        document["kms_key"]
    ):
        raise ValueError("config: kms_key")
    if not isinstance(document["wip_provider"], str) or not _PROVIDER.fullmatch(
        document["wip_provider"]
    ):
        raise ValueError("config: wip_provider")
    if not isinstance(document["backup_bucket"], str) or not _BUCKET.fullmatch(
        document["backup_bucket"]
    ):
        raise ValueError("config: backup_bucket")
    if not isinstance(document["backup_object"], str) or not _OBJECT.fullmatch(
        document["backup_object"]
    ):
        raise ValueError("config: backup_object")
    catalog = document["catalog"]
    if not isinstance(catalog, dict) or set(catalog) != CATALOG_KEYS:
        raise ValueError("config: catalog keys")
    url = catalog["url"]
    if url is not None and (not isinstance(url, str) or not url.startswith("https://")):
        raise ValueError("config: catalog.url must be https or null")
    if (
        type(catalog["refresh_seconds"]) is not int
        or not 60 <= catalog["refresh_seconds"] <= 3600
    ):
        raise ValueError("config: catalog.refresh_seconds")
    for name in ("environment", "audience"):
        if not isinstance(catalog[name], str) or not catalog[name]:
            raise ValueError(f"config: catalog.{name}")
    publisher = catalog["publisher_pem"]
    if not isinstance(publisher, str):
        raise ValueError("config: catalog.publisher_pem")
    serialization.load_pem_public_key(publisher.encode())
    launch = serialization.load_pem_public_key(str(document["launch_key_pem"]).encode())
    if (
        not isinstance(launch, ec.EllipticCurvePublicKey)
        or launch.curve.name != "secp256r1"
    ):
        raise ValueError("config: launch_key_pem must be a P-256 public key")
    projects = document["container_projects"]
    if (
        not isinstance(projects, list)
        or not projects
        or any(
            not isinstance(p, str) or not _PROJECT_NUMBER.fullmatch(p) for p in projects
        )
    ):
        raise ValueError("config: container_projects must be project numbers")
    port = document["listen_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("config: listen_port")
    prefix = document["approval_prefix"]
    if (
        not isinstance(prefix, str)
        or not _PREFIX.fullmatch(prefix)
        or prefix == CATALOG_PREFIX
        or document["backup_object"].startswith((prefix, CATALOG_PREFIX))
    ):
        raise ValueError(
            "config: approval_prefix is one lower-case path segment and a slash, "
            "apart from the backup object and the catalog records"
        )
    return VaultConfig(
        environment=document["environment"],
        kms_key=document["kms_key"],
        wip_provider=document["wip_provider"],
        backup_bucket=document["backup_bucket"],
        backup_object=document["backup_object"],
        catalog=CatalogConfig(
            url=url,
            publisher_pem=publisher.encode(),
            environment=catalog["environment"],
            audience=catalog["audience"],
            refresh_seconds=catalog["refresh_seconds"],
        ),
        launch_key=launch,
        container_projects=frozenset(projects),
        attestation_audience=document["attestation_audience"],
        listen_port=port,
        approval_prefix=prefix,
    )


def load(path: Optional[str] = None) -> VaultConfig:
    path = path or os.environ.get("CHUTES_KEY_VAULT_CONFIG") or DEFAULT_PATH
    with open(path, "rb") as handle:
        return parse(json.loads(handle.read()))
