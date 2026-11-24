"""The signed site trust catalog: which guest measurements may receive volume keys.

``verified_catalog`` checks the envelope against the baked publisher key, environment and
audience; ``entry_manifest`` checks an entry's manifest against the key the entry names. A release
needs an active ``job`` entry carrying ``volume_key_release: true`` (signed with the catalog) whose
manifest verifies under the entry's key.

``CatalogStore`` keeps the newest valid envelope: its signature, environment and audience verify,
and its ``issued_at`` is never older than the one held. Once the held envelope has expired, every
release is refused. Envelopes arrive by pull (the baked URL, every ``refresh_seconds``) or by push
(``POST /v1/catalog``); a push passes the same checks, so it cannot replace a newer catalog or one
signed by anyone but the publisher.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

CATALOG_SCHEMA = "chutes.connection-trust-catalog.v1"
MAX_DOCUMENT = 2 * 1024 * 1024
MAX_ENTRIES = 256
MAX_LIFETIME = 7 * 86400
RELEASE_FLAG = "volume_key_release"


def _decode(value):
    if not isinstance(value, str) or len(value) > MAX_DOCUMENT * 2:
        raise ValueError("Invalid signed reference encoding.")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("Invalid signed reference encoding.") from None
    if len(raw) > MAX_DOCUMENT:
        raise ValueError("Signed reference exceeds 2 MiB.")
    return raw


def verify_signature(payload, signature, key_pem):
    key = serialization.load_pem_public_key(key_pem)
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, payload)
        else:
            raise ValueError("Unsupported publisher key.")
    except InvalidSignature:
        raise ValueError(
            "Published connection reference signature is invalid."
        ) from None


def require_active(value):
    if (
        value.get("revoked", False) is not False
        or value.get("status", "active") != "active"
        or value.get("revoked_at") is not None
    ):
        raise ValueError("Published connection references are revoked or inactive.")


def verified_catalog(envelope, *, environment, audience, public_key, now=None):
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise ValueError("Published connection references are unavailable.")
    raw, signature = _decode(envelope["payload"]), _decode(envelope["signature"])
    verify_signature(raw, signature, public_key)
    catalog = json.loads(raw)
    now = time.time() if now is None else now
    if (
        not isinstance(catalog, dict)
        or catalog.get("schema") != CATALOG_SCHEMA
        or catalog.get("environment") != environment
        or catalog.get("audience") != audience
        or type(catalog.get("issued_at")) not in {int, float}
        or type(catalog.get("expires_at")) not in {int, float}
        or not catalog["issued_at"] <= now < catalog["expires_at"]
        or catalog["expires_at"] - catalog["issued_at"] > MAX_LIFETIME
        or not isinstance(catalog.get("entries"), list)
        or len(catalog["entries"]) > MAX_ENTRIES
    ):
        raise ValueError(
            "Published connection references are expired or for another environment."
        )
    require_active(catalog)
    return catalog


def entry_manifest(entry, selector):
    require_active(entry)
    raw_manifest = _decode(entry.get("manifest"))
    key = entry.get("manifest_key")
    if not isinstance(key, str) or len(key) > 16384:
        raise ValueError("Invalid manifest publisher key.")
    verify_signature(
        raw_manifest, _decode(entry.get("manifest_signature")), key.encode()
    )
    manifest = json.loads(raw_manifest)
    expected_image = (
        selector.get("artifact_id")
        if selector.get("runtime") == "vm"
        else selector.get("image")
    )
    if (
        not isinstance(manifest, dict)
        or manifest.get("image") != expected_image
        or manifest.get("tee_type") != selector.get("tee_type")
        or selector.get("runtime") == "job"
        and manifest.get("image_version") != selector.get("image_version")
    ):
        raise ValueError("Published manifest differs from its artifact selector.")
    return raw_manifest, entry["manifest_signature"], key


@dataclass(frozen=True)
class ReleaseEntry:
    """One job entry admitted for volume keys: its selector and verified manifest."""

    selector: dict
    manifest_bytes: bytes
    document: dict

    @property
    def name(self) -> str:
        return str(self.document.get("measurement_name") or self.selector.get("image"))


def release_entries(catalog: dict) -> list[ReleaseEntry]:
    """Every active ``job`` entry flagged ``volume_key_release: true`` whose manifest verifies;
    entries that do not verify are skipped (they can never admit a release)."""
    admitted = []
    for entry in catalog.get("entries", []):
        if not isinstance(entry, dict) or entry.get(RELEASE_FLAG) is not True:
            continue
        selector = entry.get("selector")
        if not isinstance(selector, dict) or selector.get("runtime") != "job":
            continue
        try:
            raw, _signature, _key = entry_manifest(entry, selector)
            document = json.loads(raw)
        except (ValueError, KeyError, TypeError):
            continue
        if document.get("provider") != "gcp" or document.get("tee_type") not in {
            "tdx",
            "sev-snp",
        }:
            continue
        admitted.append(
            ReleaseEntry(selector=dict(selector), manifest_bytes=raw, document=document)
        )
    return admitted


class CatalogUnavailable(RuntimeError):
    pass


class CatalogStore:
    def __init__(self, cfg, *, clock=time.time):
        self._cfg = cfg
        self._clock = clock
        self._lock = threading.Lock()
        self._envelope: Optional[dict] = None
        self._catalog: Optional[dict] = None
        self._entries: list[ReleaseEntry] = []
        self.last_error: Optional[str] = None

    def offer(self, envelope) -> bool:
        """Verify ``envelope`` and keep it if it is at least as new as the one held; raises
        ``ValueError`` when it does not verify or is older. True when it replaced the held one.
        """
        catalog = verified_catalog(
            envelope,
            environment=self._cfg.environment,
            audience=self._cfg.audience,
            public_key=self._cfg.publisher_pem,
            now=self._clock(),
        )
        with self._lock:
            if (
                self._catalog is not None
                and catalog["issued_at"] < self._catalog["issued_at"]
            ):
                raise ValueError("an older catalog than the one held")
            if (
                self._catalog is not None
                and catalog["issued_at"] == self._catalog["issued_at"]
            ):
                if envelope == self._envelope:
                    return False
                raise ValueError("another catalog with the held issued_at")
            self._envelope = dict(envelope)
            self._catalog = catalog
            self._entries = release_entries(catalog)
            return True

    def current(self) -> tuple[dict, list[ReleaseEntry]]:
        with self._lock:
            if self._catalog is None:
                raise CatalogUnavailable("no signed trust catalog is held")
            if (
                not self._catalog["issued_at"]
                <= self._clock()
                < self._catalog["expires_at"]
            ):
                raise CatalogUnavailable("the held signed trust catalog has expired")
            return self._catalog, list(self._entries)

    def status(self) -> dict:
        with self._lock:
            if self._catalog is None:
                return {"held": False, "last_error": self.last_error}
            return {
                "held": True,
                "issued_at": self._catalog["issued_at"],
                "expires_at": self._catalog["expires_at"],
                "release_entries": [e.name for e in self._entries],
                "last_error": self.last_error,
            }

    def pull_once(self, timeout: float = 30) -> bool:
        if not self._cfg.url:
            return False
        request = urllib.request.Request(
            self._cfg.url, headers={"Accept": "application/json"}
        )
        try:
            with urllib.request.urlopen(
                request, timeout=timeout
            ) as response:  # nosec B310
                body = response.read(MAX_DOCUMENT * 2 + 1)
            if len(body) > MAX_DOCUMENT * 2:
                raise ValueError("the catalog envelope is too large")
            changed = self.offer(json.loads(body))
            self.last_error = None
            return changed
        except Exception as exc:  # noqa: BLE001 - recorded, the held catalog stays
            self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            return False

    def run_puller(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self.pull_once()
            stop.wait(self._cfg.refresh_seconds)
