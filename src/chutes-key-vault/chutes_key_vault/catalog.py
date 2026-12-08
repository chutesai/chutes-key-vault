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

The newest catalog survives a restart: before a catalog newer than every recorded one is used, its
``issued_at`` and the sha256 of its signed payload are written once as ``catalogs/<issued_at>``
(``store.py``). A replica loads the highest record as its floor before it accepts any catalog, and
releases nothing until it has, so a restarted replica never takes an older catalog than the newest
one any replica accepted, and never another catalog with that ``issued_at``.
"""

from __future__ import annotations

import base64
import hashlib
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
    def __init__(self, cfg, *, records=None, clock=time.time):
        self._cfg = cfg
        self._clock = clock
        self._records = records
        self._lock = threading.Lock()
        self._digest: Optional[str] = None
        self._catalog: Optional[dict] = None
        self._entries: list[ReleaseEntry] = []
        # The newest recorded catalog (issued_at, payload sha256); loaded before anything is
        # accepted. Without a record store (tests) there is nothing to load.
        self._floor_loaded = records is None
        self._floor: Optional[tuple] = None
        self.last_error: Optional[str] = None

    def load_floor(self) -> None:
        """Read the highest catalog record (``ApprovalStoreUnavailable`` when the store does not
        answer); until this succeeds no catalog is accepted and no release is admitted."""
        if self._records is None:
            return
        floor = self._records.catalog_floor()
        with self._lock:
            if self._floor is None or (floor is not None and floor[0] > self._floor[0]):
                self._floor = floor
            self._floor_loaded = True

    def _against_held(self, catalog: dict, digest: str) -> bool:
        """Under the lock: whether ``catalog`` replaces the held one (False: it is the held one);
        ``ValueError`` when it is older, or another catalog of the same ``issued_at``."""
        floor = self._floor
        if floor is not None:
            if catalog["issued_at"] < floor[0]:
                raise ValueError("an older catalog than the newest one accepted")
            if catalog["issued_at"] == floor[0] and digest != floor[1]:
                raise ValueError("another catalog with the issued_at of the newest one accepted")
        if self._catalog is not None:
            if catalog["issued_at"] < self._catalog["issued_at"]:
                raise ValueError("an older catalog than the one held")
            if catalog["issued_at"] == self._catalog["issued_at"]:
                if digest == self._digest:
                    return False
                raise ValueError("another catalog with the held issued_at")
        return True

    def _record(self, issued_at, digest: str) -> None:
        """Write the catalog's record once (``CatalogUnavailable`` when the store does not
        answer); ``ValueError`` when another catalog of this ``issued_at`` was recorded."""
        from chutes_key_vault.store import ApprovalStoreUnavailable

        try:
            if not self._records.create_catalog(issued_at, digest):
                recorded = self._records.read_catalog(issued_at)
                if recorded != digest:
                    raise ValueError("another catalog with this issued_at was accepted")
        except ApprovalStoreUnavailable as exc:
            raise CatalogUnavailable(f"the catalog record was not written: {exc}") from exc

    def offer(self, envelope) -> bool:
        """Verify ``envelope`` and keep it if it is at least as new as the one held and the
        newest one recorded; raises ``ValueError`` when it does not verify or is older, and
        ``CatalogUnavailable`` before the floor is loaded or when its record cannot be written.
        True when it replaced the held one.
        """
        catalog = verified_catalog(
            envelope,
            environment=self._cfg.environment,
            audience=self._cfg.audience,
            public_key=self._cfg.publisher_pem,
            now=self._clock(),
        )
        digest = hashlib.sha256(_decode(envelope["payload"])).hexdigest()
        with self._lock:
            if not self._floor_loaded:
                raise CatalogUnavailable("the catalog floor is not loaded yet")
            if not self._against_held(catalog, digest):
                return False
            floor = self._floor
        if self._records is not None and (
            floor is None or catalog["issued_at"] > floor[0]
        ):
            self._record(catalog["issued_at"], digest)
        with self._lock:
            # Another offer may have taken a newer catalog while the record was written.
            if not self._against_held(catalog, digest):
                return False
            self._digest = digest
            self._catalog = catalog
            self._entries = release_entries(catalog)
            if self._floor is None or catalog["issued_at"] > self._floor[0]:
                self._floor = (catalog["issued_at"], digest)
            return True

    def current(self) -> tuple[dict, list[ReleaseEntry]]:
        with self._lock:
            if not self._floor_loaded:
                raise CatalogUnavailable("the catalog floor is not loaded yet")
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
            floor = {
                "floor_loaded": self._floor_loaded,
                "floor_issued_at": self._floor[0] if self._floor else None,
            }
            if self._catalog is None:
                return {"held": False, "last_error": self.last_error, **floor}
            return {
                "held": True,
                "issued_at": self._catalog["issued_at"],
                "expires_at": self._catalog["expires_at"],
                "release_entries": [e.name for e in self._entries],
                "last_error": self.last_error,
                **floor,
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
        delay = 5
        while not stop.is_set() and not self._floor_loaded:
            try:
                self.load_floor()
            except Exception as exc:  # noqa: BLE001 - retried; the cause is shown on /healthz
                self.last_error = f"floor: {type(exc).__name__}: {exc}"[:300]
                stop.wait(delay)
                delay = min(delay * 2, 60)
        while not stop.is_set():
            self.pull_once()
            stop.wait(self._cfg.refresh_seconds)
