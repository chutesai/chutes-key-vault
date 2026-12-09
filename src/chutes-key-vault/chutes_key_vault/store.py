"""The service's write-once records in the backup bucket.

Every record is one object created with ``ifGenerationMatch=0`` that holds 64 ASCII hex
characters:

- ``approvals/<volume_id>/binding`` (the baked ``approval_prefix``): the volume's binding, sha256 of
  the owner and approval key ``/v1/wrap`` made the volume for (``approval.binding_sha256``).
- ``approvals/<volume_id>/<sequence>`` (the decimal sequence): an approval record, sha256 of the
  approval's hash and the key that signed it (``approval.record_sha256``). Sequences are contiguous
  (``/v1/approve`` creates ``n`` only when ``n-1`` exists), so the highest approval of a volume can
  never be rolled back.
- ``catalogs/<issued_at>`` (``config.CATALOG_PREFIX``): a trust catalog the service accepted,
  sha256 of its signed payload. The highest is the floor a restarted replica loads before it
  releases anything.

The service keeps no state of its own and replicas need no coordination: a create race has one
winner, and the other replica reads the winner's object.

The store reads every version of the records, live and noncurrent: a record's value is its first
generation, and a volume's highest sequence counts noncurrent versions too. With Object Versioning
on, deleting or replacing a live object succeeds and leaves the old version noncurrent, and the
bucket's locked retention keeps that version from being deleted. So neither a deleted newer
record nor a replaced one can roll anything back, whatever the bucket's versioning setting. The
service's principal needs ``storage.objects.list``.
"""

from __future__ import annotations

import json
import re
import threading
import urllib.parse
from typing import Callable, Optional, Protocol, Union

from chutes_key_vault.config import CATALOG_PREFIX

_HEX64 = re.compile(rb"[0-9a-f]{64}")
BINDING_RECORD = "binding"
Number = Union[int, float]


class ApprovalStoreUnavailable(RuntimeError):
    """The store gave no answer (unreachable, 5xx or an unexpected status): retryable."""


class ApprovalStore(Protocol):
    def create(self, volume_id: str, sequence: int, value: str) -> bool: ...

    def read(self, volume_id: str, sequence: int) -> Optional[str]:
        """The record's first generation, or None when no version of it ever existed."""

    def highest(self, volume_id: str) -> int:
        """The highest sequence any version names (0 when none)."""

    def create_binding(self, volume_id: str, value: str) -> bool: ...

    def read_binding(self, volume_id: str) -> Optional[str]: ...

    def create_catalog(self, issued_at: Number, value: str) -> bool: ...

    def read_catalog(self, issued_at: Number) -> Optional[str]: ...

    def catalog_floor(self) -> Optional[tuple[Number, str]]:
        """The highest recorded catalog ``(issued_at, payload_sha256)``, or None."""


def _body(raw: bytes) -> str:
    if not _HEX64.fullmatch(raw):
        raise ApprovalStoreUnavailable("a stored record is not 64 hex")
    return raw.decode("ascii")


def catalog_name(issued_at: Number) -> str:
    """``catalogs/<issued_at>``: the catalog's ``issued_at`` as canonical JSON (an integer for the
    site's catalogs)."""
    if type(issued_at) not in {int, float}:
        raise ValueError("issued_at is not a number")
    return CATALOG_PREFIX + json.dumps(issued_at, allow_nan=False)


def _issued_at(name: str) -> Optional[Number]:
    """The ``issued_at`` a catalog record's name holds, or None for any other name."""
    tail = name[len(CATALOG_PREFIX) :]
    try:
        value = json.loads(tail)
    except ValueError:
        return None
    if type(value) not in {int, float} or catalog_name(value) != name:
        return None
    return value


class MemoryApprovalStore:
    """A versioned store in memory for tests: generations per object, and a live flag an attacker
    may clear (``delete_live``) or replace (``replace_live``)."""

    def __init__(self):
        self.objects: dict = {}  # object name -> [generation bodies]
        self.live: set = set()
        self._lock = threading.Lock()
        self.fail = False

    def _check(self):
        if self.fail:
            raise ApprovalStoreUnavailable("store down")

    @staticmethod
    def name(volume_id: str, record) -> str:
        return f"approvals/{volume_id}/{record}"

    def _create(self, name: str, value: str) -> bool:
        self._check()
        with self._lock:
            if name in self.live:
                return False
            self.objects.setdefault(name, []).append(value.encode("ascii"))
            self.live.add(name)
            return True

    def _first(self, name: str) -> Optional[str]:
        self._check()
        generations = self.objects.get(name)
        return None if not generations else _body(generations[0])

    def create(self, volume_id: str, sequence: int, value: str) -> bool:
        return self._create(self.name(volume_id, int(sequence)), value)

    def read(self, volume_id: str, sequence: int) -> Optional[str]:
        return self._first(self.name(volume_id, int(sequence)))

    def highest(self, volume_id: str) -> int:
        self._check()
        folder = self.name(volume_id, "")
        return max(
            (
                int(name[len(folder) :])
                for name in self.objects
                if name.startswith(folder) and name[len(folder) :].isdigit()
            ),
            default=0,
        )

    def create_binding(self, volume_id: str, value: str) -> bool:
        return self._create(self.name(volume_id, BINDING_RECORD), value)

    def read_binding(self, volume_id: str) -> Optional[str]:
        return self._first(self.name(volume_id, BINDING_RECORD))

    def create_catalog(self, issued_at: Number, value: str) -> bool:
        return self._create(catalog_name(issued_at), value)

    def read_catalog(self, issued_at: Number) -> Optional[str]:
        return self._first(catalog_name(issued_at))

    def catalog_floor(self) -> Optional[tuple[Number, str]]:
        self._check()
        recorded = [
            (value, name)
            for name in self.objects
            if name.startswith(CATALOG_PREFIX)
            and (value := _issued_at(name)) is not None
        ]
        if not recorded:
            return None
        issued_at, name = max(recorded)
        return issued_at, self._first(name)

    def delete_live(self, volume_id: str, sequence) -> None:
        self.live.discard(self.name(volume_id, sequence))

    def replace_live(self, volume_id: str, sequence, body: bytes) -> None:
        name = self.name(volume_id, sequence)
        self.objects.setdefault(name, []).append(body)
        self.live.add(name)


class GcsApprovalStore:
    """The store in the baked backup bucket, through the replica's federated token."""

    def __init__(self, bucket: str, prefix: str, token: Callable[[], str]):
        self.bucket = bucket
        self.prefix = prefix
        self._token = token

    def object_name(self, volume_id: str, record) -> str:
        return f"{self.prefix}{volume_id}/{record}"

    def _unavailable(self, exc: Exception) -> ApprovalStoreUnavailable:
        return ApprovalStoreUnavailable(f"{type(exc).__name__}: {exc}"[:300])

    def _create(self, name: str, value: str) -> bool:
        from chutes_key_vault.gcp import GCS_UPLOAD, GcpError, _request

        url = (
            GCS_UPLOAD
            + self.bucket
            + "/o?uploadType=media&ifGenerationMatch=0&name="
            + urllib.parse.quote(name, safe="")
        )
        try:
            status, raw = _request(
                "POST",
                url,
                token=self._token(),
                body=value.encode("ascii"),
                content_type="text/plain",
            )
        except GcpError as exc:
            raise ApprovalStoreUnavailable(str(exc)[:300]) from exc
        except Exception as exc:  # noqa: BLE001 - the STS exchange and transport alike
            raise self._unavailable(exc) from exc
        if status == 412:
            return False
        if status != 200:
            raise ApprovalStoreUnavailable(
                f"record create failed ({status}): {raw[:200]!r}"
            )
        return True

    def _versions(self, prefix: str) -> dict:
        from chutes_key_vault.gcp import list_generations

        try:
            return list_generations(self.bucket, prefix, self._token)
        except Exception as exc:  # noqa: BLE001 - GcpError, the STS exchange, a bad answer
            raise self._unavailable(exc) from exc

    def _first(self, name: str, generations: Optional[list] = None) -> Optional[str]:
        from chutes_key_vault.gcp import read_generation

        if generations is None:
            generations = self._versions(name).get(name)
        if not generations:
            return None
        try:
            raw = read_generation(self.bucket, name, generations[0], self._token)
        except Exception as exc:  # noqa: BLE001
            raise self._unavailable(exc) from exc
        return _body(raw.strip())

    def create(self, volume_id: str, sequence: int, value: str) -> bool:
        return self._create(self.object_name(volume_id, int(sequence)), value)

    def read(self, volume_id: str, sequence: int) -> Optional[str]:
        return self._first(self.object_name(volume_id, int(sequence)))

    def highest(self, volume_id: str) -> int:
        folder = self.object_name(volume_id, "")
        sequences = [0]
        for name in self._versions(folder):
            tail = name[len(folder) :]
            if tail.isdigit() and tail.isascii() and str(int(tail)) == tail:
                sequences.append(int(tail))
        return max(sequences)

    def create_binding(self, volume_id: str, value: str) -> bool:
        return self._create(self.object_name(volume_id, BINDING_RECORD), value)

    def read_binding(self, volume_id: str) -> Optional[str]:
        return self._first(self.object_name(volume_id, BINDING_RECORD))

    def create_catalog(self, issued_at: Number, value: str) -> bool:
        return self._create(catalog_name(issued_at), value)

    def read_catalog(self, issued_at: Number) -> Optional[str]:
        return self._first(catalog_name(issued_at))

    def catalog_floor(self) -> Optional[tuple[Number, str]]:
        versions = self._versions(CATALOG_PREFIX)
        recorded = [
            (value, name)
            for name in versions
            if (value := _issued_at(name)) is not None
        ]
        if not recorded:
            return None
        issued_at, name = max(recorded)
        return issued_at, self._first(name, versions[name])
