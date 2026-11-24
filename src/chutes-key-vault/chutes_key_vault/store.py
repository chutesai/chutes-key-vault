"""The approval store: one write-once object per volume and sequence in the backup bucket.

``approvals/<volume_id>/<sequence>`` (the baked ``approval_prefix``, the decimal sequence) holds the
approval's ``approval_sha256`` as 64 ASCII hex characters. Objects are created with
``ifGenerationMatch=0``. Sequences are contiguous (``/v1/approve`` creates ``n`` only when ``n-1``
exists), so the highest approval of a volume can never be rolled back and the service keeps no
state of its own. Replicas need no coordination: a create race has one winner, and the other
replica reads the winner's object.

The store reads every version of the records, live and noncurrent: a record's value is its first
generation, and a volume's highest sequence counts noncurrent versions too. With Object Versioning
on, deleting or replacing a live object succeeds and leaves the old version noncurrent, and the
bucket's locked retention keeps that version from being deleted. So neither a deleted newer
approval nor a replaced record can roll an approval back, whatever the bucket's versioning setting.
The service's principal needs ``storage.objects.list``.
"""

from __future__ import annotations

import re
import threading
import urllib.parse
from typing import Callable, Optional, Protocol

_HEX64 = re.compile(rb"[0-9a-f]{64}")


class ApprovalStoreUnavailable(RuntimeError):
    """The store gave no answer (unreachable, 5xx or an unexpected status): retryable."""


class ApprovalStore(Protocol):
    def create(self, volume_id: str, sequence: int, approval_sha256: str) -> bool: ...

    def read(self, volume_id: str, sequence: int) -> Optional[str]:
        """The record's first generation, or None when no version of it ever existed."""

    def highest(self, volume_id: str) -> int:
        """The highest sequence any version names (0 when none)."""


def _body(raw: bytes) -> str:
    if not _HEX64.fullmatch(raw):
        raise ApprovalStoreUnavailable("a stored approval record is not 64 hex")
    return raw.decode("ascii")


class MemoryApprovalStore:
    """A versioned store in memory for tests: generations per record, and a live flag an
    attacker may clear (``delete_live``) or replace (``replace_live``)."""

    def __init__(self):
        self.objects: dict = {}  # (volume_id, sequence) -> [generation bodies]
        self.live: set = set()
        self._lock = threading.Lock()
        self.fail = False

    def _check(self):
        if self.fail:
            raise ApprovalStoreUnavailable("store down")

    def create(self, volume_id: str, sequence: int, approval_sha256: str) -> bool:
        self._check()
        with self._lock:
            key = (volume_id, sequence)
            if key in self.live:
                return False
            self.objects.setdefault(key, []).append(approval_sha256.encode("ascii"))
            self.live.add(key)
            return True

    def read(self, volume_id: str, sequence: int) -> Optional[str]:
        self._check()
        generations = self.objects.get((volume_id, sequence))
        return None if not generations else _body(generations[0])

    def highest(self, volume_id: str) -> int:
        self._check()
        return max((seq for vol, seq in self.objects if vol == volume_id), default=0)

    def delete_live(self, volume_id: str, sequence: int) -> None:
        self.live.discard((volume_id, sequence))

    def replace_live(self, volume_id: str, sequence: int, body: bytes) -> None:
        self.objects.setdefault((volume_id, sequence), []).append(body)
        self.live.add((volume_id, sequence))


class GcsApprovalStore:
    """The store in the baked backup bucket, through the replica's federated token."""

    def __init__(self, bucket: str, prefix: str, token: Callable[[], str]):
        self.bucket = bucket
        self.prefix = prefix
        self._token = token

    def object_name(self, volume_id: str, sequence: int) -> str:
        return f"{self.prefix}{volume_id}/{int(sequence)}"

    def _call(self, method, url, body=None):
        from chutes_key_vault.gcp import GcpError, _request

        try:
            return _request(
                method,
                url,
                token=self._token(),
                body=body,
                content_type="text/plain",
            )
        except GcpError as exc:
            raise ApprovalStoreUnavailable(str(exc)[:300]) from exc
        except Exception as exc:  # noqa: BLE001 - the STS exchange and transport alike
            raise ApprovalStoreUnavailable(
                f"{type(exc).__name__}: {exc}"[:300]
            ) from exc

    def create(self, volume_id: str, sequence: int, approval_sha256: str) -> bool:
        from chutes_key_vault.gcp import GCS_UPLOAD

        url = (
            GCS_UPLOAD
            + self.bucket
            + "/o?uploadType=media&ifGenerationMatch=0&name="
            + urllib.parse.quote(self.object_name(volume_id, sequence), safe="")
        )
        status, raw = self._call("POST", url, approval_sha256.encode("ascii"))
        if status == 412:
            return False
        if status != 200:
            raise ApprovalStoreUnavailable(
                f"approval record create failed ({status}): {raw[:200]!r}"
            )
        return True

    def _versions(self, prefix: str) -> dict:
        from chutes_key_vault.gcp import list_generations

        try:
            return list_generations(self.bucket, prefix, self._token)
        except (
            Exception
        ) as exc:  # noqa: BLE001 - GcpError, the STS exchange, a bad answer
            raise ApprovalStoreUnavailable(
                f"{type(exc).__name__}: {exc}"[:300]
            ) from exc

    def read(self, volume_id: str, sequence: int) -> Optional[str]:
        from chutes_key_vault.gcp import read_generation

        name = self.object_name(volume_id, sequence)
        generations = self._versions(name).get(name)
        if not generations:
            return None
        try:
            raw = read_generation(self.bucket, name, generations[0], self._token)
        except Exception as exc:  # noqa: BLE001
            raise ApprovalStoreUnavailable(
                f"{type(exc).__name__}: {exc}"[:300]
            ) from exc
        return _body(raw.strip())

    def highest(self, volume_id: str) -> int:
        folder = f"{self.prefix}{volume_id}/"
        sequences = [0]
        for name in self._versions(folder):
            tail = name[len(folder) :]
            if tail.isdigit() and tail.isascii() and str(int(tail)) == tail:
                sequences.append(int(tail))
        return max(sequences)
