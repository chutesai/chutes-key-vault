"""Genesis and restore of the master key M.

Every boot restores M from the backup object through Cloud KMS, which releases the plaintext only
to the published image digest (the pool condition and the key's IAM). The first replica that finds
no backup object makes M (32 bytes from ``os.urandom`` inside the TD), encrypts it with the KMS key
and creates the object with ``ifGenerationMatch=0``; a replica that loses that race discards its M
and restores the winner's. M lives only in this process's memory: it is never written, logged or
returned, and the backup holds only KMS ciphertext. The bucket's locked retention policy keeps the
object from being deleted or replaced, so a missing object always means "never made".
"""

from __future__ import annotations

import base64
import json
import os
from typing import Optional, Protocol

from chutes_key_vault import crypto

BACKUP_SCHEMA = "chutes.key-vault-backup.v1"
BACKUP_KEYS = frozenset({"schema", "kms_key", "ciphertext", "kid", "ed25519_pub"})
MASTER_AAD = b"chutes-key-vault/master/v1"


class Backend(Protocol):
    kms_key: str

    def read_backup(self) -> Optional[bytes]: ...

    def create_backup(self, content: bytes) -> bool: ...

    def kms_encrypt(self, plaintext: bytes, aad: bytes) -> bytes: ...

    def kms_decrypt(self, ciphertext: bytes, aad: bytes) -> bytes: ...


class BackupError(RuntimeError):
    pass


def backup_document(kms_key: str, ciphertext: bytes, keys: crypto.VaultKeys) -> bytes:
    return crypto.canonical(
        {
            "schema": BACKUP_SCHEMA,
            "kms_key": kms_key,
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "kid": keys.kid,
            "ed25519_pub": keys.public_b64url,
        }
    )


def restore(backend: Backend, content: bytes) -> tuple[crypto.VaultKeys, bytes]:
    """M from the backup object; the object's public kid must be the restored key's."""
    try:
        document = json.loads(content)
    except ValueError as exc:
        raise BackupError("the backup object is not JSON") from exc
    if (
        not isinstance(document, dict)
        or set(document) != BACKUP_KEYS
        or document["schema"] != BACKUP_SCHEMA
        or document["kms_key"] != backend.kms_key
    ):
        raise BackupError("the backup object is not this service's backup")
    master = backend.kms_decrypt(base64.b64decode(document["ciphertext"]), MASTER_AAD)
    if len(master) != 32:
        raise BackupError("the backup does not hold a 32-byte master key")
    keys = crypto.derive(master)
    if keys.kid != document["kid"] or keys.public_b64url != document["ed25519_pub"]:
        raise BackupError("the backup's key id is not the restored key's")
    return keys, master


def obtain(backend: Backend) -> tuple[crypto.VaultKeys, str]:
    """``(keys, how)``, how in ``restored``, ``genesis``, ``restored-after-race``."""
    content = backend.read_backup()
    if content is not None:
        keys, _ = restore(backend, content)
        return keys, "restored"
    master = os.urandom(32)
    keys = crypto.derive(master)
    ciphertext = backend.kms_encrypt(master, MASTER_AAD)
    # The plaintext is only in memory; the ciphertext must round-trip before it is committed.
    if backend.kms_decrypt(ciphertext, MASTER_AAD) != master:
        raise BackupError("KMS did not round-trip the new master key")
    del master
    if backend.create_backup(backup_document(backend.kms_key, ciphertext, keys)):
        return keys, "genesis"
    content = backend.read_backup()
    if content is None:
        raise BackupError("the backup object lost the race but cannot be read")
    keys, _ = restore(backend, content)
    return keys, "restored-after-race"
