"""Derived keys, blobs, and the master key's genesis, race and restore."""

from __future__ import annotations

import json

import pytest
from chutes_key_vault import crypto, master


def test_derive_is_deterministic_and_separates_purposes():
    first, second = crypto.derive(b"\x07" * 32), crypto.derive(b"\x07" * 32)
    assert first.kek == second.kek and first.public_raw == second.public_raw
    assert first.kid == second.kid and len(first.kid) == 16
    assert first.kek != crypto.derive(b"\x08" * 32).kek
    assert first.kek != first.signing_key.private_bytes_raw()


def test_derive_refuses_a_short_master():
    with pytest.raises(ValueError):
        crypto.derive(b"\x00" * 31)


AK = crypto.b64url(
    bytes(range(32))
)  # any 32 bytes on the curve is a valid Ed25519 public key


def test_wrap_unwrap_round_trip(keys):
    blob = crypto.wrap(keys, "vol-1", "owner-1", AK)
    assert set(blob) == crypto.BLOB_KEYS and blob["kid"] == keys.kid and blob["v"] == 2
    opened = crypto.unwrap(keys, blob)
    assert len(opened.volume_key) == 32
    assert (opened.volume_id, opened.owner_id, opened.approval_key) == (
        "vol-1",
        "owner-1",
        AK,
    )
    assert crypto.passphrase(opened.volume_key).startswith("ccv1:")


def test_each_wrap_makes_a_new_key(keys):
    first = crypto.unwrap(keys, crypto.wrap(keys, "vol-1", "owner-1", AK)).volume_key
    second = crypto.unwrap(keys, crypto.wrap(keys, "vol-1", "owner-1", AK)).volume_key
    assert first != second


@pytest.mark.parametrize(
    "field,value",
    [
        ("volume_id", "vol-2"),
        ("owner_id", "owner-2"),
        ("approval_key", crypto.b64url(bytes(range(1, 33)))),
        ("ct", "AAAA"),
        ("n", crypto.b64url(b"\0" * 12)),
        ("v", 1),
    ],
)
def test_a_blob_edit_does_not_open(keys, field, value):
    blob = crypto.wrap(keys, "vol-1", "owner-1", AK)
    blob[field] = value
    with pytest.raises(crypto.BlobError):
        crypto.unwrap(keys, blob)


def test_a_version_1_blob_is_refused(keys):
    blob = crypto.wrap(keys, "vol-1", "owner-1", AK)
    del blob["approval_key"]
    blob["v"] = 1
    with pytest.raises(crypto.BlobError, match="version 2"):
        crypto.unwrap(keys, blob)


def test_a_blob_of_another_service_does_not_open(keys):
    blob = crypto.wrap(crypto.derive(b"\x09" * 32), "vol-1", "owner-1", AK)
    with pytest.raises(crypto.BlobError, match="another key service"):
        crypto.unwrap(keys, blob)


def test_another_service_cannot_forge_the_kid(keys):
    blob = crypto.wrap(crypto.derive(b"\x09" * 32), "vol-1", "owner-1", AK)
    blob["kid"] = keys.kid
    with pytest.raises(crypto.BlobError):
        crypto.unwrap(keys, blob)


def test_wrap_refuses_malformed_ids_and_approval_keys(keys):
    with pytest.raises(ValueError):
        crypto.wrap(keys, "", "owner", AK)
    with pytest.raises(ValueError):
        crypto.wrap(keys, "vol 1", "owner", AK)
    for bad in (None, "", AK + "A", AK[:-1], AK[:-1] + "=", "!" * 43, 7):
        with pytest.raises(ValueError):
            crypto.wrap(keys, "vol-1", "owner", bad)
    # A non-canonical encoding of the same 32 bytes (last character's unused bits set).
    raw = crypto.unb64url(AK, 32)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    sloppy = AK[:-1] + alphabet[alphabet.index(AK[-1]) | 1]
    assert crypto.unb64url(sloppy, 32) == raw and sloppy != AK
    assert not crypto.valid_approval_key(sloppy)


class FakeBackend:
    """A KMS that XORs with a secret pad (ciphertext != plaintext) and a create-once object."""

    kms_key = "projects/p-test/locations/us/keyRings/key-vault/cryptoKeys/master"

    def __init__(self, *, lose_race_to=None, deny=False):
        self.object = None
        self.lose_race_to = lose_race_to
        self.deny = deny
        self.decrypts = 0
        self._pad = bytes(range(100, 132))

    def read_backup(self):
        return self.object

    def create_backup(self, content):
        if self.lose_race_to is not None:
            self.object, self.lose_race_to = self.lose_race_to, None
            return False
        if self.object is not None:
            return False
        self.object = content
        return True

    def kms_encrypt(self, plaintext, aad):
        assert aad == master.MASTER_AAD
        return b"kms:" + bytes(a ^ b for a, b in zip(plaintext, self._pad))

    def kms_decrypt(self, ciphertext, aad):
        if self.deny:
            raise PermissionError("PERMISSION_DENIED")
        assert aad == master.MASTER_AAD and ciphertext.startswith(b"kms:")
        self.decrypts += 1
        return bytes(a ^ b for a, b in zip(ciphertext[4:], self._pad))


def test_genesis_then_every_replica_restores_the_same_key():
    backend = FakeBackend()
    keys, how = master.obtain(backend)
    assert how == "genesis" and backend.object is not None
    again, how_again = master.obtain(backend)
    assert how_again == "restored" and again.kid == keys.kid and again.kek == keys.kek


def test_the_backup_never_holds_the_master_or_derived_keys():
    backend = FakeBackend()
    keys, _ = master.obtain(backend)
    restored_master = master.restore(backend, backend.object)[1]
    document = json.loads(backend.object)
    assert set(document) == master.BACKUP_KEYS
    for secret in (restored_master, keys.kek, keys.signing_key.private_bytes_raw()):
        assert secret not in backend.object
        assert secret.hex().encode() not in backend.object
        assert crypto.b64url(secret).encode() not in backend.object


def test_a_replica_that_loses_the_genesis_race_restores_the_winner():
    winner = FakeBackend()
    winner_keys, _ = master.obtain(winner)
    loser = FakeBackend(lose_race_to=winner.object)
    keys, how = master.obtain(loser)
    assert how == "restored-after-race" and keys.kid == winner_keys.kid


def test_restore_refuses_another_kms_key_or_kid():
    backend = FakeBackend()
    master.obtain(backend)
    document = json.loads(backend.object)
    other = dict(
        document, kms_key="projects/p-test/locations/us/keyRings/x/cryptoKeys/y"
    )
    with pytest.raises(master.BackupError):
        master.restore(backend, json.dumps(other).encode())
    forged = dict(document, kid="0" * 16)
    with pytest.raises(master.BackupError, match="key id"):
        master.restore(backend, json.dumps(forged).encode())
    with pytest.raises(master.BackupError):
        master.restore(backend, b"not json")


def test_without_kms_release_no_key_is_obtained():
    backend = FakeBackend()
    master.obtain(backend)
    backend.deny = True
    with pytest.raises(PermissionError):
        master.obtain(backend)
