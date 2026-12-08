"""Owner-held keys: the recovery phrase, the key it derives and that key's check.

One format for every owner-held key: an owner VM's disk, opened at boot, and a container volume
derive their key from the same phrase format.

- **Phrase.** 24 BIP-39 English words: 256-bit entropy E and an 8-bit checksum (the first byte of
  SHA-256(E)). Input is case-insensitive, any whitespace separates words, and a word may be shortened
  to its first 4 letters (the list's words are unique by them). The list is
  ``bip39_english.txt``, the BIP-39 English wordlist; its sha256 is pinned (``WORDLIST_SHA256``).
- **Key.** ``K = HKDF-SHA256(IKM=E, salt="chutes-owner-key/v1", info=LABEL, L=32)``. LABEL is
  ``owner-vm-os:<vm_id>`` (an owner VM's disk) or ``container-volume:<volume_id>``.
- **Check.** ``key_check = sha256("chutes-owner-key-check/v1\\0" ‖ LABEL ‖ "\\0" ‖ K)``, lowercase hex:
  a guest refuses a wrong key with it before it calls cryptsetup.

An owner VM's boot code hands K raw to cryptsetup (as it does a 32-byte ``volume_key``); the
guest agent uses ``passphrase(K)`` (``ccv1:`` + padded base64url) as the container volume's
passphrase.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Optional

WORDLIST_FILE = Path(__file__).with_name("bip39_english.txt")
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
WORD_COUNT = 24
ENTROPY_BYTES = 32
PREFIX_LETTERS = 4
KEY_SALT = b"chutes-owner-key/v1"
CHECK_LABEL = b"chutes-owner-key-check/v1"
OWNER_VM_LABEL = "owner-vm-os:"
VOLUME_LABEL = "container-volume:"
PASSPHRASE_PREFIX = "ccv1:"
MAX_INPUT = 4096


class PhraseInvalid(ValueError):
    """The text is not a valid recovery phrase. ``detail`` says why, without echoing the words:
    ``count`` (not 24 words), ``word:<n>`` (word n, 1-based, is not in the list) or ``checksum``.
    """

    def __init__(self, detail: str):
        self.detail = detail
        super().__init__(f"not a valid recovery phrase ({detail})")


@functools.lru_cache(maxsize=1)
def wordlist() -> tuple:
    """The 2048 BIP-39 English words, in order; refused when the file is not the pinned one."""
    data = WORDLIST_FILE.read_bytes()
    if hashlib.sha256(data).hexdigest() != WORDLIST_SHA256:
        raise RuntimeError("the vendored BIP-39 word list is not the pinned one")
    words = tuple(data.decode("ascii").split())
    if len(words) != 2048 or len(set(words)) != 2048:
        raise RuntimeError("the BIP-39 word list does not hold 2048 distinct words")
    return words


@functools.lru_cache(maxsize=1)
def _index() -> tuple:
    words = wordlist()
    full = {word: number for number, word in enumerate(words)}
    short = {}
    for number, word in enumerate(words):
        if len(word) > PREFIX_LETTERS:
            short[word[:PREFIX_LETTERS]] = number
    return full, short


def words_of(entropy: bytes) -> list:
    """The 24 words of 32 bytes of entropy."""
    if not isinstance(entropy, (bytes, bytearray)) or len(entropy) != ENTROPY_BYTES:
        raise ValueError("the entropy is 32 bytes")
    checksum = hashlib.sha256(bytes(entropy)).digest()[0]
    bits = (int.from_bytes(bytes(entropy), "big") << 8) | checksum
    words = wordlist()
    return [
        words[(bits >> (11 * (WORD_COUNT - 1 - position))) & 0x7FF]
        for position in range(WORD_COUNT)
    ]


def generate() -> tuple:
    """Fresh entropy and its words: ``(entropy, words)``."""
    entropy = secrets.token_bytes(ENTROPY_BYTES)
    return entropy, words_of(entropy)


def _word_number(token: str) -> Optional[int]:
    full, short = _index()
    if token in full:
        return full[token]
    if len(token) == PREFIX_LETTERS:
        return short.get(token)
    return None


def parse(text: str) -> bytes:
    """The entropy of a typed phrase, or ``PhraseInvalid``."""
    if not isinstance(text, str) or len(text) > MAX_INPUT:
        raise PhraseInvalid("count")
    tokens = text.lower().split()
    if len(tokens) != WORD_COUNT:
        raise PhraseInvalid("count")
    bits = 0
    for position, token in enumerate(tokens, start=1):
        number = _word_number(token) if token.isascii() else None
        if number is None:
            raise PhraseInvalid(f"word:{position}")
        bits = (bits << 11) | number
    entropy = (bits >> 8).to_bytes(ENTROPY_BYTES, "big")
    if hashlib.sha256(entropy).digest()[0] != bits & 0xFF:
        raise PhraseInvalid("checksum")
    return entropy


def matches(words: list, positions: list, typed: list) -> bool:
    """The confirmation: the typed words are the phrase's words at ``positions`` (1-based), each
    full or by its first 4 letters."""
    if len(positions) != len(typed):
        return False
    ok = True
    for position, token in zip(positions, typed):
        if not isinstance(token, str) or not 1 <= position <= len(words):
            return False
        number = _word_number(token.strip().lower())
        expected = wordlist().index(words[position - 1])
        ok &= number == expected
    return ok


def owner_vm_label(vm_id: str) -> str:
    return OWNER_VM_LABEL + vm_id


def volume_label(volume_id: str) -> str:
    return VOLUME_LABEL + volume_id


def derive_key(entropy: bytes, label: str) -> bytearray:
    """K for ``label`` (HKDF-SHA256, 32 bytes), as a bytearray its holder can zero."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    if len(entropy) != ENTROPY_BYTES or not isinstance(label, str) or not label:
        raise ValueError("a key needs 32 bytes of entropy and a label")
    return bytearray(
        HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=KEY_SALT,
            info=label.encode("utf-8"),
        ).derive(bytes(entropy))
    )


def key_check(key: bytes, label: str) -> str:
    """The key's check for ``label`` (lowercase hex)."""
    if len(key) != 32:
        raise ValueError("a key is 32 bytes")
    return hashlib.sha256(
        CHECK_LABEL + b"\0" + label.encode("utf-8") + b"\0" + bytes(key)
    ).hexdigest()


def check_matches(key: bytes, label: str, expected: str) -> bool:
    return isinstance(expected, str) and hmac.compare_digest(
        key_check(key, label), expected
    )


def passphrase(key: bytes) -> str:
    """The container volume passphrase of K: ``ccv1:`` + padded base64url."""
    if len(key) != 32:
        raise ValueError("a key is 32 bytes")
    return PASSPHRASE_PREFIX + base64.urlsafe_b64encode(bytes(key)).decode("ascii")
