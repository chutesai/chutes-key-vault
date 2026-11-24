"""``chutes-attest e2e-keys``: verified E2E keys for e2ee-proxy.

e2ee-proxy cannot verify TDX, SEV-SNP or NVIDIA evidence itself, so it encrypts only to an E2E key
this verifier attested. For a chute, the producer lists instances through the API's E2E discovery
route (``GET /e2e/instances/{chute_id}``, a random sample of at most five eligible instances per
call, so the result is the union of up to ``rounds`` listings and may miss instances), fetches each
instance's evidence-v2 bundle from the validator relay (``GET
/instances/{id}/evidence?nonce=&schema=2``, the same API key) and verifies it with
``verify_runtime_bundle``. No TLS connection to the instance is needed: the quote binds the
statement's agent key and the agent signs the statement, including ``keys.e2e_pubkey``.

An instance is emitted only when its verification passed and the statement matches the chute and
its listing entry: ``workload.chute_id`` equal to the chute the keys are for (an instance of
another chute listed under this one is refused whatever the intent pins), ``workload.instance_id``
equal, ``keys.e2e_pubkey`` equal (and, when listed, ``keys.serving_spki_sha256``). Each entry
carries ``valid_until = verified_at + max_age`` and is refused after it. Document
(``chutes.e2e-verified-keys.v1``; a reader uses it only for requests to its ``chute_id``)::

    {"schema": "chutes.e2e-verified-keys.v1", "chute_id": ..., "verified_at": ISO-8601 Z,
     "instances": {instance_id: {"e2e_pubkey": base64 (1184 bytes), "serving_spki_sha256":
     hex64, "receipt_id": hex64, "statement_expires_at": ISO-8601 Z, "valid_until": ISO-8601 Z}}}

``serve`` runs a per-(chute, instance) cache behind a Unix socket answering
``GET /verify?chute_id=&instance_id=&e2e_pubkey=`` with ``{"verified": bool, "reason": str}``.
It verifies on a miss or after ``valid_until`` (a refusal is re-checked after
``refresh_seconds``) and requires the statement to name the requested chute; started with a
chute id it answers only for that chute.

Release status: under the default intent an instance whose release is superseded but not retired
stays verified (``release_active`` passes visibly) and every verification of it logs one warning
naming the successor; an intent with ``require_active_release: true`` refuses it. A retired
release's instance is refused, so its key is dropped at the next re-verification (at most
``max_age`` later).
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import secrets
import tempfile
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, quote, urlsplit

import httpx
from chutes_attest.statement import MAX_EVIDENCE_BYTES

SCHEMA = "chutes.e2e-verified-keys.v1"
E2E_PUBKEY_BYTES = 1184  # ML-KEM-768 public key
DEFAULT_MAX_AGE = 900
DEFAULT_ROUNDS = 3
DEFAULT_REFRESH_SECONDS = 60
DEFAULT_MAX_CACHE_ENTRIES = 4096
MAX_LISTING_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 8192
_API_KEY_RE = re.compile(r"[\x21-\x7e]{1,4096}")
logger = logging.getLogger(__name__)


class EvidenceV2Disabled(RuntimeError):
    """The validator's evidence-v2 relay is disabled: nothing can be verified."""


@dataclass
class TrustInputs:
    """The caller's trust inputs, exactly as ``verify_runtime_bundle`` takes them."""

    intent: Any
    receipts: list
    receipt_pubkey: str
    provenance_pubkey: str
    l0_publisher_registry: str
    transparency_checkpoint: Optional[dict] = None
    transparency_entries: Optional[list] = None
    allow_advisories: bool = False
    timeout: float = 120
    max_age: int = DEFAULT_MAX_AGE


def iso_z(moment: datetime) -> str:
    return (
        moment.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _parse_time(value: str) -> datetime:
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("timestamp without a timezone")
    return moment.astimezone(timezone.utc)


def api_origin(api_base: str) -> str:
    """The validator API origin: https, a host, no userinfo, query or fragment."""
    parts = urlsplit(api_base)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            "--api-base must be an https:// origin without userinfo, query or fragment"
        )
    return api_base.rstrip("/")


def api_client(api_base, api_key, *, timeout=120, transport=None) -> httpx.AsyncClient:
    """One client for the listing and the relay; the key goes only to the API origin.

    The key must be one token of visible ASCII (the CLI's ``bearer_credential`` rule), so no
    request can fail with the key in its error text; the error never contains it.
    """
    if not isinstance(api_key, str) or not _API_KEY_RE.fullmatch(api_key):
        raise ValueError("the API key is not one token of visible ASCII characters")
    return httpx.AsyncClient(
        base_url=api_origin(api_base),
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
        transport=transport,
    )


def valid_e2e_pubkey(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    return len(raw) == E2E_PUBKEY_BYTES


async def _bounded_json(response, limit):
    raw = bytearray()
    async for chunk in response.aiter_bytes():
        raw.extend(chunk)
        if len(raw) > limit:
            raise ValueError("response exceeds its size limit")
    return json.loads(raw)


async def list_instances(client, chute_id) -> list[dict]:
    """One listing: ``[{instance_id, e2e_pubkey, serving_spki_sha256 or None}]``."""
    try:
        async with client.stream(
            "GET", f"/e2e/instances/{quote(chute_id, safe='')}"
        ) as response:
            if response.status_code != 200:
                raise RuntimeError(
                    f"E2E instance listing failed: HTTP {response.status_code}"
                )
            body = await _bounded_json(response, MAX_LISTING_BYTES)
    except (httpx.HTTPError, OSError) as exc:
        # The request carries the API key: name the failure by class only, no chained text.
        raise RuntimeError(
            f"E2E instance listing failed ({type(exc).__name__})"
        ) from None
    instances = body.get("instances") if isinstance(body, dict) else None
    if not isinstance(instances, list):
        raise ValueError("malformed E2E instance listing")
    entries = []
    for entry in instances:
        if not isinstance(entry, dict) or not isinstance(entry.get("instance_id"), str):
            raise ValueError("malformed E2E instance listing entry")
        entries.append(
            {
                "instance_id": entry["instance_id"],
                "e2e_pubkey": entry.get("e2e_pubkey"),
                "serving_spki_sha256": entry.get("serving_spki_sha256"),
            }
        )
    return entries


async def fetch_bundle(client, instance_id, nonce) -> dict:
    """The instance's evidence-v2 bundle from the validator relay (never from the instance)."""
    try:
        async with client.stream(
            "GET",
            f"/instances/{quote(instance_id, safe='')}/evidence",
            params={"nonce": nonce, "schema": 2},
        ) as response:
            if response.status_code == 404:
                body = bytes(await response.aread())[:4096]
                if b"EVIDENCE_V2_DISABLED" in body:
                    raise EvidenceV2Disabled(
                        "the validator's evidence-v2 relay is disabled "
                        "(EVIDENCE_V2_DISABLED)"
                    )
            if response.status_code != 200:
                raise RuntimeError(
                    f"evidence relay failed: HTTP {response.status_code}"
                )
            return await _bounded_json(response, MAX_EVIDENCE_BYTES)
    except (httpx.HTTPError, OSError) as exc:
        # The request carries the API key: name the failure by class only, no chained text.
        raise RuntimeError(
            f"evidence relay request failed ({type(exc).__name__})"
        ) from None


async def verify_listed_instance(
    client, entry, trust: TrustInputs, *, chute_id, now=None
):
    """Verify one listing entry of ``chute_id``; returns ``(document entry or None, reason)``.

    ``EvidenceV2Disabled`` propagates (nothing can be verified); every other failure is a
    refusal of this instance with its reason. The verified statement must name ``chute_id``:
    the intent may pin other fields only (e.g. ``job_id``), and a key attested for one chute
    must never answer for another.
    """
    if not isinstance(chute_id, str) or not chute_id:
        raise ValueError("the chute the keys are for is required")
    from chutes_attest.runtime_verifier import verify_runtime_bundle

    listed_key = entry.get("e2e_pubkey")
    if not valid_e2e_pubkey(listed_key):
        return None, f"the listed E2E key is not a {E2E_PUBKEY_BYTES}-byte base64 key"
    nonce = secrets.token_hex(32)
    bundle = await fetch_bundle(client, entry["instance_id"], nonce)
    moment = now or datetime.now(timezone.utc)
    result = await verify_runtime_bundle(
        bundle,
        nonce=nonce,
        intent=trust.intent,
        receipts=trust.receipts,
        receipt_pubkey=trust.receipt_pubkey,
        provenance_pubkey=trust.provenance_pubkey,
        l0_publisher_registry=trust.l0_publisher_registry,
        transparency_checkpoint=trust.transparency_checkpoint,
        transparency_entries=trust.transparency_entries,
        allow_advisories=trust.allow_advisories,
        timeout=trust.timeout,
        now=moment,
    )
    if not result.passed:
        failing = next((check for check in result.checks if not check.passed), None)
        return None, (
            f"not verified: {failing.name}: {failing.detail}"
            if failing is not None
            else "not verified"
        )
    if bundle["statement"]["workload"]["chute_id"] != chute_id:
        return None, "the attested statement names another chute"
    identity = result.placement_identity or {}
    if identity.get("instance_id") != entry["instance_id"]:
        return None, "the attested statement names another instance"
    if result.e2e_pubkey != listed_key:
        return None, "the listed E2E key differs from the attested statement key"
    listed_spki = entry.get("serving_spki_sha256")
    if listed_spki is not None and listed_spki != result.serving_spki_sha256:
        return None, "the listed serving key differs from the attested one"
    if bundle.get("release_status") == "superseded":
        # Verified under the default intent (release_active passed visibly): one warning per
        # instance and verification, naming the successor (values logged with %r).
        logger.warning(
            "instance %r: release %r is superseded by %r; its E2E key stays verified until "
            "the release is retired",
            entry["instance_id"],
            bundle["statement"]["platform"]["release_id"],
            bundle.get("superseded_by_release_id"),
        )
    return {
        "e2e_pubkey": listed_key,
        "serving_spki_sha256": result.serving_spki_sha256,
        "receipt_id": result.receipt_id,
        "statement_expires_at": iso_z(_parse_time(bundle["statement"]["expires_at"])),
        "valid_until": iso_z(moment + timedelta(seconds=trust.max_age)),
    }, "verified"


async def collect(
    client, chute_id, trust: TrustInputs, *, rounds=DEFAULT_ROUNDS, now=None
):
    """File mode: the union of up to ``rounds`` listings, each instance verified once.

    Returns ``(document, refused)`` where ``refused`` maps instance ids to reasons.
    """
    if rounds < 1:
        raise ValueError("rounds must be at least 1")
    instances, refused, seen = {}, {}, set()
    for _ in range(rounds):
        for entry in await list_instances(client, chute_id):
            instance_id = entry["instance_id"]
            if instance_id in seen:
                continue
            seen.add(instance_id)
            try:
                verified, reason = await verify_listed_instance(
                    client, entry, trust, chute_id=chute_id, now=now
                )
            except EvidenceV2Disabled:
                raise
            except Exception as exc:  # one instance's failure never aborts the run
                verified, reason = None, f"could not verify: {exc}"
            if verified is not None:
                instances[instance_id] = verified
            else:
                refused[instance_id] = reason
    document = {
        "schema": SCHEMA,
        "chute_id": chute_id,
        "verified_at": iso_z(now or datetime.now(timezone.utc)),
        "instances": instances,
    }
    return document, refused


def write_document(path, document) -> None:
    """Atomically replace ``path`` (readable by the proxy) with the document."""
    target = Path(path)
    handle, temporary = tempfile.mkstemp(
        prefix=".e2e-keys-", dir=str(target.parent) if str(target.parent) else "."
    )
    try:
        with os.fdopen(handle, "w", encoding="ascii") as stream:
            stream.write(json.dumps(document, sort_keys=True, indent=2) + "\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def verified_entries(document, chute_id, *, now=None) -> dict[str, dict]:
    """The reference reader (the proxy's rule) for a request to ``chute_id``: an unknown schema
    is refused; a document for another chute verifies nothing; an entry whose key is not 1184
    bytes, or that is past ``valid_until``, is not verified."""
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise ValueError("unknown verified-keys document schema")
    instances = document.get("instances")
    if not isinstance(instances, dict):
        raise ValueError("malformed verified-keys document")
    if (
        not isinstance(chute_id, str)
        or not chute_id
        or document.get("chute_id") != chute_id
    ):
        return {}
    moment = now or datetime.now(timezone.utc)
    result = {}
    for instance_id, entry in instances.items():
        try:
            if valid_e2e_pubkey(entry["e2e_pubkey"]) and moment < _parse_time(
                entry["valid_until"]
            ):
                result[instance_id] = entry
        except (KeyError, TypeError, ValueError):
            continue
    return result


class VerifiedKeyCache:
    """The sidecar's per-(chute, instance) cache: a verified key until its ``valid_until``, a
    refusal for ``refresh_seconds``; anything else is (re-)verified through the relay.

    Bounded: an expired verdict is evicted, at most ``max_entries`` verdicts are kept (least
    recently used first out), and a slot's lock exists only while a request holds or awaits it,
    so the (chute, instance) pairs a listing names cannot grow the sidecar's memory.

    ``only_chute`` (the CLI's ``--chute-id`` with ``--serve``) restricts the sidecar to one
    chute: a request for any other is refused without verifying anything.
    """

    def __init__(
        self,
        client,
        trust: TrustInputs,
        *,
        refresh_seconds=DEFAULT_REFRESH_SECONDS,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        max_entries: int = DEFAULT_MAX_CACHE_ENTRIES,
        only_chute: Optional[str] = None,
    ):
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        self._only_chute = only_chute
        self._client = client
        self._trust = trust
        self._refresh = timedelta(seconds=refresh_seconds)
        self._clock = clock
        self._max_entries = max_entries
        self._entries: OrderedDict[tuple[str, str], dict] = OrderedDict()
        # slot -> [lock, requests holding or awaiting it]; removed when the count drops to 0.
        self._locks: dict[tuple[str, str], list] = {}

    def _expired(self, cached: dict, now: datetime) -> bool:
        if cached["entry"] is not None:
            return now >= _parse_time(cached["entry"]["valid_until"])
        return now >= cached["checked_at"] + self._refresh

    def _prune(self, now: datetime) -> None:
        for slot in [s for s, c in self._entries.items() if self._expired(c, now)]:
            del self._entries[slot]
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    async def verify(self, chute_id: str, instance_id: str, e2e_pubkey: str) -> dict:
        if not chute_id or not instance_id or not valid_e2e_pubkey(e2e_pubkey):
            return {
                "verified": False,
                "reason": "malformed chute_id, instance_id or e2e_pubkey",
            }
        if self._only_chute is not None and chute_id != self._only_chute:
            return {
                "verified": False,
                "reason": "this sidecar answers only for its --chute-id",
            }
        slot = (chute_id, instance_id)
        holder = self._locks.get(slot)
        if holder is None:
            holder = self._locks[slot] = [asyncio.Lock(), 0]
        holder[1] += 1
        try:
            async with holder[0]:
                return await self._verify_slot(slot, e2e_pubkey)
        finally:
            holder[1] -= 1
            if holder[1] == 0:
                del self._locks[slot]

    async def _verify_slot(self, slot: tuple[str, str], e2e_pubkey: str) -> dict:
        chute_id, instance_id = slot
        now = self._clock()
        cached = self._entries.get(slot)
        if (
            cached is not None
            and cached["listed_key"] == e2e_pubkey
            and not self._expired(cached, now)
        ):
            self._entries.move_to_end(slot)
            if cached["entry"] is not None:
                return {"verified": True, "reason": "cached"}
            return {"verified": False, "reason": cached["reason"]}
        try:
            entry, reason = await verify_listed_instance(
                self._client,
                {"instance_id": instance_id, "e2e_pubkey": e2e_pubkey},
                self._trust,
                chute_id=chute_id,
                now=now,
            )
        except EvidenceV2Disabled as exc:
            entry, reason = None, f"evidence v2 disabled: {exc}"
        except Exception as exc:
            entry, reason = None, f"could not verify: {exc}"
        self._entries[slot] = {
            "listed_key": e2e_pubkey,
            "entry": entry,
            "reason": reason,
            "checked_at": now,
        }
        self._entries.move_to_end(slot)
        self._prune(now)
        return {"verified": entry is not None, "reason": reason}


def _http_response(status: int, body: dict) -> bytes:
    payload = json.dumps(body, sort_keys=True).encode()
    reason = {
        200: "OK",
        400: "Bad Request",
        404: "Not Found",
        405: "Method Not Allowed",
    }
    return (
        f"HTTP/1.1 {status} {reason.get(status, 'Error')}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode() + payload


async def handle_request(cache: VerifiedKeyCache, reader, writer) -> None:
    """One HTTP/1.1 request over the Unix socket:
    ``GET /verify?chute_id=&instance_id=&e2e_pubkey=``."""
    try:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.write(
                _http_response(400, {"verified": False, "reason": "bad request"})
            )
            return
        if len(head) > MAX_REQUEST_BYTES:
            writer.write(
                _http_response(400, {"verified": False, "reason": "bad request"})
            )
            return
        request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = request_line.split(" ")
        if len(parts) != 3 or parts[0] != "GET":
            writer.write(_http_response(405, {"verified": False, "reason": "GET only"}))
            return
        target = urlsplit(parts[1])
        if target.path != "/verify":
            writer.write(
                _http_response(404, {"verified": False, "reason": "not found"})
            )
            return
        query = parse_qs(target.query, keep_blank_values=True)
        chute_id = (query.get("chute_id") or [""])[0]
        instance_id = (query.get("instance_id") or [""])[0]
        e2e_pubkey = (query.get("e2e_pubkey") or [""])[0]
        writer.write(
            _http_response(200, await cache.verify(chute_id, instance_id, e2e_pubkey))
        )
    finally:
        try:
            await writer.drain()
        finally:
            writer.close()


async def serve(cache: VerifiedKeyCache, socket_path) -> asyncio.AbstractServer:
    """Start the sidecar on ``socket_path`` (a stale socket file is replaced)."""
    path = Path(socket_path)
    if path.is_socket():
        path.unlink()
    return await asyncio.start_unix_server(
        lambda reader, writer: handle_request(cache, reader, writer),
        path=str(path),
        limit=MAX_REQUEST_BYTES,
    )
