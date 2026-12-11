"""The key service's HTTP server (standard library; plain HTTP inside the peered VPC).

Routes:

- ``POST /v1/wrap`` ``{volume_id, owner_id, approval_key}`` -> ``{kid, blob, receipt}``: a fresh K
  made in the TD, only its blob leaves; the receipt is signed by the service key.
- ``POST /v1/approve`` ``{blob, approval}`` -> ``{sequence, approval_sha256, receipt}``: the
  owner's approval recorded write-once in the approval store.
- Both carry the validator's request claim as ``Authorization: Bearer`` (``claim.py``); without
  one they answer 401 ``request_unauthenticated``.
- ``POST /v1/release`` (``policy.ReleaseService``) -> ``{envelope, signature, approval, entry}``
  or a refusal ``{code, detail}``.
- ``POST /v1/catalog`` a signed catalog envelope; kept only if it verifies and is not older.
- ``GET /v1/attestation?nonce=HEX`` -> a Confidential Space token from the launcher with
  ``eat_nonce = [nonce, sha256(ed25519 public key)]``, and ``{ed25519_pub, kid, image_digest}``.
- ``GET /healthz`` -> readiness, kid, how M was obtained and the held catalog.

Everything crossing the wire is a blob, sealed to a guest key or signed; nothing logs key material.

The server serves at most ``MAX_CONNECTIONS`` connections at once (another gets 503 ``busy`` at
once), each socket read or write waits at most ``IO_TIMEOUT`` seconds, and a request must arrive
whole (request line, headers and body) within ``READ_DEADLINE`` seconds, so slow or incomplete
requests cannot hold the replica.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from chutes_key_vault import config as config_mod
from chutes_key_vault import crypto, master
from chutes_key_vault.catalog import CatalogStore, CatalogUnavailable
from chutes_key_vault.firmware import FirmwareIndex
from chutes_key_vault.policy import Refused, ReleaseService

# A release's evidence may carry the guest's runtime event log, itself at most 512 KiB.
MAX_BODY = 1024 * 1024
MAX_CONNECTIONS = 64
IO_TIMEOUT = 10
READ_DEADLINE = 20
_BUSY_BODY = b'{"code": "busy", "detail": "the key service is serving too many connections"}'
BUSY_RESPONSE = (
    b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\n"
    b"Content-Length: " + str(len(_BUSY_BODY)).encode() + b"\r\nConnection: close\r\n\r\n"
    + _BUSY_BODY
)
LAUNCHER_SOCKET = "/run/container_launcher/teeserver.sock"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def log(event: str, **fields) -> None:
    record = {"ts": int(time.time()), "event": event, **fields}
    sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stdout.flush()


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 30):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def launcher_token(
    audience: str, nonces: list[str], path: str = LAUNCHER_SOCKET
) -> str:
    connection = _UnixConnection(path)
    try:
        connection.request(
            "POST",
            "/v1/token",
            body=json.dumps(
                {"audience": audience, "token_type": "OIDC", "nonces": nonces}
            ),
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        body = response.read()
        if response.status != 200:
            raise RuntimeError(
                f"launcher token refused ({response.status}): {body[:200]!r}"
            )
        return body.decode("ascii").strip()
    finally:
        connection.close()


def own_image_digest(token_path: str) -> Optional[str]:
    """The digest the launcher states for this container (informative; users verify the token)."""
    try:
        with open(token_path, "r", encoding="ascii") as handle:
            payload = handle.read().strip().split(".")[1]
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
        return claims["submods"]["container"]["image_digest"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None


class State:
    def __init__(self, cfg, catalog: CatalogStore, store=None, firmware=None):
        self.cfg = cfg
        self.catalog = catalog
        self.store = store
        self.firmware = firmware if firmware is not None else FirmwareIndex()
        self.keys: Optional[crypto.VaultKeys] = None
        self.how: Optional[str] = None
        self.service: Optional[ReleaseService] = None
        self.error: Optional[str] = None
        self.image_digest: Optional[str] = None

    def ready(self, keys: crypto.VaultKeys, how: str) -> None:
        self.keys, self.how = keys, how
        self.service = ReleaseService(
            keys=keys,
            launch_key=self.cfg.launch_key,
            catalog=self.catalog,
            container_projects=self.cfg.container_projects,
            store=self.store,
            firmware=self.firmware,
        )


class BoundedServer(ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` with at most ``max_connections`` handler threads."""

    daemon_threads = True

    def __init__(self, address, handler, *, max_connections: int = MAX_CONNECTIONS):
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(BUSY_RESPONSE)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_handler(state: State, *, launcher=launcher_token, deadline: float = READ_DEADLINE):
    class Handler(BaseHTTPRequestHandler):
        server_version = "chutes-key-vault"
        sys_version = ""
        # Every socket read and write (StreamRequestHandler applies it to the connection).
        timeout = IO_TIMEOUT

        def setup(self):
            super().setup()
            # The whole request must arrive within the deadline, however slowly it trickles in.
            self._deadline = threading.Timer(deadline, self._expire)
            self._deadline.daemon = True
            self._deadline.start()

        def _expire(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            self._deadline.cancel()
            super().finish()

        def log_message(self, fmt, *args):  # the access log carries no bodies
            log(
                "http",
                path=self.path.split("?")[0],
                status=args[1] if len(args) > 1 else None,
            )

        def _send(self, status: int, value) -> None:
            raw = json.dumps(value, sort_keys=True).encode()
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                # The caller is gone (or was cut off at the read deadline): nothing to answer.
                self.close_connection = True

        def _refuse(self, status: int, code: str, detail: str) -> None:
            self._send(status, {"code": code, "detail": detail})

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                raise Refused(
                    413 if length > MAX_BODY else 400, "request_invalid", "body size"
                )
            raw = self.rfile.read(length)
            self._deadline.cancel()
            if len(raw) != length:
                raise Refused(400, "request_invalid", "the body is incomplete")
            try:
                return json.loads(raw)
            except ValueError as exc:
                raise Refused(400, "request_invalid", "the body is not JSON") from exc

        def do_GET(self):  # noqa: N802
            self._deadline.cancel()
            parts = urllib.parse.urlsplit(self.path)
            if parts.path == "/healthz":
                status = 200 if state.keys is not None else 503
                self._send(
                    status,
                    {
                        "ready": state.keys is not None,
                        "kid": state.keys.kid if state.keys else None,
                        "ed25519_pub": state.keys.public_b64url if state.keys else None,
                        "master": state.how,
                        "error": state.error,
                        "catalog": state.catalog.status(),
                        "image_digest": state.image_digest,
                    },
                )
                return
            if parts.path == "/v1/attestation":
                if state.keys is None:
                    self._refuse(503, "not_ready", "the master key is not restored")
                    return
                query = urllib.parse.parse_qs(parts.query)
                nonce = (query.get("nonce") or [""])[0]
                if not _HEX64.fullmatch(nonce):
                    self._refuse(
                        400, "request_invalid", "nonce must be 64 lowercase hex"
                    )
                    return
                bound = hashlib.sha256(state.keys.public_raw).hexdigest()
                try:
                    token = launcher(state.cfg.attestation_audience, [nonce, bound])
                except Exception as exc:  # noqa: BLE001
                    self._refuse(503, "attestation_unavailable", str(exc)[:300])
                    return
                self._send(
                    200,
                    {
                        "token": token,
                        "ed25519_pub": state.keys.public_b64url,
                        "ed25519_pub_sha256": bound,
                        "kid": state.keys.kid,
                        "image_digest": state.image_digest,
                    },
                )
                return
            self._refuse(404, "not_found", "no such route")

        def do_POST(self):  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            try:
                body = self._body()
                if path == "/v1/catalog":
                    try:
                        changed = state.catalog.offer(body)
                    except CatalogUnavailable as exc:
                        raise Refused(503, "catalog_unavailable", str(exc)) from exc
                    except ValueError as exc:
                        raise Refused(409, "catalog_refused", str(exc)) from exc
                    self._send(
                        200,
                        {
                            "accepted": True,
                            "changed": changed,
                            **state.catalog.status(),
                        },
                    )
                    return
                if state.keys is None or state.service is None:
                    raise Refused(503, "not_ready", "the master key is not restored")
                if path in ("/v1/wrap", "/v1/approve"):
                    state.service.authorize(
                        path, body, self.headers.get("Authorization")
                    )
                if path == "/v1/wrap":
                    answer = state.service.wrap(body)
                    log("wrap", volume_id=body["volume_id"], kid=state.keys.kid)
                    self._send(200, answer)
                    return
                if path == "/v1/approve":
                    answer = state.service.approve(body)
                    log(
                        "approve",
                        volume_id=answer["receipt"]["document"]["volume_id"],
                        sequence=answer["sequence"],
                        approval_sha256=answer["approval_sha256"],
                    )
                    self._send(200, answer)
                    return
                if path == "/v1/release":
                    answer = asyncio.run(state.service.release(body))
                    log(
                        "release",
                        volume_id=body["context"]["storage_uuid"],
                        server_id=body["context"]["server_id"],
                        image_digest=body["context"]["image_digest"],
                        sequence=body["approval"]["document"]["sequence"],
                        entry=answer["entry"],
                    )
                    self._send(200, answer)
                    return
                raise Refused(404, "not_found", "no such route")
            except Refused as exc:
                if path in ("/v1/release", "/v1/approve", "/v1/wrap"):
                    log(
                        path.rsplit("/", 1)[-1] + "_refused",
                        code=exc.code,
                        detail=exc.detail[:200],
                    )
                self._refuse(exc.status, exc.code, exc.detail)
            except Exception as exc:  # noqa: BLE001
                log(
                    "error",
                    path=path,
                    error=type(exc).__name__,
                    trace=traceback.format_exc()[-800:],
                )
                self._refuse(500, "internal", type(exc).__name__)

    return Handler


def obtain_master(state: State, backend, stop: threading.Event) -> None:
    delay = 5
    while not stop.is_set():
        try:
            keys, how = master.obtain(backend)
            state.ready(keys, how)
            state.error = None
            log("master_ready", how=how, kid=keys.kid, ed25519_pub=keys.public_b64url)
            return
        except (
            Exception
        ) as exc:  # noqa: BLE001 - retried; the cause is shown on /healthz
            state.error = f"{type(exc).__name__}: {exc}"[:400]
            log("master_unavailable", error=state.error)
            stop.wait(delay)
            delay = min(delay * 2, 120)


def main() -> None:
    from chutes_key_vault.gcp import TOKEN_FILE, FederatedToken, GcpBackend
    from chutes_key_vault.store import GcsApprovalStore

    cfg = config_mod.load()
    token = FederatedToken(cfg.wip_audience)
    store = GcsApprovalStore(cfg.backup_bucket, cfg.approval_prefix, token.get)
    catalog = CatalogStore(cfg.catalog, records=store)
    state = State(cfg, catalog, store=store)
    state.image_digest = own_image_digest(TOKEN_FILE)
    log(
        "start",
        environment=cfg.environment,
        kms_key=cfg.kms_key,
        image_digest=state.image_digest,
    )
    stop = threading.Event()
    backend = GcpBackend(cfg.kms_key, cfg.backup_bucket, cfg.backup_object, token.get)
    threading.Thread(
        target=obtain_master, args=(state, backend, stop), daemon=True
    ).start()
    threading.Thread(target=catalog.run_puller, args=(stop,), daemon=True).start()
    server = BoundedServer(("0.0.0.0", cfg.listen_port), make_handler(state))  # nosec B104
    log("listening", port=cfg.listen_port)
    try:
        server.serve_forever()
    finally:
        stop.set()


if __name__ == "__main__" and os.environ.get("CHUTES_KEY_VAULT_NO_MAIN") is None:
    main()
