"""The key service's HTTP server (standard library; plain HTTP inside the peered VPC).

Routes:

- ``POST /v1/wrap`` ``{volume_id, owner_id, approval_key}`` -> ``{kid, blob, receipt}``: a fresh K
  made in the TD, only its blob leaves; the receipt is signed by the service key.
- ``POST /v1/approve`` ``{blob, approval}`` -> ``{sequence, approval_sha256, receipt}``: the
  owner's approval recorded write-once in the approval store.
- ``POST /v1/release`` (``policy.ReleaseService``) -> ``{envelope, signature, approval, entry}``
  or a refusal ``{code, detail}``.
- ``POST /v1/catalog`` a signed catalog envelope; kept only if it verifies and is not older.
- ``GET /v1/attestation?nonce=HEX`` -> a Confidential Space token from the launcher with
  ``eat_nonce = [nonce, sha256(ed25519 public key)]``, and ``{ed25519_pub, kid, image_digest}``.
- ``GET /healthz`` -> readiness, kid, how M was obtained and the held catalog.

Everything crossing the wire is a blob, sealed to a guest key or signed; nothing logs key material.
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
from chutes_key_vault.catalog import CatalogStore
from chutes_key_vault.firmware import FirmwareIndex
from chutes_key_vault.policy import Refused, ReleaseService

MAX_BODY = 256 * 1024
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


def make_handler(state: State, *, launcher=launcher_token):
    class Handler(BaseHTTPRequestHandler):
        server_version = "chutes-key-vault"
        sys_version = ""

        def log_message(self, fmt, *args):  # the access log carries no bodies
            log(
                "http",
                path=self.path.split("?")[0],
                status=args[1] if len(args) > 1 else None,
            )

        def _send(self, status: int, value) -> None:
            raw = json.dumps(value, sort_keys=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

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
            try:
                return json.loads(self.rfile.read(length))
            except ValueError as exc:
                raise Refused(400, "request_invalid", "the body is not JSON") from exc

        def do_GET(self):  # noqa: N802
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
                if path in ("/v1/release", "/v1/approve"):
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
    catalog = CatalogStore(cfg.catalog)
    token = FederatedToken(cfg.wip_audience)
    store = GcsApprovalStore(cfg.backup_bucket, cfg.approval_prefix, token.get)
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
    server = ThreadingHTTPServer(
        ("0.0.0.0", cfg.listen_port), make_handler(state)
    )  # nosec B104
    server.daemon_threads = True
    log("listening", port=cfg.listen_port)
    try:
        server.serve_forever()
    finally:
        stop.set()


if __name__ == "__main__" and os.environ.get("CHUTES_KEY_VAULT_NO_MAIN") is None:
    main()
