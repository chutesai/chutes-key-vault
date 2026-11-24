"""The HTTP routes, the config grammar and the master-key retry loop."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest
from chutes_key_vault import config as config_mod
from chutes_key_vault import crypto, server
from chutes_key_vault.catalog import CatalogStore
from cryptography.hazmat.primitives.asymmetric import ed25519


def _config_document(publisher, launch):
    return {
        "schema": config_mod.CONFIG_SCHEMA,
        "environment": "vms-test",
        "kms_key": "projects/example-vault/locations/us/keyRings/key-vault/cryptoKeys/master",
        "wip_provider": "projects/123456/locations/global/workloadIdentityPools/key-vault/providers/attestation",
        "backup_bucket": "example-vault-backup",
        "backup_object": "master/v1",
        "catalog": {
            "url": "https://vms.example.test/api/compute/trust-catalog",
            "publisher_pem": _pem(publisher),
            "environment": "vms-test",
            "audience": "https://vms.example.test",
            "refresh_seconds": 600,
        },
        "launch_key_pem": _pem(launch),
        "container_projects": ["185239551393"],
        "attestation_audience": "https://vms.example.test/key-vault",
        "listen_port": 8443,
        "approval_prefix": "approvals/",
    }


def _pem(key):
    from cryptography.hazmat.primitives import serialization

    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )


def test_config_parses_and_refuses(publisher, launch_key, tmp_path, monkeypatch):
    document = _config_document(publisher, launch_key)
    cfg = config_mod.parse(document)
    assert cfg.wip_audience.startswith("//iam.googleapis.com/projects/123456/")
    path = tmp_path / "config.json"
    path.write_text(json.dumps(document))
    monkeypatch.setenv("CHUTES_KEY_VAULT_CONFIG", str(path))
    assert config_mod.load().listen_port == 8443
    bad_cases = [
        dict(document, extra=1),
        dict(document, schema="x"),
        dict(document, kms_key="projects/x"),
        dict(document, wip_provider="projects/p/pools"),
        dict(document, backup_bucket="A"),
        dict(document, container_projects=["chutes-vms"]),
        dict(document, container_projects=[]),
        dict(document, listen_port=0),
        dict(document, launch_key_pem=_pem(ed25519.Ed25519PrivateKey.generate())),
        dict(document, catalog=dict(document["catalog"], url="http://plain")),
        dict(document, catalog=dict(document["catalog"], refresh_seconds=5)),
        dict(document, catalog={"url": None}),
        dict(document, approval_prefix="approvals"),
        dict(document, approval_prefix="a/b/"),
        dict(document, approval_prefix="master/"),
        dict(document, approval_prefix=None),
    ]
    for bad in bad_cases:
        with pytest.raises(ValueError):
            config_mod.parse(bad)


@pytest.fixture
def running(keys, launch_key, publisher, helpers, approval_store):
    cfg = config_mod.parse(_config_document(publisher, launch_key))
    cfg = config_mod.VaultConfig(
        **{**cfg.__dict__, "catalog": helpers.catalog_config(publisher)}
    )
    state = server.State(cfg, CatalogStore(cfg.catalog), store=approval_store)
    launcher_calls = []

    def launcher(audience, nonces):
        launcher_calls.append((audience, nonces))
        return "header.payload.signature"

    httpd = ThreadingHTTPServer(
        ("127.0.0.1", 0), server.make_handler(state, launcher=launcher)
    )
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield state, base, launcher_calls
    httpd.shutdown()


def _call(base, path, body=None, raw=None):
    data = (
        raw
        if raw is not None
        else (None if body is None else json.dumps(body).encode())
    )
    request = urllib.request.Request(
        base + path, data=data, method="POST" if data is not None else "GET"
    )
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_not_ready_until_the_master_key_is_restored(running, keys):
    state, base, _ = running
    assert _call(base, "/healthz")[0] == 503
    assert _call(base, "/v1/wrap", {"volume_id": "v", "owner_id": "o"}) == (
        503,
        {"code": "not_ready", "detail": "the master key is not restored"},
    )
    assert _call(base, "/v1/approve", {"blob": {}, "approval": None})[0] == 503
    assert _call(base, "/v1/attestation?nonce=" + "a" * 64)[0] == 503
    state.ready(keys, "restored")
    status, health = _call(base, "/healthz")
    assert (
        status == 200 and health["kid"] == keys.kid and health["master"] == "restored"
    )


def test_wrap_returns_only_a_blob_and_a_signed_receipt(
    running, keys, approval_key, helpers
):
    from chutes_key_vault import approval as approval_mod

    state, base, _ = running
    state.ready(keys, "genesis")
    ak = helpers.approval_b64(approval_key)
    status, answer = _call(
        base,
        "/v1/wrap",
        {"volume_id": "vol-1", "owner_id": "user-1", "approval_key": ak},
    )
    assert status == 200 and set(answer) == {"kid", "blob", "receipt"}
    assert answer["kid"] == keys.kid
    opened = crypto.unwrap(keys, answer["blob"])
    assert (opened.volume_id, opened.owner_id, opened.approval_key) == (
        "vol-1",
        "user-1",
        ak,
    )
    receipt = approval_mod.verify_object(
        answer["receipt"],
        keys.signing_key.public_key(),
        approval_mod.CREATION_RECEIPT_SCHEMA,
        4096,
    )
    assert receipt == {
        "schema": "chutes-key-vault/creation-receipt/v1",
        "volume_id": "vol-1",
        "owner_id": "user-1",
        "approval_key": ak,
        "kid": keys.kid,
    }
    assert _call(base, "/v1/wrap", {"volume_id": "vol-1"})[0] == 400
    assert _call(base, "/v1/wrap", {"volume_id": "vol-1", "owner_id": "u"})[0] == 400
    bad = {"volume_id": "bad id", "owner_id": "u", "approval_key": ak}
    assert _call(base, "/v1/wrap", bad)[0] == 400
    status, refusal = _call(
        base, "/v1/wrap", {"volume_id": "v", "owner_id": "u", "approval_key": "x"}
    )
    assert (status, refusal["code"]) == (400, "request_invalid")


def test_approve_route_records_and_refuses(running, keys, approval_key, helpers):
    state, base, _ = running
    state.ready(keys, "restored")
    blob = crypto.wrap(keys, "vol-1", "user-1", helpers.approval_b64(approval_key))
    approval = helpers.signed_approval(approval_key, "vol-1", "user-1")
    status, answer = _call(base, "/v1/approve", {"blob": blob, "approval": approval})
    assert status == 200 and answer["sequence"] == 1
    assert state.store.read("vol-1", 1) == answer["approval_sha256"]
    gap = helpers.signed_approval(approval_key, "vol-1", "user-1", sequence=3)
    status, refusal = _call(base, "/v1/approve", {"blob": blob, "approval": gap})
    assert (status, refusal["code"]) == (409, "approval_sequence_gap")
    status, refusal = _call(base, "/v1/approve", {"blob": blob})
    assert (status, refusal["code"]) == (400, "request_invalid")


def test_attestation_binds_the_caller_nonce_and_the_service_key(running, keys):
    state, base, calls = running
    state.ready(keys, "restored")
    status, answer = _call(base, "/v1/attestation?nonce=" + "a" * 64)
    assert status == 200 and answer["token"] == "header.payload.signature"
    assert calls[0][1] == ["a" * 64, answer["ed25519_pub_sha256"]]
    assert answer["ed25519_pub"] == keys.public_b64url
    assert _call(base, "/v1/attestation?nonce=xyz")[0] == 400


def test_catalog_push_and_release_route(
    running, keys, publisher, helpers, launch_key, approval_key
):
    state, base, _ = running
    state.ready(keys, "restored")
    status, answer = _call(base, "/v1/catalog", helpers.envelope(publisher, []))
    assert status == 200 and answer["changed"] is True
    stranger = ed25519.Ed25519PrivateKey.generate()
    assert _call(base, "/v1/catalog", helpers.envelope(stranger, []))[0] == 409
    status, refusal = _call(base, "/v1/release", {"blob": {}})
    assert (status, refusal["code"]) == (400, "request_invalid")
    blob = crypto.wrap(keys, "vol-1", "user-1", helpers.approval_b64(approval_key))
    context = helpers.open_context("vol-1", b"\x09" * 32)
    approval = helpers.signed_approval(approval_key, "vol-1", "user-1")
    body = {
        "blob": blob,
        "nonce": "0" * 64,
        "context": context,
        "evidence": {"tee_type": "tdx", "quote": "AAAA"},
        "release_claim": helpers.release_claim(launch_key, context, "user-1"),
        "approval": None,
    }
    status, refusal = _call(base, "/v1/release", body)
    assert (status, refusal["code"]) == (409, "approval_missing")
    body["approval"] = approval
    status, refusal = _call(base, "/v1/release", body)
    assert (status, refusal["code"]) == (409, "approval_not_current")
    assert _call(base, "/v1/approve", {"blob": blob, "approval": approval})[0] == 200
    status, refusal = _call(base, "/v1/release", body)
    assert (status, refusal["code"]) == (409, "evidence_invalid")
    assert _call(base, "/v1/release", raw=b"{not json")[0] == 400
    assert _call(base, "/nope", {"a": 1})[0] == 404
    assert _call(base, "/nope")[0] == 404


def test_obtain_master_retries_until_kms_answers(keys, launch_key, publisher, helpers):
    from chutes_key_vault import master

    cfg = config_mod.parse(_config_document(publisher, launch_key))
    state = server.State(cfg, CatalogStore(helpers.catalog_config(publisher)))
    assert state.firmware is not None
    attempts = {"n": 0}
    stop = threading.Event()

    def flaky_obtain(backend):
        attempts["n"] += 1
        if attempts["n"] < 2:
            raise PermissionError("PERMISSION_DENIED")
        return keys, "restored"

    original = master.obtain
    master.obtain = flaky_obtain
    original_wait = stop.wait
    stop.wait = lambda seconds: original_wait(0)
    try:
        server.obtain_master(state, object(), stop)
    finally:
        master.obtain = original
    assert attempts["n"] == 2 and state.keys is keys and state.error is None


def test_own_image_digest_reads_the_launcher_claims(tmp_path):
    import base64

    payload = (
        base64.urlsafe_b64encode(
            json.dumps(
                {"submods": {"container": {"image_digest": "sha256:" + "d" * 64}}}
            ).encode()
        )
        .rstrip(b"=")
        .decode()
    )
    path = tmp_path / "token"
    path.write_text("h." + payload + ".s")
    assert server.own_image_digest(str(path)) == "sha256:" + "d" * 64
    assert server.own_image_digest(str(tmp_path / "missing")) is None
