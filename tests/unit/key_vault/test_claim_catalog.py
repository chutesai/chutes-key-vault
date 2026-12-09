"""The validator's release and request claims, and the signed catalog store with its floor."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time

import pytest
from chutes_key_vault import catalog as catalog_mod
from chutes_key_vault import claim as claim_mod
from chutes_key_vault.catalog import CatalogStore, CatalogUnavailable
from chutes_key_vault.store import ApprovalStoreUnavailable, MemoryApprovalStore
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


def _payload(now, **overrides):
    payload = {
        "iss": "chutes",
        "aud": "chutes-key-vault",
        "iat": now,
        "exp": now + 60,
        "context_sha256": "c" * 64,
        "volume_id": "vol-1",
        "server_id": "srv-1",
        "config_id": "cfg-1",
        "job_id": "job-1",
        "volume_owner": "u1",
        "job_owner": "u1",
        "chute_owner": "u1",
    }
    payload.update(overrides)
    return payload


def test_claim_round_trip(launch_key):
    now = int(time.time())
    token = claim_mod.sign(launch_key, _payload(now))
    assert (
        claim_mod.verify(token, launch_key.public_key(), now=now)["volume_owner"]
        == "u1"
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "someone-else"},
        {"iss": "other"},
        {"exp": 0},
        {"context_sha256": "nothex"},
        {"volume_owner": ""},
    ],
)
def test_claim_payload_refusals(launch_key, overrides):
    now = int(time.time())
    token = claim_mod.sign(launch_key, _payload(now, **overrides))
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(token, launch_key.public_key(), now=now)


def test_claim_lifetime_and_expiry(launch_key):
    now = int(time.time())
    long_lived = claim_mod.sign(launch_key, _payload(now, exp=now + 121))
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(long_lived, launch_key.public_key(), now=now)
    token = claim_mod.sign(launch_key, _payload(now))
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(token, launch_key.public_key(), now=now + 61)
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(token, launch_key.public_key(), now=now - 31)


def test_claim_extra_or_missing_fields(launch_key):
    now = int(time.time())
    extra = dict(_payload(now), lease="x")
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(
            claim_mod.sign(launch_key, extra), launch_key.public_key(), now=now
        )
    missing = _payload(now)
    del missing["chute_owner"]
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(
            claim_mod.sign(launch_key, missing), launch_key.public_key(), now=now
        )


def test_claim_under_another_key_is_refused(launch_key):
    now = int(time.time())
    other = ec.generate_private_key(ec.SECP256R1())
    token = claim_mod.sign(other, _payload(now))
    with pytest.raises(claim_mod.ClaimError, match="header"):
        claim_mod.verify(token, launch_key.public_key(), now=now)
    header, payload, signature = token.split(".")
    good_header = claim_mod.sign(launch_key, _payload(now)).split(".")[0]
    with pytest.raises(claim_mod.ClaimError, match="signature"):
        claim_mod.verify(
            ".".join((good_header, payload, signature)),
            launch_key.public_key(),
            now=now,
        )


def test_claim_garbage(launch_key):
    for token in (None, "", "a.b", "a.b.c.d", "x" * 5000):
        with pytest.raises(claim_mod.ClaimError):
            claim_mod.verify(token, launch_key.public_key())


def test_catalog_offer_and_release_entries(store, publisher, helpers):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    flagged = helpers.catalog_entry(
        helpers.tdx_manifest(helpers.measurements(1)), manifest_key
    )
    unflagged = helpers.catalog_entry(
        helpers.tdx_manifest(helpers.measurements(2), image="other"),
        manifest_key,
        release=False,
    )
    assert store.offer(helpers.envelope(publisher, [flagged, unflagged]))
    catalog, entries = store.current()
    assert [e.selector["image"] for e in entries] == ["chutes-cpu-tdx-test"]
    assert store.status()["held"] is True


def test_catalog_entry_with_a_bad_manifest_signature_admits_nothing(
    store, publisher, helpers
):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    entry = helpers.catalog_entry(
        helpers.tdx_manifest(helpers.measurements(1)), manifest_key
    )
    entry["manifest_signature"] = base64.b64encode(b"\0" * 64).decode()
    store.offer(helpers.envelope(publisher, [entry]))
    assert store.current()[1] == []


def test_catalog_entry_whose_manifest_is_not_its_selector_admits_nothing(
    store, publisher, helpers
):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    entry = helpers.catalog_entry(
        helpers.tdx_manifest(helpers.measurements(1)), manifest_key
    )
    entry["selector"]["image_version"] = "9.9"
    store.offer(helpers.envelope(publisher, [entry]))
    assert store.current()[1] == []


def test_catalog_revoked_entry_admits_nothing(store, publisher, helpers):
    manifest_key = ed25519.Ed25519PrivateKey.generate()
    entry = helpers.catalog_entry(
        helpers.tdx_manifest(helpers.measurements(1)), manifest_key
    )
    entry["revoked"] = True
    store.offer(helpers.envelope(publisher, [entry]))
    assert store.current()[1] == []


def test_catalog_refusals(store, publisher, helpers):
    stranger = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(ValueError):
        store.offer(helpers.envelope(stranger, []))
    with pytest.raises(ValueError):
        store.offer(helpers.envelope(publisher, [], environment="website-dev"))
    with pytest.raises(ValueError):
        store.offer(helpers.envelope(publisher, [], audience="https://elsewhere.test"))
    with pytest.raises(ValueError):
        store.offer(helpers.envelope(publisher, [], lifetime=8 * 86400))
    with pytest.raises(ValueError):
        store.offer(
            helpers.envelope(publisher, [], issued_at=int(time.time()) - 2 * 86400)
        )
    with pytest.raises(ValueError):
        store.offer(helpers.envelope(publisher, [], extra={"status": "revoked"}))
    with pytest.raises(ValueError):
        store.offer({"payload": "x"})
    with pytest.raises(CatalogUnavailable):
        store.current()


def test_catalog_never_goes_back(store, publisher, helpers):
    now = int(time.time())
    newer = helpers.envelope(publisher, [], issued_at=now - 10)
    older = helpers.envelope(publisher, [], issued_at=now - 100)
    assert store.offer(newer) is True
    assert store.offer(newer) is False
    with pytest.raises(ValueError, match="older"):
        store.offer(older)
    twin = helpers.envelope(publisher, [], issued_at=now - 10, extra={"note": "x"})
    with pytest.raises(ValueError, match="issued_at"):
        store.offer(twin)


def test_catalog_expiry_refuses_releases(publisher, helpers):
    clock = {"now": time.time()}
    store = CatalogStore(helpers.catalog_config(publisher), clock=lambda: clock["now"])
    store.offer(
        helpers.envelope(publisher, [], issued_at=int(clock["now"]) - 10, lifetime=100)
    )
    store.current()
    clock["now"] += 200
    with pytest.raises(CatalogUnavailable, match="expired"):
        store.current()


def test_catalog_pull_records_errors(publisher, helpers):
    cfg = helpers.catalog_config(publisher)
    store = CatalogStore(cfg)
    assert store.pull_once() is False  # no URL configured
    store._cfg = type(cfg)(**{**cfg.__dict__, "url": "https://127.0.0.1:1/none"})
    assert store.pull_once(timeout=1) is False
    assert store.status()["last_error"]


def test_verified_catalog_rules(publisher, helpers):
    """``verified_catalog`` accepts exactly ``{payload, signature}``: the publisher's signature, the
    schema, environment, audience, a lifetime of at most seven days including now, at most 256
    entries, and the catalog active.
    """
    ok = helpers.envelope(publisher, [])
    catalog = catalog_mod.verified_catalog(
        ok,
        environment=helpers.catalog_config(publisher).environment,
        audience=helpers.catalog_config(publisher).audience,
        public_key=helpers.pem(publisher).encode(),
    )
    assert catalog["schema"] == "chutes.connection-trust-catalog.v1"
    too_many = helpers.envelope(publisher, [{}] * 257)
    with pytest.raises(ValueError):
        catalog_mod.verified_catalog(
            too_many,
            environment="vms-test",
            audience="https://vms.example.test",
            public_key=helpers.pem(publisher).encode(),
        )
    with pytest.raises(ValueError):
        catalog_mod.verified_catalog(
            dict(ok, extra="x"),
            environment="vms-test",
            audience="https://vms.example.test",
            public_key=helpers.pem(publisher).encode(),
        )
    payload = json.loads(base64.b64decode(ok["payload"]))
    assert payload["expires_at"] - payload["issued_at"] <= catalog_mod.MAX_LIFETIME


# --- request claims (/v1/wrap and /v1/approve) -------------------------------------------------


WRAP_BODY = {"volume_id": "vol-1", "owner_id": "u1", "approval_key": "A" * 43}


def test_request_claim_round_trip(launch_key):
    now = int(time.time())
    token = claim_mod.sign_request(launch_key, "/v1/wrap", WRAP_BODY, now=now)
    payload = claim_mod.verify_request(
        token, launch_key.public_key(), route="/v1/wrap", body=WRAP_BODY, now=now
    )
    assert payload["body_sha256"] == claim_mod.body_sha256(WRAP_BODY)
    # The body is compared as canonical JSON: its key order does not matter.
    reordered = dict(reversed(list(WRAP_BODY.items())))
    assert claim_mod.verify_request(
        token, launch_key.public_key(), route="/v1/wrap", body=reordered, now=now
    )


def test_request_claim_refusals(launch_key):
    now = int(time.time())
    public = launch_key.public_key()
    token = claim_mod.sign_request(launch_key, "/v1/wrap", WRAP_BODY, now=now)
    for route, body, at in (
        ("/v1/approve", WRAP_BODY, now),
        ("/v1/release", WRAP_BODY, now),
        ("/v1/wrap", dict(WRAP_BODY, owner_id="u2"), now),
        ("/v1/wrap", WRAP_BODY, now + 61),
        ("/v1/wrap", WRAP_BODY, now - 31),
    ):
        with pytest.raises(claim_mod.ClaimError):
            claim_mod.verify_request(token, public, route=route, body=body, now=at)
    stranger = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify_request(
            claim_mod.sign_request(stranger, "/v1/wrap", WRAP_BODY, now=now),
            public,
            route="/v1/wrap",
            body=WRAP_BODY,
            now=now,
        )
    for garbage in (None, "", "a.b.c", "x" * 5000):
        with pytest.raises(claim_mod.ClaimError):
            claim_mod.verify_request(garbage, public, route="/v1/wrap", body=WRAP_BODY)


def test_release_and_request_claims_are_not_interchangeable(launch_key):
    now = int(time.time())
    public = launch_key.public_key()
    release = claim_mod.sign(launch_key, _payload(now))
    request = claim_mod.sign_request(launch_key, "/v1/wrap", WRAP_BODY, now=now)
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify_request(release, public, route="/v1/wrap", body=WRAP_BODY, now=now)
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify(request, public, now=now)
    # A request payload under the release claim's type is refused too.
    retyped = claim_mod.sign(
        launch_key,
        {
            "iss": "chutes",
            "aud": "chutes-key-vault",
            "iat": now,
            "exp": now + 60,
            "route": "/v1/wrap",
            "body_sha256": claim_mod.body_sha256(WRAP_BODY),
        },
    )
    with pytest.raises(claim_mod.ClaimError):
        claim_mod.verify_request(retyped, public, route="/v1/wrap", body=WRAP_BODY, now=now)


# --- the catalog floor -------------------------------------------------------------------------


def _payload_sha256(envelope):
    return hashlib.sha256(base64.b64decode(envelope["payload"])).hexdigest()


def test_the_catalog_floor_survives_a_restart(publisher, helpers):
    """The newest catalog any replica accepted is recorded; a restarted replica loads it before
    it takes a catalog, so a still-valid older catalog cannot come back."""
    records = MemoryApprovalStore()
    cfg = helpers.catalog_config(publisher)
    now = int(time.time())
    older = helpers.envelope(publisher, [], issued_at=now - 100)
    newer = helpers.envelope(publisher, [], issued_at=now - 10)
    first = CatalogStore(cfg, records=records)
    with pytest.raises(CatalogUnavailable, match="floor"):
        first.offer(newer)
    with pytest.raises(CatalogUnavailable, match="floor"):
        first.current()
    first.load_floor()
    assert first.offer(older) is True
    assert first.offer(newer) is True
    assert records.catalog_floor() == (now - 10, _payload_sha256(newer))
    assert records.read_catalog(now - 100) == _payload_sha256(older)

    restarted = CatalogStore(cfg, records=records)
    restarted.load_floor()
    assert restarted.status()["floor_issued_at"] == now - 10
    with pytest.raises(ValueError, match="older"):
        restarted.offer(older)
    twin = helpers.envelope(publisher, [], issued_at=now - 10, extra={"note": "x"})
    with pytest.raises(ValueError, match="issued_at"):
        restarted.offer(twin)
    with pytest.raises(CatalogUnavailable, match="no signed"):
        restarted.current()
    assert restarted.offer(newer) is True
    assert restarted.current()[0]["issued_at"] == now - 10


def test_a_catalog_is_used_only_after_its_record_is_written(publisher, helpers):
    records = MemoryApprovalStore()
    store = CatalogStore(helpers.catalog_config(publisher), records=records)
    store.load_floor()
    now = int(time.time())
    envelope = helpers.envelope(publisher, [], issued_at=now - 10)
    records.fail = True
    with pytest.raises(CatalogUnavailable, match="record"):
        store.offer(envelope)
    records.fail = False
    with pytest.raises(CatalogUnavailable, match="no signed"):
        store.current()
    # Another replica recorded another catalog with this issued_at meanwhile.
    records.create_catalog(now - 10, "ab" * 32)
    with pytest.raises(ValueError, match="issued_at"):
        store.offer(envelope)
    # Two replicas accepting the same catalog record it once.
    other = MemoryApprovalStore()
    a = CatalogStore(helpers.catalog_config(publisher), records=other)
    b = CatalogStore(helpers.catalog_config(publisher), records=other)
    a.load_floor()
    b.load_floor()
    assert a.offer(envelope) is True and b.offer(envelope) is True
    assert other.catalog_floor() == (now - 10, _payload_sha256(envelope))


def test_the_floor_waits_for_the_store(publisher, helpers):
    records = MemoryApprovalStore()
    records.create_catalog(123, "ab" * 32)
    records.fail = True
    store = CatalogStore(helpers.catalog_config(publisher), records=records)
    with pytest.raises(ApprovalStoreUnavailable):
        store.load_floor()
    assert store.status()["floor_loaded"] is False
    records.fail = False
    stop = threading.Event()
    puller = threading.Thread(target=store.run_puller, args=(stop,), daemon=True)
    puller.start()
    deadline = time.time() + 10
    while not store.status()["floor_loaded"] and time.time() < deadline:
        time.sleep(0.01)
    stop.set()
    puller.join(5)
    assert store.status()["floor_issued_at"] == 123


def test_catalog_record_names():
    from chutes_key_vault import store as store_mod

    assert store_mod.catalog_name(1795561692) == "catalogs/1795561692"
    assert store_mod.catalog_name(1.5) == "catalogs/1.5"
    for bad in (True, "1", None):
        with pytest.raises(ValueError):
            store_mod.catalog_name(bad)

