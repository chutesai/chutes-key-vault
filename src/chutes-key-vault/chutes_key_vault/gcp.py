"""Google Cloud access from inside Confidential Space: STS, Cloud KMS and Cloud Storage over REST.

The replica's only credential is its Confidential Space attestation token (the launcher writes
``/run/container_launcher/attestation_verifier_claims_token`` and refreshes it). STS exchanges it
for a federated access token of the workload identity pool; the KMS key and the backup bucket grant
the pool's ``attribute.image_digest/<digest>`` principal set directly, so no service account key or
impersonation exists. Only the standard library is used.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Optional

TOKEN_FILE = "/run/container_launcher/attestation_verifier_claims_token"
STS_URL = "https://sts.googleapis.com/v1/token"
KMS_BASE = "https://cloudkms.googleapis.com/v1/"
GCS_BASE = "https://storage.googleapis.com/storage/v1/b/"
GCS_UPLOAD = "https://storage.googleapis.com/upload/storage/v1/b/"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
TIMEOUT = 30


class GcpError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


def _request(
    method,
    url,
    *,
    token=None,
    body=None,
    content_type="application/json",
    timeout=TIMEOUT,
):
    headers = {}
    data = None
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(
            request, timeout=timeout
        ) as response:  # nosec B310 (https only)
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:512].decode("utf-8", "replace")
        return exc.code, detail.encode()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GcpError(f"{method} {urllib.parse.urlsplit(url).netloc}: {exc}") from exc


MAX_LIST_PAGES = 64


def list_generations(bucket: str, prefix: str, token: Callable[[], str]) -> dict:
    """Every version of the objects under ``prefix``, live and noncurrent: name -> ascending
    generations. A live object that someone deleted or replaced in a versioned bucket stays here
    as a noncurrent version, which the bucket's retention keeps from being deleted, so a reader
    that takes the oldest generation sees the first write whatever happened to the live view.
    """
    found: dict = {}
    page = None
    for _ in range(MAX_LIST_PAGES):
        url = (
            GCS_BASE
            + bucket
            + "/o?versions=true&prefix="
            + urllib.parse.quote(prefix, safe="")
            + "&fields="
            + urllib.parse.quote("items(name,generation),nextPageToken", safe="")
        )
        if page:
            url += "&pageToken=" + urllib.parse.quote(page, safe="")
        status, raw = _request("GET", url, token=token())
        if status != 200:
            raise GcpError(f"object list failed ({status}): {raw[:300]!r}", status)
        document = json.loads(raw)
        for item in document.get("items", []):
            found.setdefault(item["name"], []).append(int(item["generation"]))
        page = document.get("nextPageToken")
        if not page:
            return {name: sorted(generations) for name, generations in found.items()}
    raise GcpError(f"object list of {prefix} exceeds {MAX_LIST_PAGES} pages")


def read_generation(
    bucket: str, name: str, generation: int, token: Callable[[], str]
) -> bytes:
    url = (
        GCS_BASE
        + bucket
        + "/o/"
        + urllib.parse.quote(name, safe="")
        + f"?alt=media&generation={int(generation)}"
    )
    status, raw = _request("GET", url, token=token())
    if status != 200:
        raise GcpError(f"object read failed ({status}): {raw[:300]!r}", status)
    return raw


def read_launcher_token(path: str = TOKEN_FILE) -> str:
    with open(path, "r", encoding="ascii") as handle:
        return handle.read().strip()


class FederatedToken:
    """A cached STS access token for the pool provider, renewed five minutes before expiry."""

    def __init__(
        self, audience: str, subject_token: Callable[[], str] = read_launcher_token
    ):
        self._audience = audience
        self._subject = subject_token
        self._token: Optional[str] = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def get(self) -> str:
        with self._lock:
            if self._token is None or time.time() > self._expires - 300:
                status, raw = _request(
                    "POST",
                    STS_URL,
                    body={
                        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
                        "audience": self._audience,
                        "scope": SCOPE,
                        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                        "subjectToken": self._subject(),
                        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
                    },
                )
                if status != 200:
                    raise GcpError(
                        f"STS exchange refused ({status}): {raw[:300]!r}", status
                    )
                answer = json.loads(raw)
                self._token = answer["access_token"]
                self._expires = time.time() + int(answer.get("expires_in", 3600))
            return self._token


class GcpBackend:
    """The master-key backup: one KMS key and one object, both baked into the image."""

    def __init__(
        self, kms_key: str, bucket: str, object_name: str, token: Callable[[], str]
    ):
        self.kms_key = kms_key
        self.bucket = bucket
        self.object_name = object_name
        self._token = token

    def _object_url(self, media: bool) -> str:
        url = (
            GCS_BASE
            + self.bucket
            + "/o/"
            + urllib.parse.quote(self.object_name, safe="")
        )
        return url + ("?alt=media" if media else "")

    def read_backup(self) -> Optional[bytes]:
        """The backup object's first generation, or None when no version of it ever existed
        (a deleted or replaced live object is not "never made")."""
        versions = list_generations(self.bucket, self.object_name, self._token).get(
            self.object_name
        )
        if not versions:
            return None
        return read_generation(self.bucket, self.object_name, versions[0], self._token)

    def create_backup(self, content: bytes) -> bool:
        """Create the object only if it has never existed (``ifGenerationMatch=0``); False when
        another replica created it first."""
        url = (
            GCS_UPLOAD
            + self.bucket
            + "/o?uploadType=media&ifGenerationMatch=0&name="
            + urllib.parse.quote(self.object_name, safe="")
        )
        status, raw = _request(
            "POST",
            url,
            token=self._token(),
            body=content,
            content_type="application/json",
        )
        if status == 412:
            return False
        if status != 200:
            raise GcpError(f"backup create failed ({status}): {raw[:300]!r}", status)
        return True

    def kms_encrypt(self, plaintext: bytes, aad: bytes) -> bytes:
        status, raw = _request(
            "POST",
            KMS_BASE + self.kms_key + ":encrypt",
            token=self._token(),
            body={
                "plaintext": base64.b64encode(plaintext).decode(),
                "additionalAuthenticatedData": base64.b64encode(aad).decode(),
            },
        )
        if status != 200:
            raise GcpError(f"KMS encrypt refused ({status}): {raw[:300]!r}", status)
        return base64.b64decode(json.loads(raw)["ciphertext"])

    def kms_decrypt(self, ciphertext: bytes, aad: bytes) -> bytes:
        status, raw = _request(
            "POST",
            KMS_BASE + self.kms_key + ":decrypt",
            token=self._token(),
            body={
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "additionalAuthenticatedData": base64.b64encode(aad).decode(),
            },
        )
        if status != 200:
            raise GcpError(f"KMS decrypt refused ({status}): {raw[:300]!r}", status)
        return base64.b64decode(json.loads(raw)["plaintext"])
