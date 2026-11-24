"""``firmware_floor`` admission in the key service.

A signed GCP container manifest may carry ``firmware_floor`` (``chutes.gcp-firmware-floor.v1``). For
such an entry the guest's own firmware value selects a Google build instead of a literal compare:

- **TDX:** the quote's MRTD must be endorsed by Google as a RAM-independent entry of a build whose
  binary Google publishes (its CFV is derived from that binary); RTMR0 is the entry's signed
  templates evaluated at that CFV.
- **SEV-SNP:** the report's MEASUREMENT must be endorsed for the floor's vCPU count; PCR0 is GCE's
  statement of that build's SVN.

The build must not be denied, its changelist must be at least max(code floor, ``min_cl_spec``) and
its SVN at least max(2, ``min_svn``). The admitted values are substituted into a copy of the signed
manifest (``container_firmware.substitute``) and every exact check and the Intel/AMD/Google
verification then run against that copy. Without a floor the compare stays literal. The effective
floor is the current signed entry's, so a Google firmware update keeps releases working without a
new catalog.

``FirmwareIndex`` keeps verified builds in memory. On a value it does not know it fetches Google's
endorsement (and, for TDX, the build's binary) from
``https://storage.googleapis.com/gce_tcb_integrity/`` over Private Google Access, verifies it under
the pinned GCE root (chutes-attest ``gce_endorsement``), and caches verified builds (128 values) and
misses (10 minutes per value). A fetch that gives no verdict raises ``FirmwareUnavailable`` (the
release answers 503 ``verifier_unavailable``).
"""

from __future__ import annotations

import collections
import datetime as dt
import threading
import time
import urllib.error
import urllib.request
from typing import Callable, Optional

from chutes_key_vault import container_firmware as cf
from chutes_key_vault import firmware_builds as fw

GCE_TCB_INTEGRITY_BASE_URL = "https://storage.googleapis.com/gce_tcb_integrity/"
MAX_ENDORSEMENT_BYTES = 64 * 1024
MAX_BINARY_BYTES = 4 * 1024 * 1024
FETCH_TIMEOUT_SECONDS = 30
CACHE_VALUES = 128
MISS_SECONDS = 600
# The refusals a release passes through (final 409s), most specific first.
FLOOR_CODES = (
    "firmware_denied",
    "firmware_below_floor",
    "firmware_vcpu_mismatch",
    "firmware_unendorsed",
)


class FirmwareUnavailable(RuntimeError):
    """Google's bucket gave no verdict (transport failure, 5xx or an unexpected status)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise FirmwareUnavailable("redirects are refused")


def fetch_url(url: str, max_bytes: int) -> Optional[bytes]:
    """The object's bytes, None when Google serves no such object (404/403), or
    ``FirmwareUnavailable``."""
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(
            urllib.request.Request(url, method="GET"), timeout=FETCH_TIMEOUT_SECONDS
        ) as response:  # nosec B310 - a fixed https base
            data = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 404):
            return None
        raise FirmwareUnavailable(f"{url}: HTTP {exc.code}") from exc
    except FirmwareUnavailable:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FirmwareUnavailable(f"{url}: {type(exc).__name__}: {exc}"[:300]) from exc
    if len(data) > max_bytes:
        raise FirmwareUnavailable(f"{url} exceeds {max_bytes} bytes")
    return data


def utc(now: Optional[float] = None) -> dt.datetime:
    return dt.datetime.fromtimestamp(
        time.time() if now is None else now, tz=dt.timezone.utc
    )


class FirmwareIndex:
    """Verified Google builds by firmware value, in memory."""

    def __init__(
        self,
        *,
        fetch: Callable[[str, int], Optional[bytes]] = fetch_url,
        clock: Callable[[], float] = time.time,
        trusted_root_der: Optional[bytes] = None,
    ):
        self._fetch = fetch
        self._clock = clock
        self._root = trusted_root_der
        self._builds: collections.OrderedDict = collections.OrderedDict()
        self._misses: dict = {}
        self._lock = threading.Lock()

    def _cached(self, key, now: dt.datetime):
        with self._lock:
            builds = self._builds.get(key)
            if builds is not None:
                current = [b for b in builds if b.signer_not_after >= now]
                if current:
                    self._builds.move_to_end(key)
                    return current
            if self._misses.get(key, 0) > self._clock():
                return []
        return None

    def _store(self, key, build) -> None:
        with self._lock:
            self._misses.pop(key, None)
            known = [
                b
                for b in self._builds.get(key, [])
                if b.uefi_sha384 != build.uefi_sha384
            ]
            self._builds[key] = [*known, build]
            self._builds.move_to_end(key)
            while len(self._builds) > CACHE_VALUES:
                self._builds.popitem(last=False)

    def _miss(self, key) -> list:
        with self._lock:
            self._misses[key] = self._clock() + MISS_SECONDS
            if len(self._misses) > 4 * CACHE_VALUES:
                now = self._clock()
                for stale in [k for k, t in self._misses.items() if t <= now]:
                    del self._misses[stale]
        return []

    def _endorsement(self, tee: str, value: str, now: dt.datetime):
        url = GCE_TCB_INTEGRITY_BASE_URL + fw.gce_endorsement_object_name(tee, value)
        blob = self._fetch(url, MAX_ENDORSEMENT_BYTES)
        if blob is None:
            return None
        try:
            return fw.verify_launch_endorsement(
                bytes(blob), now=now, trusted_root_der=self._root
            )
        except fw.GceEndorsementError:
            return None

    def snp_builds(self, measurement: str, now: dt.datetime) -> list:
        """The verified builds whose endorsement lists ``measurement`` (any vCPU count)."""
        value = str(measurement).lower()
        key = ("sev-snp", value)
        cached = self._cached(key, now)
        if cached is not None:
            return cached
        verified = self._endorsement("sev-snp", value, now)
        try:
            build = None if verified is None else fw._snp_build(verified)
        except fw.FirmwareRefusal:
            build = None
        if build is None or not any(item == value for _, item in build.measurements):
            return self._miss(key)
        self._store(key, build)
        return [build]

    def tdx_builds(self, mrtd: str, now: dt.datetime) -> list:
        """The verified builds listing ``mrtd`` as a RAM-independent entry, each with the CFV of
        Google's binary of that build."""
        value = str(mrtd).lower()
        key = ("tdx", value)
        cached = self._cached(key, now)
        if cached is not None:
            return cached
        verified = self._endorsement("tdx", value, now)
        try:
            listed = None if verified is None else fw._tdx_build(verified, None)
        except fw.FirmwareRefusal:
            listed = None
        if listed is None or not any(
            gib == 0 and item == value for gib, item in listed.mrtds
        ):
            return self._miss(key)
        url = GCE_TCB_INTEGRITY_BASE_URL + fw.gce_firmware_binary_object_name(
            verified.uefi_sha384
        )
        binary = self._fetch(url, MAX_BINARY_BYTES)
        if binary is None:
            return self._miss(key)
        try:
            cfv = fw.binary_cfv(bytes(binary), verified.uefi_sha384)
        except fw.FirmwareRefusal:
            return self._miss(key)
        build = fw._tdx_build(verified, cfv)
        self._store(key, build)
        return [build]


def effective_document(
    document: dict,
    *,
    tee: str,
    value: str,
    observed_rtmr0: Optional[str],
    index: FirmwareIndex,
    now: dt.datetime,
) -> dict:
    """The signed manifest document with the floor-admitted firmware values substituted, or the
    document itself when it carries no floor. Raises ``cf.ContainerFirmwareRefusal`` (its ``code``:
    one of ``FLOOR_CODES``, or ``firmware_floor_invalid`` / ``firmware_pcr0_pinned`` for a block
    the entry cannot use) and ``FirmwareUnavailable``."""
    floor = cf.parse_floor(document)
    if floor is None:
        return document
    if floor.tee != tee:
        raise cf.ContainerFirmwareRefusal(
            "firmware_floor_invalid", "the floor is for another TEE"
        )
    value = str(value).lower()
    if tee == "sev-snp":
        builds = index.snp_builds(value, now)
        if not builds:
            raise cf.ContainerFirmwareRefusal(
                "firmware_unendorsed", f"MEASUREMENT {value[:16]}… is not endorsed"
            )
        shaped = [
            build
            for build in builds
            if any(
                vcpus == floor.vcpus and item == value
                for vcpus, item in build.measurements
            )
        ]
        if not shaped:
            counts = sorted(
                {v for b in builds for v, item in b.measurements if item == value}
            )
            raise cf.ContainerFirmwareRefusal(
                "firmware_vcpu_mismatch",
                f"Google endorses this MEASUREMENT for {counts} vCPUs, not {floor.vcpus}",
            )
        build = cf._eligible(floor, shaped)[0]
        admission = cf.Admission("sev-snp", build, value, b"", floor)
    else:
        builds = index.tdx_builds(value, now)
        if not builds:
            raise cf.ContainerFirmwareRefusal(
                "firmware_unendorsed",
                f"TDX MRTD {value[:16]}… is not endorsed as a RAM-independent entry "
                "(with its binary)",
            )
        eligible = cf._eligible(floor, builds)
        selections = [
            fw.select_rtmr0(
                [fw.TdxAdmission(build, value)], list(floor.templates), observed_rtmr0
            )
            for build in eligible
        ]
        chosen = next(
            (item for item in selections if item.matched is not None), selections[0]
        )
        admission = cf.Admission(
            "tdx",
            chosen.admission.build,
            value,
            b"",
            floor,
            rtmr0_values=tuple(chosen.values),
        )
    return cf.substitute(document, admission)


def describe(document: dict, effective: dict) -> str:
    if effective is document:
        return "literal"
    if document.get("tee_type") == "sev-snp":
        return f"floor: MEASUREMENT {effective['snp']['measurement'][:16]}…"
    return f"floor: MRTD {effective['measurements']['mrtd'][:16]}…"
