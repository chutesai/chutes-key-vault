"""Test-only Google firmware PKI, endorsements and OVMF images: ``field``, ``gce_pki``,
``synthetic_tdvf``, ``snp_blob`` and ``tdx_blob``."""

from __future__ import annotations

import datetime as dt
import functools
import hashlib
import secrets
import struct
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

PSS32 = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
GCE_FAMILY = bytes.fromhex("f73a6949e8f3473b9553e40e056fa3a2")
AUGUST = dt.datetime(2026, 8, 28, 12, 54, tzinfo=dt.timezone.utc)
NOW = dt.datetime(2026, 11, 2, 12, tzinfo=dt.timezone.utc)
NEW_CL = 972529506
SNP_FLOOR = 934695515
TDX_FLOOR = 957008435
_TABLE_FOOTER_GUID = uuid.UUID("96b582de-1fb2-45f7-baea-a366c55a082d").bytes_le
_TDX_METADATA_GUID = uuid.UUID("e47a6535-984a-4798-865e-4685a7bf8ec2").bytes_le


def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def field(number: int, wire_type: int, value) -> bytes:
    key = varint((number << 3) | wire_type)
    if wire_type == 0:
        return key + varint(value)
    return key + varint(len(value)) + bytes(value)


@functools.lru_cache(maxsize=1)
def gce_pki():
    """A root and an endorsement signer shaped like Google's (RSA 3072, RSASSA-PSS/SHA-256/32)."""
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    signer_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-cc-tcb-root")])
    ski = x509.SubjectKeyIdentifier.from_public_key(root_key.public_key())
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(ski, critical=False)
        .sign(root_key, hashes.SHA256(), rsa_padding=PSS32)
    )
    signer = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-uefi-signer")])
        )
        .issuer_name(root_name)
        .public_key(signer_key.public_key())
        .serial_number(2)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1825))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256(), rsa_padding=PSS32)
    )
    return {
        "root_der": root.public_bytes(serialization.Encoding.DER),
        "signer_der": signer.public_bytes(serialization.Encoding.DER),
        "signer_key": signer_key,
    }


def synthetic_tdvf(cfv: bytes, *, size: int = 0x10000) -> bytes:
    """A minimal OVMF image whose TDVF metadata names ``cfv`` (at offset 0) as its CFV section."""
    image = bytearray(size)
    image[: len(cfv)] = cfv
    sections = [
        (len(cfv), 0x1000, 0xFFE20000, 0x1000, 0, 1),  # BFV
        (0, len(cfv), 0xFFE00000, -(-len(cfv) // 0x1000) * 0x1000, 1, 0),  # CFV
        (0, 0, 0x809000, 0x2000, 2, 0),  # TD HOB
        (0, 0, 0x800000, 0x6000, 3, 0),  # TEMP_MEM
    ]
    descriptor_offset = size - 0x1000
    descriptor = b"TDVF" + struct.pack(
        "<III", 16 + 32 * len(sections), 1, len(sections)
    )
    for section in sections:
        descriptor += struct.pack("<IIQQII", *section)
    image[descriptor_offset : descriptor_offset + len(descriptor)] = descriptor
    entry = (
        struct.pack("<I", size - descriptor_offset)
        + struct.pack("<H", 4 + 18)
        + _TDX_METADATA_GUID
    )
    footer = struct.pack("<H", len(entry) + 18) + _TABLE_FOOTER_GUID
    table_end = size - 32
    image[table_end - len(footer) - len(entry) : table_end] = entry + footer
    return bytes(image)


def snp_blob(measurements: dict, *, when=AUGUST, cl_spec=NEW_CL, svn=2, uefi=None):
    pki = gce_pki()
    uefi = uefi or secrets.token_bytes(48)
    entries = b"".join(
        field(2, 2, field(1, 0, vcpus) + field(2, 2, bytes.fromhex(value)))
        for vcpus, value in sorted(measurements.items())
    )
    snp = (
        field(1, 0, svn)
        + entries
        + field(3, 2, GCE_FAMILY)
        + field(4, 2, b"\x11" * 16)
        + field(5, 0, 0x70000)
    )
    golden = (
        field(1, 2, field(1, 0, int(when.timestamp())))
        + (field(2, 0, cl_spec) if cl_spec else b"")
        + (b"" if cl_spec else field(3, 2, b"\x01" * 20))
        + field(4, 2, pki["signer_der"])
        + field(5, 2, uefi)
        + field(7, 2, snp)
    )
    signature = pki["signer_key"].sign(golden, PSS32, hashes.SHA256())
    return field(1, 2, golden) + field(2, 2, signature), uefi.hex()


def tdx_blob(mrtds, *, binary, when=AUGUST, cl_spec=NEW_CL, svn=2):
    pki = gce_pki()
    uefi = hashlib.sha384(binary).digest()
    entries = b"".join(
        field(
            2,
            2,
            (field(1, 0, gib) if gib else b"")
            + (field(2, 0, 1) if early else b"")
            + field(3, 2, bytes.fromhex(value)),
        )
        for gib, early, value in mrtds
    )
    golden = (
        field(1, 2, field(1, 0, int(when.timestamp())))
        + field(2, 0, cl_spec)
        + field(4, 2, pki["signer_der"])
        + field(5, 2, uefi)
        + field(8, 2, field(1, 0, svn) + entries)
    )
    signature = pki["signer_key"].sign(golden, PSS32, hashes.SHA256())
    return field(1, 2, golden) + field(2, 2, signature), uefi.hex()


class Bucket:
    """Google's bucket: object name -> bytes; a missing object answers None (404)."""

    def __init__(self):
        self.objects, self.calls = {}, []
        self.down = False

    def __call__(self, url, max_bytes):
        from chutes_key_vault import firmware

        self.calls.append(url)
        if self.down:
            raise firmware.FirmwareUnavailable("bucket down")
        return self.objects.get(url.removeprefix(firmware.GCE_TCB_INTEGRITY_BASE_URL))

    def snp(self, value, blob):
        from chutes_key_vault import firmware_builds as fw

        self.objects[fw.gce_endorsement_object_name("sev-snp", value)] = blob

    def tdx(self, mrtd, blob, binary):
        from chutes_key_vault import firmware_builds as fw

        self.objects[fw.gce_endorsement_object_name("tdx", mrtd)] = blob
        self.objects[
            fw.gce_firmware_binary_object_name(hashlib.sha384(binary).hexdigest())
        ] = binary
