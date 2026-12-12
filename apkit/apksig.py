"""
apkit.apksig — APK Signing Block ("APK Sig Block 42") Inspector & Split-APK Merger
==================================================================================
Parses ``APK Sig Block 42`` pairs, decodes real APK Signature Scheme v2/v3
signer structures (algorithms, digests, certificates, signatures), computes the
1 MiB chunked SHA-256 content digest, and merges split APKs safely.

``attach_digest_block()`` writes a clearly-marked APKit integrity pair (ID
``0x61706B74``), *not* a v2 signature block: signing still needs a keystore.
"""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from typing import Dict, List, Optional, Tuple

from .zipalign import find_eocd, zipalign_bytes

APK_SIG_MAGIC = b"APK Sig Block 42"
APK_V2_ID = 0x7109871A
APK_V3_ID = 0xF05368C0
APK_V3_1_ID = 0x1B93AD61
APKIT_DIGEST_ID = 0x61706B74  # "apkt": APKit integrity pair, NOT a signature
CHUNK_SIZE = 1024 * 1024

SIG_ALGORITHMS = {
    0x0101: "RSASSA-PSS-SHA256",
    0x0102: "RSASSA-PSS-SHA512",
    0x0103: "RSASSA-PKCS1-v1_5-SHA256",
    0x0104: "RSASSA-PKCS1-v1_5-SHA512",
    0x0201: "ECDSA-SHA256",
    0x0202: "ECDSA-SHA512",
    0x0301: "DSA-SHA256",
    0x0421: "VERITY-RSASSA-PKCS1-v1_5-SHA256",
    0x0423: "VERITY-ECDSA-SHA256",
}
_SIGNATURE_FILE_SUFFIXES = (".SF", ".RSA", ".DSA", ".EC")


def _u64(data: bytes, off: int) -> int:
    if off < 0 or off + 8 > len(data):
        raise ValueError("Truncated APK Sig Block field")
    return struct.unpack_from("<Q", data, off)[0]


def _sig_block_bounds(apk_bytes: bytes) -> Optional[Tuple[int, int, int]]:
    """Return ``(block_start, block_end, declared_size)`` when a sig block exists."""
    eocd_off = find_eocd(apk_bytes)
    cd_off = struct.unpack_from("<I", apk_bytes, eocd_off + 16)[0]
    if cd_off < 24 or apk_bytes[cd_off - 16: cd_off] != APK_SIG_MAGIC:
        return None
    size2 = _u64(apk_bytes, cd_off - 24)
    start = cd_off - 8 - size2
    if start < 0 or size2 < 24:
        raise ValueError("APK Signing Block size is out of range")
    size1 = _u64(apk_bytes, start)
    if size1 != size2:
        raise ValueError("APK Signing Block size prefix/suffix mismatch")
    return start, cd_off, size2


def compute_apk_chunk_sha256(apk_bytes: bytes) -> bytes:
    """Compute the Android APK Signature Scheme v2 1 MiB chunked SHA-256 root digest."""
    eocd_off = find_eocd(apk_bytes)
    (_sig, _d1, _d2, _ce, _te, _cdsz, cd_off, _cl) = struct.unpack_from("<IHHHHIIH", apk_bytes, eocd_off)
    bounds = _sig_block_bounds(apk_bytes)
    sec1_end = bounds[0] if bounds else cd_off

    sec1 = apk_bytes[:sec1_end]
    sec3 = apk_bytes[cd_off:eocd_off]
    eocd_mod = bytearray(apk_bytes[eocd_off:])
    struct.pack_into("<I", eocd_mod, 16, sec1_end)

    leaves: List[bytes] = []
    for section in (sec1, sec3, bytes(eocd_mod)):
        if len(section) == 0:
            leaves.append(hashlib.sha256(b"\xa5\x00\x00\x00\x00").digest())
            continue
        for off in range(0, len(section), CHUNK_SIZE):
            chunk = section[off: off + CHUNK_SIZE]
            leaves.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest())
    top = hashlib.sha256(
        b"\x5a" + struct.pack("<I", len(leaves)) + b"".join(leaves)
    ).digest()
    return top


def insert_apk_signing_block(apk_bytes: bytes, pairs: List[Tuple[int, bytes]]) -> bytes:
    """Wrap *pairs* into an ``APK Sig Block 42`` placed right before the Central Directory."""
    if not pairs:
        raise ValueError("At least one ID/value pair is required")
    eocd_off = find_eocd(apk_bytes)
    cd_off = struct.unpack_from("<I", apk_bytes, eocd_off + 16)[0]
    bounds = _sig_block_bounds(apk_bytes)
    sec1_end = bounds[0] if bounds else cd_off

    body = bytearray()
    for pid, val in pairs:
        if not 0 <= pid <= 0xFFFFFFFF:
            raise ValueError(f"Pair ID 0x{pid:X} does not fit in 32 bits")
        pair = struct.pack("<I", pid) + val
        body.extend(struct.pack("<Q", len(pair)))
        body.extend(pair)
    blk_sz = len(body) + 8 + 16
    sig_block = struct.pack("<Q", blk_sz) + bytes(body) + struct.pack("<Q", blk_sz) + APK_SIG_MAGIC

    new_cd_off = sec1_end + len(sig_block)
    sec3 = apk_bytes[cd_off:eocd_off]
    eocd = bytearray(apk_bytes[eocd_off:])
    struct.pack_into("<I", eocd, 16, new_cd_off)
    return apk_bytes[:sec1_end] + sig_block + sec3 + bytes(eocd)


def attach_digest_block(apk_bytes: bytes) -> bytes:
    """Attach an APKit (``0x61706B74``) pair holding the chunked SHA-256 digest (not a signature)."""
    return insert_apk_signing_block(apk_bytes, [(APKIT_DIGEST_ID, compute_apk_chunk_sha256(apk_bytes))])


# --------------------------------------------------------------------------- #
# APK Signature Scheme v2 / v3 signer structures
# --------------------------------------------------------------------------- #
def _read_lp(buf: bytes, pos: int, end: int, what: str) -> Tuple[bytes, int]:
    if pos + 4 > end:
        raise ValueError(f"{what} length prefix runs past its container")
    size = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    if size > end - pos:
        raise ValueError(f"{what} ({size} B) runs past its container")
    return buf[pos: pos + size], pos + size


def _read_sequence(blob: bytes, what: str) -> List[bytes]:
    items: List[bytes] = []
    pos = 0
    while pos < len(blob):
        item, pos = _read_lp(blob, pos, len(blob), what)
        items.append(item)
    return items


def _parse_digests(blob: bytes) -> List[Tuple[int, bytes]]:
    out: List[Tuple[int, bytes]] = []
    for entry in _read_sequence(blob, "v2 digest"):
        if len(entry) < 8:
            raise ValueError("v2 digest entry is shorter than 8 bytes")
        alg = struct.unpack_from("<I", entry, 0)[0]
        digest, _ = _read_lp(entry, 4, len(entry), "v2 digest value")
        out.append((alg, digest))
    return out


def _parse_signatures(blob: bytes) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for entry in _read_sequence(blob, "v2 signature"):
        if len(entry) < 8:
            raise ValueError("v2 signature entry is shorter than 8 bytes")
        alg = struct.unpack_from("<I", entry, 0)[0]
        sig, _ = _read_lp(entry, 4, len(entry), "v2 signature value")
        out.append((alg, len(sig)))
    return out


def _parse_signer(blob: bytes, scheme: int) -> Dict[str, object]:
    pos = 0
    signed_data, pos = _read_lp(blob, pos, len(blob), "signed data")
    signatures_blob, pos = _read_lp(blob, pos, len(blob), "signatures")
    public_key, pos = _read_lp(blob, pos, len(blob), "public key")
    if pos != len(blob):
        raise ValueError("Signer block has trailing bytes")

    q = 0
    digests_blob, q = _read_lp(signed_data, q, len(signed_data), "digests")
    certs_blob, q = _read_lp(signed_data, q, len(signed_data), "certificates")
    min_sdk = max_sdk = None
    if scheme >= 3:
        if q + 8 > len(signed_data):
            raise ValueError("v3 signed data is missing its SDK range")
        min_sdk, max_sdk = struct.unpack_from("<II", signed_data, q)
        q += 8
    _attrs, q = _read_lp(signed_data, q, len(signed_data), "additional attributes")
    if q != len(signed_data):
        raise ValueError("Signed data has trailing bytes")

    digests = _parse_digests(digests_blob)
    certs = _read_sequence(certs_blob, "certificate")
    signatures = _parse_signatures(signatures_blob)
    return {
        "scheme": f"v{scheme}",
        "certificates": len(certs),
        "public_key_size": len(public_key),
        "min_sdk": min_sdk,
        "max_sdk": max_sdk,
        "digests": [
            {"algorithm": f"0x{alg:04X}", "algorithm_name": SIG_ALGORITHMS.get(alg, "unknown"),
             "digest": digest.hex()}
            for alg, digest in digests
        ],
        "signatures": [
            {"algorithm": f"0x{alg:04X}", "algorithm_name": SIG_ALGORITHMS.get(alg, "unknown"),
             "size": size}
            for alg, size in signatures
        ],
        "_digest_values": digests,
    }


def parse_signers(value: bytes, scheme: int) -> List[Dict[str, object]]:
    """Decode a v2/v3 signer sequence, validating every length prefix."""
    signers: List[Dict[str, object]] = []
    for blob in _read_sequence(value, "signer"):
        signers.append(_parse_signer(blob, scheme))
    return signers


def _public_signers(signers: List[Dict[str, object]]) -> List[Dict[str, object]]:
    return [{k: v for k, v in s.items() if not k.startswith("_")} for s in signers]


def _signer_digest_match(signers: List[Dict[str, object]], computed: bytes) -> Optional[bool]:
    matches = [
        digest == computed
        for signer in signers
        for _alg, digest in signer.get("_digest_values", [])  # type: ignore[union-attr]
    ]
    if not matches:
        return None
    return all(matches)


def inspect_apk_sig_block(apk_bytes: bytes) -> Dict[str, object]:
    """Inspect ``APK Sig Block 42``: pair IDs, v2/v3 signers and chunked digest match."""
    computed = compute_apk_chunk_sha256(apk_bytes)
    bounds = _sig_block_bounds(apk_bytes)
    if bounds is None:
        return {
            "has_sig_block": False,
            "ids": [],
            "chunk_sha256": computed.hex(),
            "v2_digest_match": None,
            "signers": [],
        }
    start, cd_off, block_size = bounds
    pos = start + 8
    end = cd_off - 24
    ids: List[str] = []
    signers: List[Dict[str, object]] = []
    apkit_digest: Optional[bytes] = None
    schemes: List[str] = []
    while pos + 8 <= end:
        plen = _u64(apk_bytes, pos)
        if plen < 4 or pos + 8 + plen > end:
            raise ValueError(f"APK Sig Block pair at 0x{pos:X} declares {plen} B outside the block")
        pid = struct.unpack_from("<I", apk_bytes, pos + 8)[0]
        val = apk_bytes[pos + 12: pos + 8 + plen]
        ids.append(f"0x{pid:08X}")
        if pid in (APK_V2_ID, APK_V3_ID, APK_V3_1_ID):
            label = {APK_V2_ID: "v2", APK_V3_ID: "v3", APK_V3_1_ID: "v3.1"}[pid]
            schemes.append(label)
            try:
                signers.extend(parse_signers(val, 2 if pid == APK_V2_ID else 3))
            except ValueError as exc:
                signers.append({"scheme": label, "error": str(exc)})
        elif pid == APKIT_DIGEST_ID and len(val) == 32:
            apkit_digest = val
        elif pid == APKIT_DIGEST_ID and len(val) == 32:
            apkit_digest = val
        pos += 8 + plen
    if pos != end:
        raise ValueError("APK Sig Block has trailing bytes after the last pair")

    return {
        "has_sig_block": True,
        "block_size": block_size,
        "ids": ids,
        "schemes": schemes,
        "chunk_sha256": computed.hex(),
        "v2_digest_match": _signer_digest_match(signers, computed),
        "signers": _public_signers(signers),
        "apkit_digest_match": (apkit_digest == computed) if apkit_digest is not None else None,
    }


# --------------------------------------------------------------------------- #
# Split-APK merging
# --------------------------------------------------------------------------- #
def _is_signature_file(name: str) -> bool:
    upper = name.upper()
    return upper.startswith("META-INF/") and (
        upper.endswith(_SIGNATURE_FILE_SUFFIXES) or upper.endswith("MANIFEST.MF")
    )


def merge_split_apks(
    apk_blobs: List[bytes],
    align: int = 4,
    strip_signatures: bool = True,
) -> bytes:
    """Merge base + split APKs into one zipaligned universal APK.

    Splits that both carry different ``resources.arsc`` / ``AndroidManifest.xml``
    or any other conflicting file are rejected: real resource merging needs aapt2.
    """
    if not apk_blobs:
        raise ValueError("No APK files were supplied")
    merged: Dict[str, Tuple[zipfile.ZipInfo, bytes, int]] = {}
    for blob_index, blob in enumerate(apk_blobs):
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob), "r")
        except zipfile.BadZipFile as exc:
            raise ValueError(f"Input #{blob_index + 1} is not a valid ZIP/APK: {exc}") from None
        with zf:
            for zi in zf.infolist():
                name = zi.filename
                if name.endswith("/"):
                    continue
                if strip_signatures and _is_signature_file(name):
                    continue
                with zf.open(zi) as fh:
                    payload = fh.read()
                if name in merged:
                    _prev_zi, prev, prev_idx = merged[name]
                    if prev != payload:
                        if name in ("resources.arsc", "AndroidManifest.xml"):
                            raise ValueError(
                                f"{name!r} differs between input #{prev_idx + 1} and #{blob_index + 1}; "
                                "merging resource-carrying splits needs real resource compilation (aapt2)"
                            )
                        raise ValueError(
                            f"Conflicting file {name!r} between input #{prev_idx + 1} "
                            f"and #{blob_index + 1}"
                        )
                    continue
                merged[name] = (zi, payload, blob_index)

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zout:
        for name in sorted(merged):
            zi, payload, _idx = merged[name]
            nzi = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            nzi.compress_type = (
                zipfile.ZIP_STORED if name.endswith((".arsc", ".so")) else zi.compress_type
            )
            nzi.external_attr = zi.external_attr
            nzi.internal_attr = zi.internal_attr
            nzi.create_system = zi.create_system
            zout.writestr(nzi, payload)
    merged_bytes = zipalign_bytes(zbuf.getvalue(), align=align)
    from .zipalign import verify_zipalign

    problems = verify_zipalign(merged_bytes, align=align)
    if problems:
        raise ValueError(f"Merged APK failed alignment verification: {problems[0]}")
    return merged_bytes
