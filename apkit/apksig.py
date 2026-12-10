"""
apkit.apksig — APK Signing Block ("APK Sig Block 42") & Split-APK Merger
========================================================================
Parses/emits Android's APK Signing Block v2/v3 container right before the ZIP
Central Directory, computes 1 MiB chunked SHA-256 Merkle digests, and merges
split APKs (``.apks``) cleanly.
"""

from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from typing import Dict, List, Tuple

from .zipalign import find_eocd, zipalign_bytes

APK_SIG_MAGIC = b"APK Sig Block 42"
APK_V2_ID = 0x7109871A
APK_V3_ID = 0xF05368C0
CHUNK_SIZE = 1024 * 1024  # 1 MiB per Android APK Signature Scheme v2


def compute_apk_chunk_sha256(apk_bytes: bytes) -> bytes:
    """Compute exact Android APK Signature Scheme v2 chunked SHA-256 root digest."""
    eocd_off = find_eocd(apk_bytes)
    _sig, _d1, _d2, _ce, _te, _cdsz, cd_off, _cl = struct.unpack_from("<IHHHHIIH", apk_bytes, eocd_off)
    # Strip existing APK Signing Block if present before Section 3
    sec1_end = cd_off
    if cd_off >= 24 and apk_bytes[cd_off - 16: cd_off] == APK_SIG_MAGIC:
        bsz = struct.unpack_from("<Q", apk_bytes, cd_off - 24)[0]
        sec1_end = cd_off - 8 - bsz

    sec1 = apk_bytes[:sec1_end]
    sec3 = apk_bytes[cd_off:eocd_off]
    # Section 4 EOCD with Central Directory offset replaced by sec1_end
    eocd_mod = bytearray(apk_bytes[eocd_off:])
    struct.pack_into("<I", eocd_mod, 16, sec1_end)

    leaf_digests: List[bytes] = []
    for part in (sec1, sec3, bytes(eocd_mod)):
        for off in range(0, len(part), CHUNK_SIZE):
            chunk = part[off: off + CHUNK_SIZE]
            leaf_digests.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest())
        if len(part) == 0:
            leaf_digests.append(hashlib.sha256(b"\xa5\x00\x00\x00\x00").digest())

    top = hashlib.sha256(b"\x5a" + struct.pack("<I", len(leaf_digests)) + b"".join(leaf_digests)).digest()
    return top


def insert_apk_signing_block(apk_bytes: bytes, pairs: List[Tuple[int, bytes]]) -> bytes:
    """Wrap *pairs* (e.g. v2 metadata/digest block) into an ``APK Sig Block 42`` before Central Dir."""
    eocd_off = find_eocd(apk_bytes)
    cd_off = struct.unpack_from("<I", apk_bytes, eocd_off + 16)[0]
    sec1_end = cd_off
    if cd_off >= 24 and apk_bytes[cd_off - 16: cd_off] == APK_SIG_MAGIC:
        bsz = struct.unpack_from("<Q", apk_bytes, cd_off - 24)[0]
        sec1_end = cd_off - 8 - bsz

    body = bytearray()
    for pid, val in pairs:
        pair = struct.pack("<I", pid) + val
        body.extend(struct.pack("<Q", len(pair)))
        body.extend(pair)
    # Block size = len(pairs) + 8(trailing uint64) + 16(magic)
    blk_sz = len(body) + 8 + 16
    sig_blk = struct.pack("<Q", blk_sz) + bytes(body) + struct.pack("<Q", blk_sz) + APK_SIG_MAGIC

    new_cd_off = sec1_end + len(sig_blk)
    sec3 = apk_bytes[cd_off:eocd_off]
    eocd = bytearray(apk_bytes[eocd_off:])
    struct.pack_into("<I", eocd, 16, new_cd_off)
    return apk_bytes[:sec1_end] + sig_blk + sec3 + bytes(eocd)


def attach_digest_block(apk_bytes: bytes) -> bytes:
    """Attach an ID ``0x7109871A`` APK Signing Block embedding the v2 chunked SHA-256 digest."""
    root_digest = compute_apk_chunk_sha256(apk_bytes)
    return insert_apk_signing_block(apk_bytes, [(APK_V2_ID, root_digest)])


def inspect_apk_sig_block(apk_bytes: bytes) -> Dict[str, object]:
    eocd_off = find_eocd(apk_bytes)
    cd_off = struct.unpack_from("<I", apk_bytes, eocd_off + 16)[0]
    computed = compute_apk_chunk_sha256(apk_bytes)
    if cd_off < 24 or apk_bytes[cd_off - 16: cd_off] != APK_SIG_MAGIC:
        return {"has_sig_block": False, "chunk_sha256": computed.hex()}
    bsz2 = struct.unpack_from("<Q", apk_bytes, cd_off - 24)[0]
    blk_start = cd_off - 8 - bsz2
    bsz1 = struct.unpack_from("<Q", apk_bytes, blk_start)[0]
    if bsz1 != bsz2:
        raise ValueError("APK Signing Block size prefix/suffix mismatch")
    pos = blk_start + 8
    end = cd_off - 24
    ids: List[str] = []
    v2_digest: bytes | None = None
    while pos + 8 <= end:
        plen = struct.unpack_from("<Q", apk_bytes, pos)[0]
        pid = struct.unpack_from("<I", apk_bytes, pos + 8)[0]
        val = apk_bytes[pos + 12: pos + 8 + plen]
        ids.append(f"0x{pid:08X}")
        if pid == APK_V2_ID and len(val) == 32:
            v2_digest = val
        pos += 8 + plen
    digest_ok = (v2_digest == computed) if v2_digest is not None else None
    return {"has_sig_block": True, "ids": ids, "chunk_sha256": computed.hex(), "v2_digest_match": digest_ok}


def merge_split_apks(apk_blobs: List[bytes], align: int = 4) -> bytes:
    """Merge base + split ``config.*.apk`` archives into one zipaligned universal APK."""
    merged: Dict[str, Tuple[zipfile.ZipInfo, bytes]] = {}
    for blob in apk_blobs:
        with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
            for zi in zf.infolist():
                if zi.filename not in merged:
                    merged[zi.filename] = (zi, zf.read(zi.filename))
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zout:
        for fn in sorted(merged):
            zi, payload = merged[fn]
            nzi = zipfile.ZipInfo(fn, date_time=(2024, 1, 1, 0, 0, 0))
            nzi.compress_type = zipfile.ZIP_STORED if fn.endswith((".arsc", ".so")) else zi.compress_type
            zout.writestr(nzi, payload)
    return zipalign_bytes(zbuf.getvalue(), align=align)
