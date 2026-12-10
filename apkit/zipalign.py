"""
apkit.zipalign — Pure-Python Android zipalign Aligner & Page-Offset Verifier
=============================================================================
Rewrites ZIP Local File Header padding so every uncompressed (``STORED``)
entry starts at a 4-byte boundary (and native ``.so`` libraries optionally align
at 4096 bytes for Android 11+ / ``extractNativeLibs=false`` mmap support).
"""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Dict, List, Tuple

LFH_SIG = 0x04034B50
CDH_SIG = 0x02014B50
EOCD_SIG = 0x06054B50


def find_eocd(data: bytes) -> int:
    start = max(0, len(data) - 65558)
    idx = data.rfind(b"PK\x05\x06", start)
    if idx == -1 or idx + 22 > len(data):
        raise ValueError("Invalid ZIP/APK: missing EOCD record")
    return idx


def zipalign_bytes(apk_bytes: bytes, align: int = 4, page_align_so: int = 4096) -> bytes:
    """Align all ``ZIP_STORED`` entries in *apk_bytes* to *align* (and ``.so`` to *page_align_so*)."""
    # Read entries & raw compressed/uncompressed bytes preserving compression method
    with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zin:
        infos = zin.infolist()
        # Preserve raw compressed bytes where possible via offset or re-pack cleanly via ZipFile + extra padding
        out_entries: List[Tuple[zipfile.ZipInfo, bytes]] = []
        for zi in infos:
            out_entries.append((zi, zin.read(zi.filename)))

    # Write Local File Headers sequentially calculating exact data offset padding in zi.extra
    buf = bytearray()
    cd_records: List[bytes] = []
    for zi, payload in out_entries:
        fn_b = zi.filename.encode("utf-8")
        # Reconstruct compressed bytes matching zi.compress_type
        if zi.compress_type == zipfile.ZIP_DEFLATED:
            import zlib

            co = zlib.compressobj(6, zlib.DEFLATED, -zlib.MAX_WBITS)
            comp = co.compress(payload) + co.flush()
            method = zipfile.ZIP_DEFLATED
            need_align = 1
        else:
            comp = payload
            method = zipfile.ZIP_STORED
            need_align = page_align_so if (page_align_so and zi.filename.endswith(".so")) else align

        crc = 0
        import zlib as _z

        crc = _z.crc32(payload) & 0xFFFFFFFF
        lfh_off = len(buf)
        base_data_off = lfh_off + 30 + len(fn_b)
        pad_len = (-base_data_off) % need_align if need_align > 1 else 0
        extra_b = b"\x00" * pad_len

        dt = zi.date_time
        dos_date = ((max(1980, dt[0]) - 1980) << 9) | (dt[1] << 5) | dt[2]
        dos_time = (dt[3] << 11) | (dt[4] << 5) | (dt[5] // 2)

        buf.extend(
            struct.pack(
                "<IHHHHHIIIHH",
                LFH_SIG, 20, 0, method, dos_time, dos_date, crc, len(comp), len(payload), len(fn_b), len(extra_b),
            )
        )
        buf.extend(fn_b)
        buf.extend(extra_b)
        buf.extend(comp)

        cd_records.append(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                CDH_SIG, 20, 20, 0, method, dos_time, dos_date, crc, len(comp), len(payload),
                len(fn_b), 0, 0, 0, 0, zi.external_attr, lfh_off,
            ) + fn_b
        )

    cd_off = len(buf)
    cd_bytes = b"".join(cd_records)
    buf.extend(cd_bytes)
    buf.extend(struct.pack("<IHHHHIIH", EOCD_SIG, 0, 0, len(cd_records), len(cd_records), len(cd_bytes), cd_off, 0))
    return bytes(buf)


def verify_zipalign(apk_bytes: bytes, align: int = 4, page_align_so: int = 4096) -> List[str]:
    """Return list of misaligned ``ZIP_STORED`` entry errors (empty = OK)."""
    eocd_off = find_eocd(apk_bytes)
    _sig, _d1, _d2, _ce, tot_ent, _cdsz, cd_off, _clen = struct.unpack_from("<IHHHHIIH", apk_bytes, eocd_off)
    problems: List[str] = []
    pos = cd_off
    for _ in range(tot_ent):
        sig, _vm, _vn, _fl, method, _tm, _dt, _crc, _csz, _usz, fnlen, exlen, cmlen, _ds, _ia, _ea, lfh_off = struct.unpack_from(
            "<IHHHHHHIIIHHHHHII", apk_bytes, pos
        )
        if sig != CDH_SIG:
            raise ValueError("Corrupt Central Directory entry")
        fname = apk_bytes[pos + 46: pos + 46 + fnlen].decode("utf-8", "replace")
        pos += 46 + fnlen + exlen + cmlen
        if method == zipfile.ZIP_STORED:
            lfn, lex = struct.unpack_from("<HH", apk_bytes, lfh_off + 26)
            data_off = lfh_off + 30 + lfn + lex
            req = page_align_so if (page_align_so and fname.endswith(".so")) else align
            if req > 1 and (data_off % req) != 0:
                problems.append(f"{fname}: offset {data_off} not aligned to {req}")
    return problems
