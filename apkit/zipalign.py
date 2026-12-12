"""
apkit.zipalign — Pure-Python Android zipalign Aligner & Page-Offset Verifier
============================================================================
Rewrites ZIP Local File Header padding so every uncompressed (``STORED``)
entry starts at a 4-byte boundary (and native ``.so`` libraries optionally align
at 4096 bytes for Android 11+ / ``extractNativeLibs=false`` mmap support).

Compressed streams are copied byte-for-byte (never re-compressed), every ZIP
metadata field is preserved, and alignment padding uses the Android ``0xD935``
extra field so strict ZIP readers stay happy.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Tuple

LFH_SIG = 0x04034B50
CDH_SIG = 0x02014B50
EOCD_SIG = 0x06054B50
APK_SIG_MAGIC = b"APK Sig Block 42"

STORED = 0
DEFLATED = 8

ALIGN_EXTRA_ID = 0xD935  # Android "zipalign" alignment extra field
MAX_COMMENT = 65535


@dataclass
class ZipEntry:
    name: str
    flags: int
    method: int
    crc: int
    csize: int
    usize: int
    date_time: Tuple[int, int, int, int, int, int]
    extract_version: int
    create_version: int
    create_system: int
    internal_attr: int
    external_attr: int
    extra: bytes = b""          # Central Directory extra field
    comment: bytes = b""
    lfh_extra: bytes = b""      # Local File Header extra field
    data: bytes = b""           # raw compressed payload
    lfh_offset: int = 0
    data_offset: int = 0
    index: int = 0


def _u16(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 2 > len(data):
        raise ValueError(f"{what} runs past end of file")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 4 > len(data):
        raise ValueError(f"{what} runs past end of file")
    return struct.unpack_from("<I", data, off)[0]


def find_eocd(data: bytes) -> int:
    """Locate the ZIP End Of Central Directory record (validating its comment length)."""
    if len(data) < 22:
        raise ValueError("Invalid ZIP/APK: file is shorter than an EOCD record")
    lowest = max(0, len(data) - (MAX_COMMENT + 22))
    pos = len(data) - 22
    while pos >= lowest:
        idx = data.rfind(b"PK\x05\x06", lowest, pos + 4)
        if idx == -1:
            break
        if idx + 22 <= len(data):
            clen = struct.unpack_from("<H", data, idx + 20)[0]
            if idx + 22 + clen <= len(data):
                return idx
        pos = idx
    raise ValueError("Invalid ZIP/APK: missing EOCD record")


def _dos_datetime(dos_time: int, dos_date: int) -> Tuple[int, int, int, int, int, int]:
    return (
        ((dos_date >> 9) & 0x7F) + 1980,
        (dos_date >> 5) & 0x0F,
        dos_date & 0x1F,
        (dos_time >> 11) & 0x1F,
        (dos_time >> 5) & 0x3F,
        (dos_time & 0x1F) * 2,
    )


def _dos_fields(dt: Tuple[int, int, int, int, int, int]) -> Tuple[int, int]:
    year = min(max(dt[0], 1980), 2107)
    dos_date = ((year - 1980) << 9) | (min(max(dt[1], 1), 12) << 5) | min(max(dt[2], 1), 31)
    dos_time = (min(max(dt[3], 0), 23) << 11) | (min(max(dt[4], 0), 59) << 5) | (min(max(dt[5], 0), 59) // 2)
    return dos_time, dos_date


def _strip_alignment_extra(extra: bytes) -> bytes:
    """Remove any previous ``0xD935`` alignment field from an extra block."""
    out = bytearray()
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        end = pos + 4 + size
        if end > len(extra):
            raise ValueError("Corrupt ZIP extra field (length runs past the block)")
        if tag != ALIGN_EXTRA_ID:
            out.extend(extra[pos:end])
        pos = end
    if pos != len(extra):
        raise ValueError("Corrupt ZIP extra field (trailing bytes)")
    return bytes(out)


def parse_zip(apk_bytes: bytes) -> Tuple[List[ZipEntry], Dict[str, object]]:
    """Parse ZIP/APK structure (Central Directory + raw entry payloads) without decompressing."""
    eocd_off = find_eocd(apk_bytes)
    (_sig, disk, cd_disk, _ent_disk, ent_total, cd_size, cd_off, clen) = struct.unpack_from(
        "<IHHHHIIH", apk_bytes, eocd_off
    )
    if disk != 0 or cd_disk != 0:
        raise ValueError("Multi-disk ZIP archives are not supported")
    if ent_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        raise ValueError("ZIP64 archives are not supported (APK tooling expects classic ZIP)")
    comment = apk_bytes[eocd_off + 22: eocd_off + 22 + clen]
    if cd_off + cd_size > eocd_off:
        raise ValueError("Central Directory runs past the EOCD record")

    entries: List[ZipEntry] = []
    pos = cd_off
    for idx in range(ent_total):
        if pos + 46 > eocd_off:
            raise ValueError(f"Central Directory entry {idx} is truncated")
        fields = struct.unpack_from("<IHHHHHHIIIHHHHHII", apk_bytes, pos)
        (sig, made, extract_version, flags, method, dos_time, dos_date, crc,
         csize, usize, fnlen, exlen, cmlen, _disk, iattr, eattr, lfh_off) = fields
        if sig != CDH_SIG:
            raise ValueError(f"Central Directory entry {idx} has a bad signature")
        if pos + 46 + fnlen + exlen + cmlen > eocd_off:
            raise ValueError(f"Central Directory entry {idx} runs past the directory")
        name_b = apk_bytes[pos + 46: pos + 46 + fnlen]
        extra = apk_bytes[pos + 46 + fnlen: pos + 46 + fnlen + exlen]
        ecomment = apk_bytes[pos + 46 + fnlen + exlen: pos + 46 + fnlen + exlen + cmlen]
        name = name_b.decode("utf-8", "replace")
        pos += 46 + fnlen + exlen + cmlen

        if lfh_off + 30 > len(apk_bytes):
            raise ValueError(f"Local File Header for {name!r} is outside the file")
        lfh = struct.unpack_from("<IHHHHHIIIHH", apk_bytes, lfh_off)
        if lfh[0] != LFH_SIG:
            raise ValueError(f"Local File Header signature mismatch for {name!r}")
        lfn, lex = lfh[9], lfh[10]
        data_off = lfh_off + 30 + lfn + lex
        if data_off + csize > len(apk_bytes):
            raise ValueError(f"Compressed data for {name!r} runs past end of file")
        lfh_extra = apk_bytes[lfh_off + 30 + lfn: data_off]
        if method not in (STORED, DEFLATED):
            raise ValueError(f"Unsupported compression method {method} for {name!r}")
        if flags & 0x0001:
            raise ValueError(f"Encrypted entry {name!r} is not supported")

        entries.append(
            ZipEntry(
                name=name,
                flags=flags,
                method=method,
                crc=crc,
                csize=csize,
                usize=usize,
                date_time=_dos_datetime(dos_time, dos_date),
                extract_version=extract_version,
                create_version=made & 0xFF,
                create_system=made >> 8,
                internal_attr=iattr,
                external_attr=eattr,
                extra=extra,
                comment=ecomment,
                lfh_extra=lfh_extra,
                data=apk_bytes[data_off: data_off + csize],
                lfh_offset=lfh_off,
                data_offset=data_off,
                index=idx,
            )
        )

    had_sig_block = cd_off >= 16 and apk_bytes[cd_off - 16: cd_off] == APK_SIG_MAGIC
    return entries, {
        "comment": comment,
        "cd_offset": cd_off,
        "cd_size": cd_size,
        "eocd_offset": eocd_off,
        "had_sig_block": had_sig_block,
        "trailing_bytes": len(apk_bytes) - (eocd_off + 22 + clen),
    }


def _required_align(entry: ZipEntry, align: int, page_align_so: int) -> int:
    if entry.method != STORED:
        return 1
    return page_align_so if (page_align_so and entry.name.endswith(".so")) else align


def zipalign_bytes(apk_bytes: bytes, align: int = 4, page_align_so: int = 4096) -> bytes:
    """Align ``ZIP_STORED`` payloads to *align* (``.so`` to *page_align_so*) without re-compressing."""
    if align < 1 or (align & (align - 1)):
        raise ValueError(f"align must be a power of two >= 1, got {align}")
    if page_align_so < 1 or (page_align_so & (page_align_so - 1)):
        raise ValueError(f"page_align_so must be a power of two >= 1, got {page_align_so}")
    entries, info = parse_zip(apk_bytes)

    out = bytearray()
    cd_records: List[bytes] = []
    new_offsets: List[int] = []
    for entry in entries:
        name_b = entry.name.encode("utf-8")
        if len(name_b) > 0xFFFF:
            raise ValueError(f"Entry name is too long for ZIP: {entry.name!r}")
        base_extra = _strip_alignment_extra(entry.lfh_extra)
        lfh_extra = base_extra
        req = _required_align(entry, align, page_align_so)
        if req > 1:
            base = len(out) + 30 + len(name_b) + len(base_extra)
            pad = (-base) % req
            if pad and pad < 4:
                pad += req
            if pad:
                if pad - 4 > 0xFFFF:
                    raise ValueError(f"Alignment padding for {entry.name!r} is too large")
                lfh_extra = base_extra + struct.pack("<HH", ALIGN_EXTRA_ID, pad - 4) + b"\x00" * (pad - 4)
        if len(lfh_extra) > 0xFFFF:
            raise ValueError(f"Extra field for {entry.name!r} is too large")

        lfh_off = len(out)
        dos_time, dos_date = _dos_fields(entry.date_time)
        flags = entry.flags & ~0x0008  # sizes are written inline, so no data descriptor
        out.extend(
            struct.pack(
                "<IHHHHHIIIHH",
                LFH_SIG, entry.extract_version, flags, entry.method, dos_time, dos_date,
                entry.crc, entry.csize, entry.usize, len(name_b), len(lfh_extra),
            )
        )
        out.extend(name_b)
        out.extend(lfh_extra)
        data_off = len(out)
        out.extend(entry.data)
        if req > 1 and data_off % req:
            raise ValueError(f"Internal alignment error for {entry.name!r}")
        new_offsets.append(lfh_off)

        cd_records.append(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                CDH_SIG, (entry.create_system << 8) | (entry.create_version & 0xFF),
                entry.extract_version, flags, entry.method, dos_time, dos_date,
                entry.crc, entry.csize, entry.usize, len(name_b), len(entry.extra), len(entry.comment),
                0, entry.internal_attr, entry.external_attr, lfh_off,
            )
            + name_b + entry.extra + entry.comment
        )

    cd_off = len(out)
    cd_bytes = b"".join(cd_records)
    out.extend(cd_bytes)
    comment = info["comment"] or b""
    out.extend(
        struct.pack(
            "<IHHHHIIH",
            EOCD_SIG, 0, 0, len(cd_records), len(cd_records), len(cd_bytes), cd_off, len(comment),
        )
    )
    out.extend(comment)
    return bytes(out)


def verify_zipalign(apk_bytes: bytes, align: int = 4, page_align_so: int = 4096) -> List[str]:
    """Return a list of alignment/integrity problems for ``ZIP_STORED`` entries (empty = OK)."""
    entries, _info = parse_zip(apk_bytes)
    problems: List[str] = []
    for entry in entries:
        req = _required_align(entry, align, page_align_so)
        if req > 1 and entry.data_offset % req:
            problems.append(f"{entry.name}: offset {entry.data_offset} not aligned to {req}")
    return problems


def list_zip_entries(apk_bytes: bytes, align: int = 4, page_align_so: int = 4096) -> List[Dict[str, object]]:
    """Return per-entry metadata (name, method, sizes, offsets, alignment) for inspection."""
    entries, _info = parse_zip(apk_bytes)
    out: List[Dict[str, object]] = []
    for entry in entries:
        req = _required_align(entry, align, page_align_so)
        out.append(
            {
                "name": entry.name,
                "method": "stored" if entry.method == STORED else "deflated",
                "size": entry.usize,
                "compressed_size": entry.csize,
                "data_offset": entry.data_offset,
                "align": req,
                "aligned": (req <= 1) or entry.data_offset % req == 0,
            }
        )
    return out
