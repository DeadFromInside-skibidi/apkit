"""
apkit.axml — Pure-Python Android Binary XML (AXML) Parser & Debuggable Patcher
==============================================================================
Reads ``AndroidManifest.xml`` binary chunks (``RES_XML_TYPE``, UTF-8/UTF-16
``ResStringPool``, Resource ID map, and element/attribute trees) and toggles
boolean attributes like ``android:debuggable`` cleanly.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT = 0x0102
RES_XML_RESOURCE_MAP = 0x0180

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


def _read_str_pool(data: bytes, offset: int) -> List[str]:
    ctype, hsz, csz, str_cnt, _sty_cnt, flags, str_start, _sty_start = struct.unpack_from("<HHIIIIII", data, offset)
    if ctype != RES_STRING_POOL_TYPE:
        raise ValueError("Expected RES_STRING_POOL_TYPE")
    is_utf8 = bool(flags & (1 << 8))
    offs = [struct.unpack_from("<I", data, offset + hsz + i * 4)[0] for i in range(str_cnt)]
    base = offset + str_start
    out: List[str] = []
    for o in offs:
        p = base + o
        if is_utf8:
            # u16len (1 or 2 bytes), u8len (1 or 2 bytes)
            p += 2 if (data[p] & 0x80) else 1
            blen = ((data[p] & 0x7F) << 8 | data[p + 1]) if (data[p] & 0x80) else data[p]
            p += 2 if (data[p] & 0x80) else 1
            out.append(data[p: p + blen].decode("utf-8", "replace"))
        else:
            clen = struct.unpack_from("<H", data, p)[0]
            p += 2
            if clen & 0x8000:
                clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            out.append(data[p: p + clen * 2].decode("utf-16le", "replace"))
    return out


def parse_axml(data: bytes) -> Dict[str, object]:
    """Parse an Android binary XML ``AndroidManifest.xml`` chunk stream."""
    if len(data) < 8:
        raise ValueError("Truncated AXML file")
    rtype, _hsz, tot_sz = struct.unpack_from("<HHI", data, 0)
    if rtype != RES_XML_TYPE:
        raise ValueError(f"Not an Android binary XML (type=0x{rtype:04X})")
    pos = 8
    strings: List[str] = []
    res_ids: List[int] = []
    elements: List[Dict[str, object]] = []
    while pos + 8 <= min(len(data), tot_sz):
        ctype, chsz, csz = struct.unpack_from("<HHI", data, pos)
        if csz < 8:
            break
        if ctype == RES_STRING_POOL_TYPE:
            strings = _read_str_pool(data, pos)
        elif ctype == RES_XML_RESOURCE_MAP:
            res_ids = list(struct.unpack_from(f"<{(csz - chsz) // 4}I", data, pos + chsz))
        elif ctype == RES_XML_START_ELEMENT:
            _ns, nm_idx, attr_start, attr_sz, attr_cnt = struct.unpack_from("<IIHHH", data, pos + chsz)
            tag = strings[nm_idx] if 0 <= nm_idx < len(strings) else f"@{nm_idx}"
            attrs: Dict[str, object] = {}
            abase = pos + chsz + attr_start
            for i in range(attr_cnt):
                ao = abase + i * attr_sz
                _ans, anm, _rval, _vsz, _zero, vtype, vdata = struct.unpack_from("<IIIHBBi", data, ao)
                aname = strings[anm] if 0 <= anm < len(strings) else f"@{anm}"
                if vtype == TYPE_STRING and 0 <= vdata < len(strings):
                    attrs[aname] = strings[vdata]
                elif vtype == TYPE_INT_BOOLEAN:
                    attrs[aname] = bool(vdata)
                else:
                    attrs[aname] = vdata
            elements.append({"tag": tag, "attrs": attrs})
        pos += csz
    return {"strings": strings, "res_ids": res_ids, "elements": elements}


def patch_axml_debuggable(data: bytes, debuggable: bool = True) -> bytes:
    """Toggle an existing ``debuggable`` boolean attribute inside AXML bytes."""
    parsed = parse_axml(data)
    strings: List[str] = parsed["strings"]  # type: ignore[assignment]
    buf = bytearray(data)
    _rt, _rh, tot_sz = struct.unpack_from("<HHI", buf, 0)
    pos = 8
    patched = False
    while pos + 8 <= min(len(buf), tot_sz):
        ctype, chsz, csz = struct.unpack_from("<HHI", buf, pos)
        if ctype == RES_XML_START_ELEMENT:
            _ns, nm_idx, attr_start, attr_sz, attr_cnt = struct.unpack_from("<IIHHH", buf, pos + chsz)
            tag = strings[nm_idx] if 0 <= nm_idx < len(strings) else ""
            if tag == "application":
                abase = pos + chsz + attr_start
                for i in range(attr_cnt):
                    ao = abase + i * attr_sz
                    _ans, anm, _rval, _vsz, _zero, vtype, _vdata = struct.unpack_from("<IIIHBBi", buf, ao)
                    if 0 <= anm < len(strings) and strings[anm] == "debuggable":
                        struct.pack_into("<i", buf, ao + 16, -1 if debuggable else 0)
                        patched = True
        pos += max(8, csz)
    if not patched:
        raise ValueError("No existing 'debuggable' attribute found on <application> to toggle in place")
    return bytes(buf)


def build_synthetic_axml(package: str = "com.example.app", debuggable: bool = False) -> bytes:
    """Create a valid minimal binary ``AndroidManifest.xml`` for offline tests."""
    strs = ["manifest", "package", package, "application", "debuggable"]
    # Encode string pool (UTF-16LE)
    offs = []
    pool_data = bytearray()
    for s in strs:
        offs.append(len(pool_data))
        b = s.encode("utf-16le")
        pool_data.extend(struct.pack("<H", len(s)) + b + b"\x00\x00")
    while len(pool_data) % 4:
        pool_data.append(0)
    hdr_sz = 28
    str_start = hdr_sz + len(offs) * 4
    sp_chunk = struct.pack("<HHIIIIII", RES_STRING_POOL_TYPE, hdr_sz, str_start + len(pool_data), len(strs), 0, 0, str_start, 0) + struct.pack(f"<{len(offs)}I", *offs) + bytes(pool_data)

    def start_el(tag_idx: int, attrs: List[Tuple[int, int, int, int]]) -> bytes:
        # header(8) + lineNumber(I) + comment(I) + ns(I=-1) + name(I) + attrStart(H=20) + attrSize(H=20) + attrCnt(H) + idIdx(H) + clsIdx(H) + styIdx(H)
        ext = struct.pack("<iiIIHHHHHH", 1, -1, 0xFFFFFFFF, tag_idx, 20, 20, len(attrs), 0, 0, 0)
        ab = bytearray()
        for anm, rval, vt, vd in attrs:
            ab.extend(struct.pack("<IIiHBBi", 0xFFFFFFFF, anm, rval, 8, 0, vt, vd))
        tot = 8 + len(ext) + len(ab)
        return struct.pack("<HHI", RES_XML_START_ELEMENT, 16, tot) + ext + bytes(ab)

    e1 = start_el(0, [(1, 2, TYPE_STRING, 2)])
    e2 = start_el(3, [(4, -1, TYPE_INT_BOOLEAN, -1 if debuggable else 0)])
    body = sp_chunk + e1 + e2
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body
