"""
apkit.axml — Pure-Python Android Binary XML (AXML) Parser & Debuggable Patcher
==============================================================================
Reads ``AndroidManifest.xml`` binary chunks (``RES_XML_TYPE``, UTF-8/UTF-16
``ResStringPool``, resource-ID map, namespaces and element/attribute trees),
summarises manifest metadata, and toggles boolean attributes such as
``android:debuggable`` by resource ID or name.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

ANDROID_DEBUGGABLE = 0x0101000F
ANDROID_LABEL = 0x01010001
ANDROID_VERSION_CODE = 0x0101021B
ANDROID_VERSION_NAME = 0x0101021C
ANDROID_MIN_SDK = 0x0101020C
ANDROID_TARGET_SDK = 0x01010270
ANDROID_NAME = 0x01010003

RES_MAP = {
    "debuggable": ANDROID_DEBUGGABLE,
    "label": ANDROID_LABEL,
    "versionCode": ANDROID_VERSION_CODE,
    "versionName": ANDROID_VERSION_NAME,
    "minSdkVersion": ANDROID_MIN_SDK,
    "targetSdkVersion": ANDROID_TARGET_SDK,
    "name": ANDROID_NAME,
}

_ATTR_SIZE = 20


def _need(data: bytes, off: int, size: int, what: str) -> None:
    if off < 0 or size < 0 or off + size > len(data):
        raise ValueError(f"{what} runs past end of file (offset={off}, size={size}, file={len(data)})")


def _chunk(data: bytes, pos: int, limit: int) -> Tuple[int, int, int]:
    _need(data, pos, 8, "AXML chunk header")
    ctype, hsz, csz = struct.unpack_from("<HHI", data, pos)
    if hsz < 8 or csz < hsz or csz < 8:
        raise ValueError(f"AXML chunk at 0x{pos:X} has invalid header/size {hsz}/{csz}")
    if pos + csz > limit:
        raise ValueError(f"AXML chunk at 0x{pos:X} (size {csz}) runs past the container")
    return ctype, hsz, csz


def read_string_pool(data: bytes, offset: int) -> List[str]:
    """Decode a ``ResStringPool`` chunk (UTF-8 or UTF-16LE) with bounds checks."""
    ctype, hsz, csz = _chunk(data, offset, len(data))
    if ctype != RES_STRING_POOL_TYPE:
        raise ValueError(f"Expected RES_STRING_POOL_TYPE at 0x{offset:X}, got 0x{ctype:04X}")
    if hsz < 28:
        raise ValueError(f"String pool header size {hsz} is too small")
    _need(data, offset, hsz, "String pool header")
    str_cnt, _sty_cnt, flags, str_start, _sty_start = struct.unpack_from("<IIIII", data, offset + 8)
    end = offset + csz
    is_utf8 = bool(flags & (1 << 8))
    base = offset + str_start
    if base > end:
        raise ValueError("String pool data starts past the chunk end")
    if str_cnt > (end - base) // 4 + 1:
        raise ValueError(f"String pool declares {str_cnt} strings but the chunk is too small")
    out: List[str] = []
    for i in range(str_cnt):
        _need(data, offset + hsz + i * 4, 4, "String pool offset table")
        o = struct.unpack_from("<I", data, offset + hsz + i * 4)[0]
        p = base + o
        if p >= end:
            raise ValueError(f"String {i} offset points past the string pool")
        if is_utf8:
            if p + 1 > end:
                raise ValueError(f"String {i} length is truncated")
            if data[p] & 0x80:
                if p + 2 > end:
                    raise ValueError(f"String {i} length is truncated")
                p += 2
            else:
                p += 1
            if p + 1 > end:
                raise ValueError(f"String {i} length is truncated")
            if data[p] & 0x80:
                if p + 2 > end:
                    raise ValueError(f"String {i} length is truncated")
                blen = ((data[p] & 0x7F) << 8) | data[p + 1]
                p += 2
            else:
                blen = data[p]
                p += 1
            if p + blen > end:
                raise ValueError(f"String {i} data runs past the string pool")
            out.append(data[p: p + blen].decode("utf-8", "replace"))
        else:
            if p + 2 > end:
                raise ValueError(f"String {i} length is truncated")
            clen = struct.unpack_from("<H", data, p)[0]
            p += 2
            if clen & 0x8000:
                if p + 2 > end:
                    raise ValueError(f"String {i} length is truncated")
                clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            if p + clen * 2 > end:
                raise ValueError(f"String {i} data runs past the string pool")
            out.append(data[p: p + clen * 2].decode("utf-16le", "replace"))
    return out


def _decode_value(vtype: int, vdata: int, strings: List[str]) -> Any:
    if vtype == TYPE_STRING:
        return strings[vdata] if 0 <= vdata < len(strings) else f"@0x{vdata:X}"
    if vtype == TYPE_INT_BOOLEAN:
        return bool(vdata)
    if vtype == TYPE_INT_HEX:
        return vdata
    if vtype == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<i", vdata))[0]
    if vtype in (TYPE_REFERENCE, TYPE_ATTRIBUTE):
        return f"@0x{vdata:08X}"
    if vtype in (TYPE_DIMENSION, TYPE_FRACTION):
        return vdata
    return vdata


def _type_name(vtype: int) -> str:
    return {
        TYPE_REFERENCE: "reference",
        TYPE_ATTRIBUTE: "attribute",
        TYPE_STRING: "string",
        TYPE_FLOAT: "float",
        TYPE_DIMENSION: "dimension",
        TYPE_FRACTION: "fraction",
        TYPE_INT_DEC: "int",
        TYPE_INT_HEX: "hex",
        TYPE_INT_BOOLEAN: "bool",
    }.get(vtype, f"0x{vtype:02X}")


def parse_axml(data: bytes) -> Dict[str, object]:
    """Parse an Android binary XML chunk stream into strings, resource map and elements."""
    _need(data, 0, 8, "AXML header")
    rtype, rhsz, tot_sz = struct.unpack_from("<HHI", data, 0)
    if rtype != RES_XML_TYPE:
        raise ValueError(f"Not an Android binary XML (type=0x{rtype:04X})")
    if rhsz != 8:
        raise ValueError(f"Unexpected AXML header size {rhsz}")
    if tot_sz < 8:
        raise ValueError(f"Invalid AXML total size {tot_sz}")
    if tot_sz > len(data):
        raise ValueError(f"AXML declares {tot_sz} B but the file has only {len(data)} B")
    limit = tot_sz

    strings: List[str] = []
    res_ids: List[int] = []
    elements: List[Dict[str, object]] = []
    namespaces: List[Dict[str, str]] = []
    pos = 8
    while pos + 8 <= limit:
        ctype, chsz, csz = _chunk(data, pos, limit)
        if ctype == RES_STRING_POOL_TYPE:
            strings = read_string_pool(data, pos)
        elif ctype == RES_XML_RESOURCE_MAP:
            count = (csz - chsz) // 4
            if count < 0:
                raise ValueError("Corrupt RES_XML_RESOURCE_MAP chunk")
            res_ids = list(struct.unpack_from(f"<{count}I", data, pos + chsz))
        elif ctype in (RES_XML_START_NAMESPACE, RES_XML_END_NAMESPACE):
            _need(data, pos + chsz, 8, "AXML namespace chunk")
            prefix_i, uri_i = struct.unpack_from("<II", data, pos + chsz)
            if ctype == RES_XML_START_NAMESPACE:
                namespaces.append(
                    {
                        "prefix": strings[prefix_i] if 0 <= prefix_i < len(strings) else f"@{prefix_i}",
                        "uri": strings[uri_i] if 0 <= uri_i < len(strings) else f"@{uri_i}",
                    }
                )
        elif ctype == RES_XML_START_ELEMENT:
            _need(data, pos + chsz, 20, "AXML start-element header")
            _ns, nm_idx, attr_start, attr_sz, attr_cnt = struct.unpack_from("<IIHHH", data, pos + chsz)
            if attr_sz < _ATTR_SIZE:
                raise ValueError(f"AXML attribute size {attr_sz} is smaller than {_ATTR_SIZE}")
            tag = strings[nm_idx] if 0 <= nm_idx < len(strings) else f"@{nm_idx}"
            abase = pos + chsz + attr_start
            attrs: Dict[str, Any] = {}
            attr_types: Dict[str, str] = {}
            res_attrs: Dict[int, Any] = {}
            for i in range(attr_cnt):
                ao = abase + i * attr_sz
                _need(data, ao, _ATTR_SIZE, f"Attribute {i} of <{tag}>")
                _ans, anm, _raw, vsz, _zero, vtype, vdata = struct.unpack_from("<IIIHBBi", data, ao)
                if vsz < 8:
                    raise ValueError(f"Attribute {i} of <{tag}> has invalid value size {vsz}")
                aname = strings[anm] if 0 <= anm < len(strings) else f"@{anm}"
                value = _decode_value(vtype, vdata, strings)
                attrs[aname] = value
                attr_types[aname] = _type_name(vtype)
                if 0 <= anm < len(res_ids) and res_ids[anm]:
                    res_attrs[res_ids[anm]] = value
            elements.append(
                {"tag": tag, "attrs": attrs, "attr_types": attr_types, "res_attrs": res_attrs}
            )
        pos += csz
    if pos != limit:
        raise ValueError(f"AXML has {limit - pos} trailing byte(s) after the last chunk")
    return {
        "strings": strings,
        "res_ids": res_ids,
        "namespaces": namespaces,
        "elements": elements,
    }


def _attr_value(elem: Dict[str, object], res_id: int, name: str) -> Any:
    res_attrs = elem["res_attrs"]
    if res_id in res_attrs:  # type: ignore[operator]
        return res_attrs[res_id]  # type: ignore[index]
    return elem["attrs"].get(name)


def manifest_info(data: bytes) -> Dict[str, object]:
    """Summarise an ``AndroidManifest.xml``: package, versions, SDKs, permissions, components."""
    parsed = parse_axml(data)
    elements: List[Dict[str, object]] = parsed["elements"]  # type: ignore[assignment]
    info: Dict[str, Any] = {
        "package": None,
        "split": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "debuggable": False,
        "application_label": None,
        "application_name": None,
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "element_count": len(elements),
        "namespace_count": len(parsed["namespaces"]),  # type: ignore[arg-type]
    }
    for elem in elements:
        tag = elem["tag"]
        attrs: Dict[str, Any] = elem["attrs"]  # type: ignore[assignment]
        if tag == "manifest":
            info["package"] = _attr_value(elem, 0, "package")
            info["split"] = attrs.get("split")
            info["version_code"] = _attr_value(elem, ANDROID_VERSION_CODE, "versionCode")
            info["version_name"] = _attr_value(elem, ANDROID_VERSION_NAME, "versionName")
        elif tag == "uses-sdk":
            info["min_sdk"] = _attr_value(elem, ANDROID_MIN_SDK, "minSdkVersion")
            info["target_sdk"] = _attr_value(elem, ANDROID_TARGET_SDK, "targetSdkVersion")
        elif tag == "application":
            info["debuggable"] = bool(_attr_value(elem, ANDROID_DEBUGGABLE, "debuggable"))
            label = _attr_value(elem, ANDROID_LABEL, "label")
            info["application_label"] = label if isinstance(label, str) else None
            name = _attr_value(elem, ANDROID_NAME, "name")
            info["application_name"] = name if isinstance(name, str) else None
        elif tag == "uses-permission":
            perm = attrs.get("name")
            if isinstance(perm, str):
                info["permissions"].append(perm)
        elif tag in ("activity", "activity-alias"):
            nm = _attr_value(elem, ANDROID_NAME, "name")
            if isinstance(nm, str):
                info["activities"].append(nm)
        elif tag == "service":
            nm = _attr_value(elem, ANDROID_NAME, "name")
            if isinstance(nm, str):
                info["services"].append(nm)
        elif tag == "receiver":
            nm = _attr_value(elem, ANDROID_NAME, "name")
            if isinstance(nm, str):
                info["receivers"].append(nm)
        elif tag == "provider":
            nm = _attr_value(elem, ANDROID_NAME, "name")
            if isinstance(nm, str):
                info["providers"].append(nm)
    return info


def patch_axml_debuggable(data: bytes, debuggable: bool = True, tag: str = "application") -> bytes:
    """Set ``android:debuggable`` on an existing ``<application>`` attribute (name or resource ID)."""
    parsed = parse_axml(data)  # validates the whole chunk stream first
    strings: List[str] = parsed["strings"]  # type: ignore[assignment]
    res_ids: List[int] = parsed["res_ids"]  # type: ignore[assignment]
    buf = bytearray(data)
    tot_sz = struct.unpack_from("<I", buf, 4)[0]
    pos = 8
    patched = False
    while pos + 8 <= min(len(buf), tot_sz):
        ctype, chsz, csz = struct.unpack_from("<HHI", buf, pos)
        if csz < 8:
            break
        if ctype == RES_XML_START_ELEMENT:
            _ns, nm_idx, attr_start, attr_sz, attr_cnt = struct.unpack_from("<IIHHH", buf, pos + chsz)
            elem_tag = strings[nm_idx] if 0 <= nm_idx < len(strings) else ""
            if elem_tag == tag:
                abase = pos + chsz + attr_start
                for i in range(attr_cnt):
                    ao = abase + i * attr_sz
                    _ans, anm, _raw, vsz, _zero, _vtype, _vdata = struct.unpack_from(
                        "<IIIHBBi", buf, ao
                    )
                    is_debuggable = (
                        (0 <= anm < len(res_ids) and res_ids[anm] == ANDROID_DEBUGGABLE)
                        or (0 <= anm < len(strings) and strings[anm] == "debuggable")
                    )
                    if not is_debuggable:
                        continue
                    if vsz < 8 or ao + _ATTR_SIZE > len(buf):
                        raise ValueError(f"'debuggable' attribute on <{tag}> is truncated")
                    buf[ao + 15] = TYPE_INT_BOOLEAN
                    struct.pack_into("<i", buf, ao + 16, -1 if debuggable else 0)
                    patched = True
        pos += max(8, csz)
    if not patched:
        raise ValueError(
            f"No existing 'debuggable' attribute found on <{tag}>; "
            "APKit patches attributes in place and cannot add new ones (rebuild with aapt2 instead)"
        )
    return bytes(buf)


def build_synthetic_axml(
    package: str = "com.example.app",
    debuggable: bool = False,
    version_code: int = 1,
    debuggable_attr_name: str = "debuggable",
    with_debuggable_id: bool = True,
) -> bytes:
    """Create a valid minimal binary ``AndroidManifest.xml`` (with a resource-ID map) for tests."""
    strs = [debuggable_attr_name, "package", "versionCode", "manifest", "application", package]
    # Resource map covers the leading attribute-name strings, like aapt output.
    res_map = [ANDROID_DEBUGGABLE if with_debuggable_id else 0, 0, ANDROID_VERSION_CODE]

    offs: List[int] = []
    pool_data = bytearray()
    for s in strs:
        offs.append(len(pool_data))
        b = s.encode("utf-16le")
        pool_data.extend(struct.pack("<H", len(s)) + b + b"\x00\x00")
    while len(pool_data) % 4:
        pool_data.append(0)
    hdr_sz = 28
    str_start = hdr_sz + len(offs) * 4
    sp_chunk = (
        struct.pack(
            "<HHIIIIII",
            RES_STRING_POOL_TYPE, hdr_sz, str_start + len(pool_data), len(strs), 0, 0, str_start, 0,
        )
        + struct.pack(f"<{len(offs)}I", *offs)
        + bytes(pool_data)
    )
    map_chunk = struct.pack("<HHI", RES_XML_RESOURCE_MAP, 8, 8 + len(res_map) * 4) + struct.pack(
        f"<{len(res_map)}I", *res_map
    )

    def start_el(tag_idx: int, attrs: List[Tuple[int, int, int, int]]) -> bytes:
        ext = struct.pack("<iiIIHHHHHH", 1, -1, 0xFFFFFFFF, tag_idx, 20, 20, len(attrs), 0, 0, 0)
        ab = bytearray()
        for anm, rval, vt, vd in attrs:
            ab.extend(struct.pack("<IIiHBBi", 0xFFFFFFFF, anm, rval, 8, 0, vt, vd))
        tot = 8 + len(ext) + len(ab)
        return struct.pack("<HHI", RES_XML_START_ELEMENT, 16, tot) + ext + bytes(ab)

    e1 = start_el(3, [(1, 5, TYPE_STRING, 5), (2, -1, TYPE_INT_DEC, version_code)])
    e2 = start_el(4, [(0, -1, TYPE_INT_BOOLEAN, -1 if debuggable else 0)])
    body = sp_chunk + map_chunk + e1 + e2
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body
