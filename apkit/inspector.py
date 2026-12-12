"""
apkit.inspector — Unified APK / AXML Inspector
==============================================
Shared between ``apkit inspect`` / ``apkit verify`` and ``apkit gui``.
"""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Any, Dict, List, Optional

from .apksig import inspect_apk_sig_block
from .axml import manifest_info, parse_axml
from .zipalign import list_zip_entries, parse_zip, verify_zipalign


def _read_manifest(raw: bytes) -> Optional[Dict[str, Any]]:
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                return None
            data = zf.read("AndroidManifest.xml")
    except (zipfile.BadZipFile, KeyError):
        return None
    try:
        return manifest_info(data)
    except ValueError:
        return {"error": "AndroidManifest.xml is not valid binary AXML"}


def inspect_target(path: str) -> Dict[str, Any]:
    """Inspect and verify an APK/ZIP (alignment, signature block, manifest) or a raw AXML manifest."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if len(raw) >= 4 and raw[:4] == b"PK\x03\x04":
        entries = list_zip_entries(raw)
        problems = verify_zipalign(raw)
        sig = inspect_apk_sig_block(raw)
        _entries, info = parse_zip(raw)
        manifest = _read_manifest(raw)
        return {
            "kind": "apk",
            "path": path,
            "size": len(raw),
            "entry_count": len(entries),
            "entries": entries,
            "alignment_problems": problems,
            "aligned": not problems,
            "has_sig_block": sig["has_sig_block"],
            "signature": sig,
            "had_sig_block_before_parse": info["had_sig_block"],
            "trailing_bytes": info["trailing_bytes"],
            "manifest": manifest,
        }
    if len(raw) >= 8 and struct.unpack_from("<H", raw, 0)[0] == 0x0003:
        parsed = parse_axml(raw)
        return {
            "kind": "axml",
            "path": path,
            "size": len(raw),
            "manifest": manifest_info(raw),
            "strings": len(parsed["strings"]),
            "elements": len(parsed["elements"]),
            "namespaces": parsed["namespaces"],
        }
    raise ValueError(f"Unsupported file type: {path} (expected .apk/.zip or binary AndroidManifest.xml)")


def verify_target(path: str) -> Dict[str, Any]:
    """Verify an APK: alignment, ZIP integrity and (when present) signature digest match."""
    info = inspect_target(path)
    if info["kind"] != "apk":
        return info
    problems: List[str] = list(info["alignment_problems"])
    sig = info["signature"]
    if sig.get("v2_digest_match") is False:
        problems.append("APK v2/v3 content digest does not match the signed digest (APK was modified)")
    if sig.get("apkit_digest_match") is False:
        problems.append("APK APKit integrity digest does not match (APK was modified)")
    info["problems"] = problems
    info["ok"] = not problems
    return info
