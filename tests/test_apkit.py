"""Offline tests for apkit (zipalign, binary AXML, APK Sig Block v2, split merge)."""

from __future__ import annotations

import io
import unittest
import zipfile

from apkit.apksig import attach_digest_block, inspect_apk_sig_block, merge_split_apks
from apkit.axml import build_synthetic_axml, parse_axml, patch_axml_debuggable
from apkit.zipalign import verify_zipalign, zipalign_bytes


def _make_apk(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for nm, data, ct in entries:
            zi = zipfile.ZipInfo(nm)
            zi.compress_type = ct
            zf.writestr(zi, data)
    return buf.getvalue()


class TestApkit(unittest.TestCase):
    def test_zipalign_and_merge_split_apks(self):
        unaligned = _make_apk([
            ("AndroidManifest.xml", b"axml", zipfile.ZIP_DEFLATED),
            ("resources.arsc", b"ARSC" * 20, zipfile.ZIP_STORED),
            ("lib/arm64-v8a/libapp.so", b"\x7fELF" + b"\x00" * 60, zipfile.ZIP_STORED),
        ])
        aligned = zipalign_bytes(unaligned)
        self.assertEqual(verify_zipalign(aligned), [])

        split_arm = _make_apk([("lib/arm64-v8a/libextra.so", b"\x7fELF" + b"\x00" * 32, zipfile.ZIP_STORED)])
        merged = merge_split_apks([aligned, split_arm])
        self.assertEqual(verify_zipalign(merged), [])
        with zipfile.ZipFile(io.BytesIO(merged), "r") as zf:
            self.assertIn("lib/arm64-v8a/libextra.so", zf.namelist())

    def test_axml_parse_and_toggle_debuggable(self):
        axml = build_synthetic_axml("com.example.demo", debuggable=False)
        p1 = parse_axml(axml)
        app_el = next(e for e in p1["elements"] if e["tag"] == "application")
        self.assertFalse(app_el["attrs"]["debuggable"])

        axml2 = patch_axml_debuggable(axml, True)
        p2 = parse_axml(axml2)
        app_el2 = next(e for e in p2["elements"] if e["tag"] == "application")
        self.assertTrue(app_el2["attrs"]["debuggable"])

    def test_apk_sig_block_v2_chunk_digest_and_tamper_detection(self):
        apk = zipalign_bytes(_make_apk([("resources.arsc", b"DATA" * 10, zipfile.ZIP_STORED)]))
        stamped = attach_digest_block(apk)
        info = inspect_apk_sig_block(stamped)
        self.assertTrue(info["has_sig_block"])
        self.assertTrue(info["v2_digest_match"])

        # Corrupt a byte inside the APK payload; digest must fail match
        tampered = bytearray(stamped)
        tampered[40] ^= 0xFF
        tinfo = inspect_apk_sig_block(bytes(tampered))
        self.assertFalse(tinfo["v2_digest_match"])


if __name__ == "__main__":
    unittest.main()
