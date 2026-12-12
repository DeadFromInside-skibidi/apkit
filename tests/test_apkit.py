"""Offline tests for apkit (zipalign, binary AXML, APK Sig Block v2, split merge)."""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import struct
import tempfile
import unittest
import zipfile

from apkit.__main__ import main
from apkit.apksig import (
    APK_V2_ID,
    APK_V3_ID,
    attach_digest_block,
    compute_apk_chunk_sha256,
    insert_apk_signing_block,
    inspect_apk_sig_block,
    merge_split_apks,
)
from apkit.axml import (
    build_synthetic_axml,
    manifest_info,
    parse_axml,
    patch_axml_debuggable,
    read_string_pool,
)
from apkit.inspector import inspect_target, verify_target
from apkit.zipalign import (
    find_eocd,
    list_zip_entries,
    parse_zip,
    verify_zipalign,
    zipalign_bytes,
)


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _make_apk(entries, comment: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for nm, data, ct in entries:
            zi = zipfile.ZipInfo(nm, date_time=(2024, 1, 1, 0, 0, 0))
            zi.compress_type = ct
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
        if comment:
            zf.comment = comment
    return buf.getvalue()


def _lp(blob: bytes) -> bytes:
    return struct.pack("<I", len(blob)) + blob


def _v2_value(chunk_digest: bytes, sig_alg: int = 0x0103) -> bytes:
    digests = _lp(struct.pack("<I", sig_alg) + _lp(chunk_digest))
    certs = _lp(b"FAKE-CERTIFICATE")
    signed_data = _lp(digests) + _lp(certs) + _lp(b"")
    signatures = _lp(struct.pack("<I", sig_alg) + _lp(b"FAKE-SIGNATURE"))
    signer = _lp(signed_data) + _lp(signatures) + _lp(b"FAKE-PUBLIC-KEY")
    return _lp(signer)


def _v3_value(chunk_digest: bytes) -> bytes:
    digests = _lp(struct.pack("<I", 0x0103) + _lp(chunk_digest))
    certs = _lp(b"CERT")
    signed_data = _lp(digests) + _lp(certs) + struct.pack("<II", 24, 34) + _lp(b"")
    signatures = _lp(struct.pack("<I", 0x0103) + _lp(b"SIG"))
    signer = _lp(signed_data) + _lp(signatures) + _lp(b"PK")
    return _lp(signer)


def _utf8_pool(strings) -> bytes:
    data = bytearray()
    offs = []
    for s in strings:
        offs.append(len(data))
        b = s.encode("utf-8")
        data.append(len(s))
        data.append(len(b))
        data += b + b"\x00"
    while len(data) % 4:
        data.append(0)
    hdr = 28
    start = hdr + 4 * len(offs)
    return (
        struct.pack("<HHIIIIII", 1, hdr, start + len(data), len(strings), 0, 0x100, start, 0)
        + struct.pack(f"<{len(offs)}I", *offs)
        + bytes(data)
    )


class TestApkit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="apkit_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _sample_apk(self, comment: bytes = b"") -> bytes:
        return _make_apk(
            [
                ("AndroidManifest.xml", build_synthetic_axml("com.example.app", debuggable=False),
                 zipfile.ZIP_DEFLATED),
                ("resources.arsc", b"ARSC" * 40, zipfile.ZIP_STORED),
                ("lib/arm64-v8a/libapp.so", b"\x7fELF" + b"\x00" * 300, zipfile.ZIP_STORED),
                ("classes.dex", b"DEX\n" + b"\x11" * 200, zipfile.ZIP_DEFLATED),
            ],
            comment=comment,
        )

    # ---------------------------------------------------------- zipalign
    def test_zipalign_aligns_and_preserves_compressed_bytes(self):
        raw = self._sample_apk(comment=b"apk-comment")
        before, info_before = parse_zip(raw)
        manifest_before = next(e for e in before if e.name == "AndroidManifest.xml")

        aligned = zipalign_bytes(raw)
        self.assertEqual(verify_zipalign(aligned), [])
        after, info_after = parse_zip(aligned)
        manifest_after = next(e for e in after if e.name == "AndroidManifest.xml")
        self.assertEqual(manifest_after.data, manifest_before.data)  # never re-compressed
        self.assertEqual(manifest_after.crc, manifest_before.crc)
        self.assertEqual(manifest_after.usize, manifest_before.usize)
        self.assertEqual([e.name for e in after], [e.name for e in before])
        self.assertEqual(info_after["comment"], b"apk-comment")
        self.assertEqual(info_after["trailing_bytes"], 0)

        # Idempotent: the alignment extra field is rewritten, not accumulated.
        self.assertEqual(zipalign_bytes(aligned), aligned)

    def test_zipalign_reports_misaligned_input(self):
        raw = self._sample_apk()
        problems = verify_zipalign(raw)
        self.assertTrue(problems, "stored entries from zipfile are usually unaligned")
        entries = list_zip_entries(raw)
        self.assertTrue(all("name" in e for e in entries))
        self.assertTrue(any(not e["aligned"] for e in entries))

    def test_zipalign_rejects_encrypted_and_bad_zip(self):
        raw = bytearray(self._sample_apk())
        eocd = find_eocd(bytes(raw))
        cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
        flags = struct.unpack_from("<H", raw, cd_off + 8)[0]
        struct.pack_into("<H", raw, cd_off + 8, flags | 0x0001)
        with self.assertRaisesRegex(ValueError, "Encrypted"):
            zipalign_bytes(bytes(raw))
        with self.assertRaisesRegex(ValueError, "EOCD"):
            zipalign_bytes(b"PK\x03\x04" + b"\x00" * 40)

    # -------------------------------------------------------------- AXML
    def test_axml_parse_manifest_info_and_toggle(self):
        axml = build_synthetic_axml("com.example.demo", debuggable=False, version_code=7)
        parsed = parse_axml(axml)
        self.assertIn("manifest", [e["tag"] for e in parsed["elements"]])
        info = manifest_info(axml)
        self.assertEqual(info["package"], "com.example.demo")
        self.assertEqual(info["version_code"], 7)
        self.assertFalse(info["debuggable"])

        patched = patch_axml_debuggable(axml, True)
        self.assertTrue(manifest_info(patched)["debuggable"])
        self.assertFalse(manifest_info(patch_axml_debuggable(patched, False))["debuggable"])

    def test_axml_patch_by_resource_id(self):
        # Attribute name is not "debuggable", but its resource ID is android:debuggable.
        axml = build_synthetic_axml("com.example.id", debuggable=False, debuggable_attr_name="weirdFlag")
        self.assertFalse(manifest_info(axml)["debuggable"])
        patched = patch_axml_debuggable(axml, True)
        self.assertTrue(manifest_info(patched)["debuggable"])

    def test_axml_errors_and_utf8_pool(self):
        axml = build_synthetic_axml()
        with self.assertRaisesRegex(ValueError, "runs past|declares"):
            parse_axml(axml[:-40])
        with self.assertRaisesRegex(ValueError, "No existing 'debuggable'"):
            patch_axml_debuggable(
                build_synthetic_axml(debuggable_attr_name="other", with_debuggable_id=False), True
            )
        pool = _utf8_pool(["héllo", "plain"])
        self.assertEqual(read_string_pool(pool, 0), ["héllo", "plain"])

    # -------------------------------------------------------------- APK sig
    def test_apkit_digest_pair_and_tamper_detection(self):
        apk = zipalign_bytes(_make_apk([("resources.arsc", b"DATA" * 10, zipfile.ZIP_STORED)]))
        stamped = attach_digest_block(apk)
        info = inspect_apk_sig_block(stamped)
        self.assertTrue(info["has_sig_block"])
        self.assertIsNone(info["v2_digest_match"])
        self.assertTrue(info["apkit_digest_match"])
        self.assertEqual(info["ids"], ["0x61706B74"])

        tampered = bytearray(stamped)
        tampered[40] ^= 0xFF
        tinfo = inspect_apk_sig_block(bytes(tampered))
        self.assertFalse(tinfo["apkit_digest_match"])

    def test_real_v2_and_v3_signer_structure_parsing(self):
        apk = zipalign_bytes(_make_apk([("classes.dex", b"DEX" * 100, zipfile.ZIP_DEFLATED)]))
        digest = compute_apk_chunk_sha256(apk)

        v2 = insert_apk_signing_block(apk, [(APK_V2_ID, _v2_value(digest))])
        info = inspect_apk_sig_block(v2)
        self.assertEqual(info["schemes"], ["v2"])
        self.assertTrue(info["v2_digest_match"])
        self.assertEqual(info["signers"][0]["certificates"], 1)
        self.assertEqual(info["signers"][0]["digests"][0]["algorithm_name"], "RSASSA-PKCS1-v1_5-SHA256")

        v3 = insert_apk_signing_block(apk, [(APK_V3_ID, _v3_value(digest))])
        v3info = inspect_apk_sig_block(v3)
        self.assertEqual(v3info["schemes"], ["v3"])
        self.assertTrue(v3info["v2_digest_match"])
        self.assertEqual(v3info["signers"][0]["min_sdk"], 24)
        self.assertEqual(v3info["signers"][0]["max_sdk"], 34)

        tampered = bytearray(v2)
        tampered[40] ^= 0xFF
        self.assertFalse(inspect_apk_sig_block(bytes(tampered))["v2_digest_match"])

        # Malformed signer structures must be reported, not crash inspection.
        broken = insert_apk_signing_block(apk, [(APK_V2_ID, b"\xff\xff\xff\x7f")])
        binfo = inspect_apk_sig_block(broken)
        self.assertIn("error", binfo["signers"][0])

    # -------------------------------------------------------------- merge
    def test_merge_split_apks(self):
        base = zipalign_bytes(_make_apk([
            ("AndroidManifest.xml", build_synthetic_axml("com.example.app"), zipfile.ZIP_DEFLATED),
            ("resources.arsc", b"ARSC" * 20, zipfile.ZIP_STORED),
            ("META-INF/CERT.SF", b"stale signature", zipfile.ZIP_STORED),
        ]))
        split = _make_apk([("lib/arm64-v8a/libextra.so", b"\x7fELF" + b"\x00" * 64, zipfile.ZIP_STORED)])
        merged = merge_split_apks([base, split])
        self.assertEqual(verify_zipalign(merged), [])
        with zipfile.ZipFile(io.BytesIO(merged)) as zf:
            names = zf.namelist()
        self.assertIn("lib/arm64-v8a/libextra.so", names)
        self.assertNotIn("META-INF/CERT.SF", names)

        conflict = _make_apk([("resources.arsc", b"OTHER" * 20, zipfile.ZIP_STORED)])
        with self.assertRaisesRegex(ValueError, "resources.arsc"):
            merge_split_apks([base, conflict])

    # ---------------------------------------------------------- inspector
    def test_inspect_and_verify_target(self):
        apk = zipalign_bytes(self._sample_apk())
        path = os.path.join(self.tmp, "app.apk")
        with open(path, "wb") as fh:
            fh.write(apk)
        info = inspect_target(path)
        self.assertEqual(info["kind"], "apk")
        self.assertEqual(info["entry_count"], 4)
        self.assertTrue(info["aligned"])
        self.assertEqual(info["manifest"]["package"], "com.example.app")
        self.assertTrue(verify_target(path)["ok"])

        axml_path = os.path.join(self.tmp, "AndroidManifest.xml")
        with open(axml_path, "wb") as fh:
            fh.write(build_synthetic_axml("com.example.axml"))
        axml_info = inspect_target(axml_path)
        self.assertEqual(axml_info["kind"], "axml")
        self.assertEqual(axml_info["manifest"]["package"], "com.example.axml")

    # ---------------------------------------------------------------- CLI
    def test_cli_zipalign_manifest_inspect_verify(self):
        raw = self._sample_apk()
        raw_p = os.path.join(self.tmp, "raw.apk")
        aligned_p = os.path.join(self.tmp, "aligned.apk")
        with open(raw_p, "wb") as fh:
            fh.write(raw)
        with contextlib.redirect_stdout(io.StringIO()):
            main(["zipalign", raw_p, "-o", aligned_p])
            main(["verify-align", aligned_p])
            main(["inspect", aligned_p, "--json"])
            main(["verify", aligned_p])
        self.assertEqual(verify_zipalign(_read(aligned_p)), [])

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            main(["verify", raw_p])
        self.assertEqual(ctx.exception.code, 1)

        axml_p = os.path.join(self.tmp, "AndroidManifest.xml")
        with open(axml_p, "wb") as fh:
            fh.write(build_synthetic_axml("com.example.cli"))
        with contextlib.redirect_stdout(io.StringIO()):
            main(["manifest", axml_p, "--patch-debuggable", "1"])
        self.assertTrue(os.path.isfile(axml_p + ".bak"))
        self.assertTrue(manifest_info(_read(axml_p))["debuggable"])

    def test_cli_sig_stamp_and_merge(self):
        base_p = os.path.join(self.tmp, "base.apk")
        with open(base_p, "wb") as fh:
            fh.write(zipalign_bytes(_make_apk([("resources.arsc", b"ARSC" * 10, zipfile.ZIP_STORED)])))
        stamp_p = os.path.join(self.tmp, "stamped.apk")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            main(["sig-inspect", base_p, "--stamp-digest", stamp_p, "--json"])
        self.assertIn("NOT an APK signature", err.getvalue())
        self.assertTrue(inspect_apk_sig_block(_read(stamp_p))["apkit_digest_match"])

        split_p = os.path.join(self.tmp, "split.apk")
        with open(split_p, "wb") as fh:
            fh.write(_make_apk([("lib/arm64-v8a/libx.so", b"\x7fELF" + b"\x00" * 32, zipfile.ZIP_STORED)]))
        merged_p = os.path.join(self.tmp, "merged.apk")
        with contextlib.redirect_stdout(io.StringIO()):
            main(["merge-apks", base_p, split_p, "-o", merged_p])
        self.assertEqual(verify_zipalign(_read(merged_p)), [])


if __name__ == "__main__":
    unittest.main()
