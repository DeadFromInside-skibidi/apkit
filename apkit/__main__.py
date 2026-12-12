"""
apkit.__main__ — Command-Line Interface
=======================================
    apkit zipalign app-unaligned.apk -o app.apk
    apkit verify-align app.apk
    apkit manifest AndroidManifest.xml [--patch-debuggable 1 -o out.xml]
    apkit sig-inspect app.apk [--stamp-digest out.apk]
    apkit merge-apks base.apk split1.apk ... -o universal.apk
    apkit inspect app.apk [--json]
    apkit verify app.apk [--json]
    apkit gui
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import struct
import sys
import zipfile
from typing import Any, Dict, List

from . import __version__
from .apksig import (
    attach_digest_block,
    inspect_apk_sig_block,
    merge_split_apks,
)
from .axml import manifest_info, patch_axml_debuggable
from .inspector import inspect_target, verify_target
from .zipalign import list_zip_entries, verify_zipalign, zipalign_bytes


def _dump(obj: Any) -> str:
    def default(value: Any) -> Any:
        if isinstance(value, (bytes, bytearray)):
            return value.hex()
        return str(value)

    return json.dumps(obj, indent=2, default=default)


def _read(path: str, what: str) -> bytes:
    if not os.path.isfile(path):
        raise FileNotFoundError(f"{what} not found: {path}")
    with open(path, "rb") as fh:
        return fh.read()


def _write(path: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent or ".", exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def _manifest_lines(info: Dict[str, Any]) -> List[str]:
    lines = [
        f"Package: {info.get('package') or '<none>'}",
        f"Version: {info.get('version_code')} ({info.get('version_name') or '<none>'})",
        f"SDK: min {info.get('min_sdk') or '<none>'}, target {info.get('target_sdk') or '<none>'}",
        f"Debuggable: {bool(info.get('debuggable'))}",
        f"Application: {info.get('application_name') or '<none>'} "
        f"label={info.get('application_label') or '<none>'}",
    ]
    for key, label in (
        ("permissions", "Permissions"),
        ("activities", "Activities"),
        ("services", "Services"),
        ("receivers", "Receivers"),
        ("providers", "Providers"),
    ):
        values = info.get(key) or []
        lines.append(f"{label} ({len(values)}): {', '.join(values) if values else '<none>'}")
    return lines


def _sig_lines(info: Dict[str, Any]) -> List[str]:
    lines = [
        f"Signature block: {'yes' if info.get('has_sig_block') else 'no'}"
        + (f" ({info.get('block_size'):,} B)" if info.get("has_sig_block") else ""),
        f"Chunked SHA-256: {info.get('chunk_sha256')}",
    ]
    if info.get("ids"):
        lines.append(f"Pair IDs: {', '.join(info['ids'])}")
    if info.get("v2_digest_match") is not None:
        lines.append(f"v2/v3 signed digest matches: {info['v2_digest_match']}")
    if info.get("apkit_digest_match") is not None:
        lines.append(f"APKit integrity digest matches: {info['apkit_digest_match']}")
    for signer in info.get("signers", []):
        if "error" in signer:
            lines.append(f"  {signer['scheme']} signer: unreadable ({signer['error']})")
            continue
        digests = ", ".join(d["algorithm_name"] for d in signer.get("digests", []))
        lines.append(
            f"  {signer['scheme']} signer: certs={signer.get('certificates')}, "
            f"public_key={signer.get('public_key_size')} B, digests=[{digests}]"
        )
    return lines


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="apkit", description="Zero-JVM Android zipalign, binary AXML, and APK Sig Block tool")
    p.add_argument("--version", action="version", version=f"apkit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pz = sub.add_parser("zipalign", help="align uncompressed APK entries (4 B) and .so libs (4096 B)")
    pz.add_argument("apk")
    pz.add_argument("-o", "--output", required=True)
    pz.add_argument("--align", type=int, default=4, help="alignment for stored entries (default 4)")
    pz.add_argument("--page-align-so", type=int, default=4096, help="alignment for stored .so files (default 4096)")
    pz.add_argument("--json", action="store_true")

    pva = sub.add_parser("verify-align", help="verify ZIP alignment offsets (exit 1 on failure)")
    pva.add_argument("apk")
    pva.add_argument("--align", type=int, default=4)
    pva.add_argument("--page-align-so", type=int, default=4096)
    pva.add_argument("--json", action="store_true")

    pm = sub.add_parser("manifest", help="inspect or patch binary AndroidManifest.xml (AXML)")
    pm.add_argument("axml")
    pm.add_argument("--patch-debuggable", choices=["0", "1"])
    pm.add_argument("-o", "--output")
    pm.add_argument("--json", action="store_true")

    psi = sub.add_parser("sig-inspect", help="inspect APK Sig Block 42, v2/v3 signers & chunked SHA-256")
    psi.add_argument("apk")
    psi.add_argument(
        "--stamp-digest",
        help="write an APKit integrity pair (0x61706B74) with the chunked digest; NOT a signature",
    )
    psi.add_argument("--json", action="store_true")

    pmg = sub.add_parser("merge-apks", help="merge split APKs into a zipaligned universal APK")
    pmg.add_argument("apks", nargs="+")
    pmg.add_argument("-o", "--output", required=True)
    pmg.add_argument("--align", type=int, default=4)
    pmg.add_argument("--keep-signatures", action="store_true", help="keep META-INF signature files")

    pin = sub.add_parser("inspect", help="inspect an APK/ZIP or binary AndroidManifest.xml")
    pin.add_argument("target")
    pin.add_argument("--json", action="store_true")

    pv = sub.add_parser("verify", help="verify APK alignment, ZIP integrity and signature digests")
    pv.add_argument("targets", nargs="+")
    pv.add_argument("--json", action="store_true")

    sub.add_parser("gui", help="launch the desktop Tkinter GUI multitool")

    args = p.parse_args(argv)
    try:
        if args.cmd == "zipalign":
            raw = _read(args.apk, "APK")
            aligned = zipalign_bytes(raw, align=args.align, page_align_so=args.page_align_so)
            _write(args.output, aligned)
            problems = verify_zipalign(aligned, align=args.align, page_align_so=args.page_align_so)
            if problems:
                raise ValueError(f"Aligned output still fails verification: {problems[0]}")
            if args.json:
                print(_dump({"path": args.output, "size": len(aligned),
                             "entries": len(list_zip_entries(aligned, args.align, args.page_align_so))}))
            else:
                print(f"Zipaligned -> {args.output} ({len(aligned):,} B, "
                      f"{len(list_zip_entries(aligned))} entries)")
        elif args.cmd == "verify-align":
            raw = _read(args.apk, "APK")
            problems = verify_zipalign(raw, align=args.align, page_align_so=args.page_align_so)
            if args.json:
                print(_dump({"ok": not problems, "problems": problems}))
            else:
                for problem in problems:
                    print(f"ERROR: {problem}", file=sys.stderr)
            if problems:
                sys.exit(1)
            if not args.json:
                print("Alignment OK")
        elif args.cmd == "manifest":
            raw = _read(args.axml, "AXML manifest")
            if args.patch_debuggable is not None:
                patched = patch_axml_debuggable(raw, args.patch_debuggable == "1")
                out = args.output or args.axml
                if not args.output:
                    backup = f"{args.axml}.bak"
                    shutil.copyfile(args.axml, backup)
                    print(f"Backup saved to {backup}", file=sys.stderr)
                _write(out, patched)
                if args.json:
                    print(_dump({"path": out, "debuggable": args.patch_debuggable == "1",
                                 "manifest": manifest_info(patched)}))
                else:
                    print(f"Patched debuggable={args.patch_debuggable} -> {out}")
            else:
                info = manifest_info(raw)
                if args.json:
                    print(_dump(info))
                else:
                    print("\n".join(_manifest_lines(info)))
        elif args.cmd == "sig-inspect":
            raw = _read(args.apk, "APK")
            if args.stamp_digest:
                stamped = attach_digest_block(raw)
                _write(args.stamp_digest, stamped)
                print(
                    "NOTE: wrote an APKit integrity pair (0x61706B74); this is NOT an APK signature",
                    file=sys.stderr,
                )
                info = inspect_apk_sig_block(stamped)
            else:
                info = inspect_apk_sig_block(raw)
            if args.json:
                print(_dump(info))
            else:
                print("\n".join(_sig_lines(info)))
        elif args.cmd == "merge-apks":
            blobs = [_read(a, "APK") for a in args.apks]
            stripped = False
            if not args.keep_signatures:
                for blob in blobs:
                    try:
                        with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
                            if any(
                                n.upper().startswith("META-INF/")
                                and n.upper().endswith((".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF"))
                                for n in zf.namelist()
                            ):
                                stripped = True
                                break
                    except zipfile.BadZipFile:
                        continue
            out_apk = merge_split_apks(blobs, align=args.align, strip_signatures=not args.keep_signatures)
            _write(args.output, out_apk)
            if stripped:
                print("NOTE: existing META-INF signatures were removed; re-sign the merged APK", file=sys.stderr)
            print(f"Merged {len(blobs)} APK(s) -> {args.output} ({len(out_apk):,} B, "
                  f"{len(list_zip_entries(out_apk, args.align))} entries)")
        elif args.cmd == "inspect":
            info = inspect_target(args.target)
            if args.json:
                print(_dump(info))
            else:
                print(f"{info['kind'].upper()} {info['path']} ({info['size']:,} B)")
                if info["kind"] == "apk":
                    print(f"Entries: {info['entry_count']}, aligned: {info['aligned']}")
                    for entry in info["entries"]:
                        mark = "OK " if entry["aligned"] else "BAD"
                        print(f"  [{mark}] {entry['method']:<8} {entry['size']:>10,} B  {entry['name']}")
                    print("\n".join(_sig_lines(info["signature"])))
                    if info.get("manifest"):
                        print("\n".join(_manifest_lines(info["manifest"])))
                else:
                    print("\n".join(_manifest_lines(info["manifest"])))
        elif args.cmd == "verify":
            results = [verify_target(t) for t in args.targets]
            failed = [r for r in results if r["kind"] == "apk" and not r["ok"]]
            if args.json:
                print(_dump({"ok": not failed, "results": results}))
            else:
                for info in results:
                    if info["kind"] != "apk":
                        print(f"{info['path']}: AXML parsed OK")
                        continue
                    if info["ok"]:
                        print(f"{info['path']}: OK ({info['entry_count']} entries, aligned)")
                    else:
                        print(f"{info['path']}: FAILED", file=sys.stderr)
                        for problem in info["problems"]:
                            print(f"  ERROR: {problem}", file=sys.stderr)
            if failed:
                sys.exit(1)
        elif args.cmd == "gui":
            from .gui import launch_gui

            launch_gui()
    except (OSError, ValueError, struct.error, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
