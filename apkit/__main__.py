"""
apkit.__main__ — Command-Line Interface
=======================================
    apkit zipalign app-unaligned.apk -o app.apk
    apkit verify-align app.apk
    apkit manifest AndroidManifest.xml [--patch-debuggable 1|0 -o out.xml]
    apkit sig-inspect app.apk
    apkit merge-apks base.apk split1.apk ... -o universal.apk
"""

from __future__ import annotations

import argparse
import sys
from typing import List

from . import __version__
from .apksig import attach_digest_block, inspect_apk_sig_block, merge_split_apks
from .axml import parse_axml, patch_axml_debuggable
from .zipalign import verify_zipalign, zipalign_bytes


def main(argv: List[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="apkit", description="Zero-JVM Android zipalign, binary AXML, and APK Sig Block tool")
    p.add_argument("--version", action="version", version=f"apkit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pz = sub.add_parser("zipalign", help="align uncompressed APK entries (4 B) and .so libs (4096 B)")
    pz.add_argument("apk")
    pz.add_argument("-o", "--output", required=True)

    pva = sub.add_parser("verify-align", help="verify ZIP alignment offsets (exit 1 on failure)")
    pva.add_argument("apk")

    pm = sub.add_parser("manifest", help="inspect or patch binary AndroidManifest.xml (AXML)")
    pm.add_argument("axml")
    pm.add_argument("--patch-debuggable", choices=["0", "1"])
    pm.add_argument("-o", "--output")

    psi = sub.add_parser("sig-inspect", help="inspect APK Sig Block 42 & chunked SHA-256")
    psi.add_argument("apk")
    psi.add_argument("--stamp-digest", help="optional output path to write APK with SHA-256 v2 digest block")

    pmg = sub.add_parser("merge-apks", help="merge split APKs into a zipaligned universal APK")
    pmg.add_argument("apks", nargs="+")
    pmg.add_argument("-o", "--output", required=True)

    args = p.parse_args(argv)
    try:
        if args.cmd == "zipalign":
            with open(args.apk, "rb") as fh:
                aligned = zipalign_bytes(fh.read())
            with open(args.output, "wb") as fh:
                fh.write(aligned)
            print(f"Zipaligned -> {args.output} ({len(aligned):,} B)")
        elif args.cmd == "verify-align":
            with open(args.apk, "rb") as fh:
                probs = verify_zipalign(fh.read())
            if probs:
                for pr in probs:
                    print(f"ERROR: {pr}", file=sys.stderr)
                sys.exit(1)
            print("Alignment OK")
        elif args.cmd == "manifest":
            with open(args.axml, "rb") as fh:
                raw = fh.read()
            if args.patch_debuggable is not None:
                patched = patch_axml_debuggable(raw, args.patch_debuggable == "1")
                out = args.output or args.axml
                with open(out, "wb") as fh:
                    fh.write(patched)
                print(f"Patched debuggable={args.patch_debuggable} -> {out}")
            else:
                print(parse_axml(raw))
        elif args.cmd == "sig-inspect":
            with open(args.apk, "rb") as fh:
                raw = fh.read()
            if args.stamp_digest:
                stamped = attach_digest_block(raw)
                with open(args.stamp_digest, "wb") as fh:
                    fh.write(stamped)
                print(inspect_apk_sig_block(stamped))
            else:
                print(inspect_apk_sig_block(raw))
        elif args.cmd == "merge-apks":
            blobs = []
            for a in args.apks:
                with open(a, "rb") as fh:
                    blobs.append(fh.read())
            out_apk = merge_split_apks(blobs)
            with open(args.output, "wb") as fh:
                fh.write(out_apk)
            print(f"Merged {len(blobs)} APKs -> {args.output} ({len(out_apk):,} B)")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
