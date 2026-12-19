"""
apkit.gui — Lightweight Desktop Tkinter Multitool
==================================================
Provides a clean, Windows-10-style tabbed dialog UI (``ttk``) for:
1. Aligning and verifying APK ZIP entries
2. Inspecting and patching binary ``AndroidManifest.xml``
3. Inspecting the APK Signing Block and merging split APKs
"""

from __future__ import annotations

import io
import os
import shutil
import sys
import traceback
import zipfile

from . import __version__
from .apksig import attach_digest_block, inspect_apk_sig_block, merge_split_apks
from .axml import manifest_info, patch_axml_debuggable
from .inspector import inspect_target
from .zipalign import list_zip_entries, verify_zipalign, zipalign_bytes


def launch_gui() -> None:
    """Launch the Tkinter desktop GUI for APKit."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "Tkinter is not available in this Python installation; use the CLI commands instead."
        ) from exc

    root = tk.Tk()
    root.title(f"APKit {__version__} — zipalign / AXML / APK Signature Tool")
    root.geometry("900x640")
    root.minsize(780, 560)

    style = ttk.Style(root)
    for theme in ("vista", "xpnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break

    status_var = tk.StringVar(value="Ready")
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=10, pady=(10, 4))

    def make_log(parent, height=12):
        frame = ttk.Frame(parent)
        box = tk.Text(frame, height=height, wrap="word", state="disabled", font=("Consolas", 9))
        vsb = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=vsb.set)
        box.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return frame, box

    def log_to(box, msg):
        box.configure(state="normal")
        box.insert("end", msg + "\n")
        box.see("end")
        box.configure(state="disabled")

    def clear(box):
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.configure(state="disabled")

    # ------------------------------------------------------------------ #
    # Tab 1: zipalign & verify
    # ------------------------------------------------------------------ #
    tab_align = ttk.Frame(nb, padding=10)
    nb.add(tab_align, text="Align & Verify")

    apk_var = tk.StringVar()
    top = ttk.Frame(tab_align)
    top.pack(fill="x", pady=(0, 8))
    ttk.Label(top, text="APK:").pack(side="left", padx=(0, 6))
    ttk.Entry(top, textvariable=apk_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    align_log_frame, align_log = make_log(tab_align, height=14)
    align_log_frame.pack(fill="both", expand=True, pady=(0, 8))

    def _inspect_apk(path=None):
        if path == "":
            return
        target = (apk_var.get() if path is None else path).strip()
        if not target:
            return
        apk_var.set(target)
        try:
            info = inspect_target(target)
            clear(align_log)
            log_to(align_log, f"{info['kind'].upper()} {target} ({info['size']:,} B)")
            if info["kind"] == "apk":
                log_to(align_log, f"Entries: {info['entry_count']} | aligned: {info['aligned']}")
                for entry in info["entries"]:
                    log_to(
                        align_log,
                        f"  [{'OK ' if entry['aligned'] else 'BAD'}] {entry['method']:<8} "
                        f"{entry['size']:>10,} B  {entry['name']}",
                    )
                if info["manifest"]:
                    m = info["manifest"]
                    log_to(align_log, f"Package: {m.get('package')} | version {m.get('version_name')} "
                                      f"({m.get('version_code')}) | debuggable={m.get('debuggable')}")
                status_var.set(
                    f"Inspected {os.path.basename(target)} — "
                    + ("aligned OK" if info["aligned"] else f"{len(info['alignment_problems'])} alignment issue(s)")
                )
            else:
                status_var.set(f"Inspected {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("APK Error", str(exc), parent=root)
            status_var.set("Inspection failed")

    def _align():
        target = apk_var.get().strip()
        if not target:
            messagebox.showwarning("Missing APK", "Choose an APK first.", parent=root)
            return
        out = filedialog.asksaveasfilename(parent=root, title="Save aligned APK", initialfile="aligned.apk")
        if not out:
            return
        try:
            with open(target, "rb") as fh:
                aligned = zipalign_bytes(fh.read())
            if os.path.abspath(out) == os.path.abspath(target):
                shutil.copy2(target, target + ".bak")
            with open(out, "wb") as fh:
                fh.write(aligned)
            problems = verify_zipalign(aligned)
            log_to(align_log, f"Aligned -> {out} ({len(aligned):,} B); alignment problems: {len(problems)}")
            _inspect_apk(out)
            status_var.set("APK aligned")
        except Exception as exc:
            messagebox.showerror("Align Failed", str(exc), parent=root)

    def _verify():
        target = apk_var.get().strip()
        if not target:
            return
        try:
            with open(target, "rb") as fh:
                problems = verify_zipalign(fh.read())
            if problems:
                for problem in problems:
                    log_to(align_log, f"ERROR: {problem}")
                messagebox.showerror("Alignment Failed", problems[0], parent=root)
            else:
                log_to(align_log, "Alignment OK")
                messagebox.showinfo("Alignment OK", "All stored entries are aligned.", parent=root)
            status_var.set("Verification finished")
        except Exception as exc:
            messagebox.showerror("Verify Failed", str(exc), parent=root)

    btns = ttk.Frame(tab_align)
    btns.pack(fill="x")
    ttk.Button(
        btns,
        text="Open APK...",
        command=lambda: _inspect_apk(
            filedialog.askopenfilename(parent=root, title="Select APK", filetypes=[("APK/ZIP", "*.apk *.zip"), ("All files", "*.*")])
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(btns, text="Inspect", command=_inspect_apk).pack(side="left", padx=(0, 6))
    ttk.Button(btns, text="Align As...", command=_align).pack(side="left", padx=(0, 6))
    ttk.Button(btns, text="Verify Alignment", command=_verify).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 2: Manifest
    # ------------------------------------------------------------------ #
    tab_manifest = ttk.Frame(nb, padding=10)
    nb.add(tab_manifest, text="Manifest")

    axml_var = tk.StringVar()
    mtop = ttk.Frame(tab_manifest)
    mtop.pack(fill="x", pady=(0, 8))
    ttk.Label(mtop, text="Manifest:").pack(side="left", padx=(0, 6))
    ttk.Entry(mtop, textvariable=axml_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    manifest_log_frame, manifest_log = make_log(tab_manifest, height=13)
    manifest_log_frame.pack(fill="both", expand=True, pady=(0, 8))

    debug_var = tk.BooleanVar(value=True)

    def _show_manifest(path=None):
        if path == "":
            return
        target = (axml_var.get() if path is None else path).strip()
        if not target:
            return
        axml_var.set(target)
        try:
            with open(target, "rb") as fh:
                info = manifest_info(fh.read())
            clear(manifest_log)
            for line in (
                f"Package: {info.get('package')}",
                f"Version: {info.get('version_code')} ({info.get('version_name')})",
                f"SDK: min {info.get('min_sdk')}, target {info.get('target_sdk')}",
                f"Debuggable: {info.get('debuggable')}",
                f"Permissions ({len(info.get('permissions') or [])}): "
                f"{', '.join(info.get('permissions') or [])}",
                f"Activities ({len(info.get('activities') or [])}): "
                f"{', '.join(info.get('activities') or [])}",
            ):
                log_to(manifest_log, line)
            status_var.set(f"Parsed {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("Manifest Error", str(exc), parent=root)

    def _patch():
        target = axml_var.get().strip()
        if not target:
            messagebox.showwarning("Missing Manifest", "Choose an AndroidManifest.xml first.", parent=root)
            return
        out = filedialog.asksaveasfilename(parent=root, title="Save patched manifest", initialfile="AndroidManifest.xml")
        if not out:
            return
        try:
            with open(target, "rb") as fh:
                patched = patch_axml_debuggable(fh.read(), bool(debug_var.get()))
            if os.path.abspath(out) == os.path.abspath(target):
                shutil.copy2(target, target + ".bak")
            with open(out, "wb") as fh:
                fh.write(patched)
            log_to(manifest_log, f"Patched debuggable={debug_var.get()} -> {out}")
            _show_manifest(out)
            status_var.set("Manifest patched")
        except Exception as exc:
            messagebox.showerror("Patch Failed", str(exc), parent=root)

    mbtns = ttk.Frame(tab_manifest)
    mbtns.pack(fill="x")
    ttk.Button(
        mbtns,
        text="Open Manifest...",
        command=lambda: _show_manifest(
            filedialog.askopenfilename(parent=root, title="Select AndroidManifest.xml", filetypes=[("All files", "*.*")])
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(mbtns, text="Inspect", command=_show_manifest).pack(side="left", padx=(0, 6))
    ttk.Checkbutton(mbtns, text="debuggable", variable=debug_var).pack(side="left", padx=(0, 6))
    ttk.Button(mbtns, text="Patch & Save As...", command=_patch).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 3: signature & merge
    # ------------------------------------------------------------------ #
    tab_sig = ttk.Frame(nb, padding=10)
    nb.add(tab_sig, text="Signature & Merge")

    sig_var = tk.StringVar()
    stop = ttk.Frame(tab_sig)
    stop.pack(fill="x", pady=(0, 8))
    ttk.Label(stop, text="APK:").pack(side="left", padx=(0, 6))
    ttk.Entry(stop, textvariable=sig_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    sig_log_frame, sig_log = make_log(tab_sig, height=9)
    sig_log_frame.pack(fill="x", pady=(0, 8))

    def _show_sig(path=None):
        if path == "":
            return
        target = (sig_var.get() if path is None else path).strip()
        if not target:
            return
        sig_var.set(target)
        try:
            with open(target, "rb") as fh:
                info = inspect_apk_sig_block(fh.read())
            clear(sig_log)
            log_to(sig_log, f"Signature block: {info['has_sig_block']}")
            log_to(sig_log, f"Chunked SHA-256: {info['chunk_sha256']}")
            if info.get("ids"):
                log_to(sig_log, f"Pair IDs: {', '.join(info['ids'])}")
            if info.get("v2_digest_match") is not None:
                log_to(sig_log, f"v2/v3 digest matches: {info['v2_digest_match']}")
            if info.get("apkit_digest_match") is not None:
                log_to(sig_log, f"APKit digest matches: {info['apkit_digest_match']}")
            for signer in info.get("signers", []):
                if "error" in signer:
                    log_to(sig_log, f"  {signer['scheme']} signer unreadable: {signer['error']}")
                else:
                    log_to(sig_log, f"  {signer['scheme']} signer: certificates={signer.get('certificates')}, "
                                    f"public_key={signer.get('public_key_size')} B")
            status_var.set("Signature inspected")
        except Exception as exc:
            messagebox.showerror("Signature Error", str(exc), parent=root)

    def _stamp():
        target = sig_var.get().strip()
        if not target:
            return
        out = filedialog.asksaveasfilename(parent=root, title="Save APK with APKit digest", initialfile="digest.apk")
        if not out:
            return
        try:
            with open(target, "rb") as fh:
                stamped = attach_digest_block(fh.read())
            if os.path.abspath(out) == os.path.abspath(target):
                shutil.copy2(target, target + ".bak")
            with open(out, "wb") as fh:
                fh.write(stamped)
            messagebox.showinfo(
                "Digest added",
                "Wrote an APKit integrity pair (0x61706B74).\nThis is NOT an APK signature; "
                "use apksigner with a keystore to sign.",
                parent=root,
            )
            _show_sig(out)
        except Exception as exc:
            messagebox.showerror("Stamp Failed", str(exc), parent=root)

    merge_box = ttk.LabelFrame(tab_sig, text="Merge split APKs (base + library/config splits)", padding=10)
    merge_box.pack(fill="both", expand=True)
    merge_list = tk.Listbox(merge_box, height=6)
    merge_list.pack(fill="both", expand=True, pady=(0, 6))
    merge_inputs: list = []

    def _add_merge_input():
        paths = filedialog.askopenfilenames(parent=root, title="Select split APKs", filetypes=[("APK", "*.apk"), ("All files", "*.*")])
        for path in paths:
            merge_inputs.append(path)
            merge_list.insert("end", f"{path} ({os.path.getsize(path):,} B)")

    def _remove_merge_input():
        sel = merge_list.curselection()
        if not sel:
            return
        idx = sel[0]
        merge_list.delete(idx)
        merge_inputs.pop(idx)

    def _clear_merge_inputs():
        merge_inputs.clear()
        merge_list.delete(0, "end")

    def _merge():
        if len(merge_inputs) < 1:
            messagebox.showwarning("No APKs", "Add at least one APK to merge.", parent=root)
            return
        out = filedialog.asksaveasfilename(parent=root, title="Save merged APK", initialfile="universal.apk")
        if not out:
            return
        try:
            blobs = []
            for path in merge_inputs:
                with open(path, "rb") as fh:
                    blobs.append(fh.read())
            merged = merge_split_apks(blobs)
            with open(out, "wb") as fh:
                fh.write(merged)
            log_to(sig_log, f"Merged {len(blobs)} APK(s) -> {out} ({len(merged):,} B, "
                            f"{len(list_zip_entries(merged))} entries)")
            status_var.set("APKs merged")
        except Exception as exc:
            log_to(sig_log, f"[ERROR] {exc}\n{traceback.format_exc(limit=2)}")
            status_var.set("Merge failed")
            messagebox.showerror("Merge Failed", str(exc), parent=root)

    sbtns = ttk.Frame(tab_sig)
    sbtns.pack(fill="x")
    ttk.Button(
        sbtns,
        text="Open APK...",
        command=lambda: _show_sig(
            filedialog.askopenfilename(parent=root, title="Select APK", filetypes=[("APK", "*.apk"), ("All files", "*.*")])
        ),
    ).pack(side="left", padx=(0, 6))
    ttk.Button(sbtns, text="Inspect Signature", command=_show_sig).pack(side="left", padx=(0, 6))
    ttk.Button(sbtns, text="Stamp APKit Digest...", command=_stamp).pack(side="left")

    mbtns2 = ttk.Frame(merge_box)
    mbtns2.pack(fill="x")
    ttk.Button(mbtns2, text="Add APKs...", command=_add_merge_input).pack(side="left", padx=(0, 6))
    ttk.Button(mbtns2, text="Remove Selected", command=_remove_merge_input).pack(side="left", padx=(0, 6))
    ttk.Button(mbtns2, text="Clear", command=_clear_merge_inputs).pack(side="left", padx=(0, 12))
    ttk.Button(mbtns2, text="Merge As...", command=_merge).pack(side="left")

    status_bar = ttk.Label(root, textvariable=status_var, relief="sunken", anchor="w", padding=(8, 3))
    status_bar.pack(fill="x", side="bottom")

    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    try:
        launch_gui()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
