<div align="center">

# 📱 APKit

### Zero-JVM Android `zipalign`, Binary `AXML`, Split-APK Merger & APK Sig Block v2 Tool

*Align `resources.arsc` & `.so` native libraries (4 B / 4096 B), inspect & patch binary `AndroidManifest.xml`, verify `APK Sig Block 42` 1 MiB chunk SHA-256 digests, and merge split APKs in pure Python — without Java, Android Studio, or `bundletool`*

[![CI](https://github.com/DeadFromInside-skibidi/apkit/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/apkit/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Android Packaging](https://img.shields.io/badge/Domain-Android%20APK%20%2F%20AXML-3DDC84?logo=android&logoColor=black)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why APKit?](#-why-apkit) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI Reference](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

When distributing Android `.apk` builds or inspecting `.apks` split bundles outside Google Play, developers normally have to install a 20 GB **Android SDK + JDK** just to fix three tiny formatting rules:
1. Modern Android rejects apps unless `resources.arsc` starts at a **4-byte aligned offset** and native `.so` libraries align on **4096-byte pages** (`zipalign`).
2. `AndroidManifest.xml` inside an APK isn't readable text — it's compiled into a binary format (`AXML`) so editing `android:debuggable` normally requires `apktool` + Java.
3. Merging split `.apk` files (`base.apk` + `config.arm64_v8a.apk`) or verifying APK Signature Block v2 hashes normally pulls in JVM `bundletool` / `apksigner`.

**APKit** runs all of those fixes deterministically in pure Python stdlib in milliseconds — zero JVM required.

---

## 💡 Why APKit?

| Java / Android SDK Stack | APKit |
|---|---|
| Demands full JDK + `zipalign` + `apksigner` + `bundletool.jar` | Runs anywhere with Python 3.10+ stdlib only |
| Standard ZIP tools mis-align `ZIP_STORED` offsets on rebuild | Pads Local File Header `extra` bytes automatically (`4 B` / `4096 B` for `.so`) |
| Compiled `AndroidManifest.xml` unreadable without decompiling | Decodes UTF-8/UTF-16 `ResStringPool` + element trees and toggles attributes cleanly |
| Broken split-APK merges overwrite or corrupt offsets | Merges splits deduplicated, preserves `.arsc`/`.so` stored mode, and auto-runs `zipalign` |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    APK["base.apk / split.apk"] -->|zipalign / verify-align| ZA["apkit.zipalign<br/>LFH Extra Padding<br/>(4B &amp; 4096B .so Align)"]
    XML["Binary AndroidManifest.xml"] -->|manifest| AXML["apkit.axml<br/>ResStringPool +<br/>Element Attribute Patcher"]
    ZA -->|merge-apks| MERGE["apkit.apksig<br/>Universal Split Merger"]
    ZA -->|sig-inspect| SIG["apkit.apksig<br/>APK Sig Block 42 +<br/>1 MiB Chunk SHA-256 Tree"]
```

| Module | Responsibility |
|---|---|
| `apkit/zipalign.py` | Pure-Python ZIP Local File Header rewriter aligning `ZIP_STORED` resources (`4 B`) & `.so` libs (`4096 B`) + verifier |
| `apkit/axml.py` | Android binary XML (`RES_XML_TYPE`, `ResStringPool`, `RES_XML_START_ELEMENT`) parser & `android:debuggable` patcher |
| `apkit/apksig.py` | `APK Sig Block 42` parser/writer, v2/v3 signer decoder, 1 MiB leaf-chunk Merkle SHA-256 calculator, and split-APK merger |
| `apkit/inspector.py` | Unified APK/AXML inspection and verification shared by CLI and GUI |
| `apkit/__main__.py` | CLI entrypoint (`zipalign`, `verify-align`, `manifest`, `sig-inspect`, `merge-apks`, `inspect`, `verify`, `gui`) |
| `apkit/gui.py` | Tkinter desktop multitool (Align & Verify, Manifest, Signature & Merge) |

---

## ⚙️ Core Logic Explained

1. **Exact ZIP Offset Alignment (`apkit.zipalign`)**: For every `ZIP_STORED` file (`resources.arsc`, `lib/*/*.so`), payload data starts at `lfh_offset + 30 + len(filename) + len(extra)`. `zipalign_bytes()` injects exact zero-bytes into the Local File Header's `extra` field so `(payload_start % req_align) == 0` while updating Central Directory `lfh_offset` pointers.
2. **Binary `AXML` StringPool & Attribute Patching (`apkit.axml`)**: Decodes UTF-8 or UTF-16LE `ResStringPool` chunks and walks XML element chunks. `patch_axml_debuggable()` flips the `TYPE_INT_BOOLEAN` value word (`-1` vs `0`) in place inside `<application>` without invalidating chunk sizes.
3. **APK Signature Scheme v2 Merkle Chunk Tree (`apkit.apksig`)**: Parses `APK Sig Block 42` length-prefixed pairs, decodes real v2/v3 signer structures (digests, certificates, signatures, v3 SDK range), patches the EOCD Central Directory offset back to section-1 end per Google's v2 specification, hashes every 1 MiB leaf chunk (`0xA5 + uint32(len) + chunk`), and compares the root hash (`0x5A + uint32(count) + leaves`) against the signed digest.

> [!IMPORTANT]
> `apkit` **verifies** v2/v3 content digests and can stamp a clearly-marked **APKit integrity pair** (ID `0x61706B74`) for tamper checks. It does **not** create a v2 signature: real signing still needs `apksigner` with a keystore. `sig-inspect --stamp-digest` never pretends to be a signature.

> [!NOTE]
> `zipalign` copies the raw compressed bytes, CRCs and metadata verbatim — no recompression, so signed APKs are never altered in content. Only the Local File Header `extra` field and Central Directory offsets change.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/apkit

# 1. Align APK resources & .so libraries cleanly
apkit zipalign app-unaligned.apk -o app-aligned.apk
apkit verify-align app-aligned.apk

# 2. Inspect or toggle debuggable inside binary AndroidManifest.xml
apkit manifest AndroidManifest.xml
apkit manifest AndroidManifest.xml --patch-debuggable 1 -o AndroidManifest.debug.xml

# 3. Inspect APK Signing Block v2/v3 / stamp APKit chunk digest / merge split APKs
apkit sig-inspect app-aligned.apk
apkit sig-inspect app-aligned.apk --stamp-digest app-digested.apk   # NOT a signature
apkit merge-apks base.apk config.arm64_v8a.apk -o universal.apk

# 4. One-shot inspection / verification (machine-readable with --json)
apkit inspect app-aligned.apk --json
apkit verify dist/*.apk

# 5. Desktop GUI
apkit gui        # or: apkit-gui
```

<details>
<summary>📋 Sample Output (<code>apkit verify-align</code> &amp; <code>apkit sig-inspect</code>)</summary>

```text
Zipaligned -> aligned.apk (1,284 B, 4 entries)
Alignment OK
Signature block: yes (1,142 B)
Chunked SHA-256: f7e336b4ff2e4fcf71f458fa5e2aa3bef5060dac6889168864be57022b711a49
Pair IDs: 0x7109871A
v2/v3 signed digest matches: True
  v2 signer: certs=1, public_key=294 B, digests=[RSASSA-PKCS1-v1_5-SHA256]
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `apkit zipalign <apk>` | `-o <out.apk>` *(req)*, `--align`, `--page-align-so`, `--json` | Align `ZIP_STORED` files (`4 B`) & `.so` native libraries (`4096 B`), raw-copying compressed bytes |
| `apkit verify-align <apk>` | `--align`, `--page-align-so`, `--json` | Check offset alignment of all stored entries (exits `1` on mismatch) |
| `apkit manifest <axml>` | `--patch-debuggable <0\|1>`, `-o <out.xml>`, `--json` | Inspect compiled `AndroidManifest.xml` or flip `debuggable` (in place keeps a `.bak`) |
| `apkit sig-inspect <apk>` | `--stamp-digest <out.apk>`, `--json` | Decode `APK Sig Block 42` v2/v3 signers, verify chunk SHA-256, or write the APKit integrity pair |
| `apkit merge-apks <apks...>` | `-o <out.apk>` *(req)*, `--align`, `--keep-signatures` | Merge base + split APKs into a zipaligned universal `.apk`; stale `META-INF` signatures are stripped by default |
| `apkit inspect <target>` | `--json` | Inspect an APK/ZIP (entries, alignment, signature, manifest) or a raw binary manifest |
| `apkit verify <apks...>` | `--json` | Verify alignment, ZIP integrity and signature digests (exits `1` on any failure) |
| `apkit gui` | — | Launch the Tkinter desktop GUI |

### Merge rules

- Files are deduplicated by path; identical duplicates are collapsed, and directory entries are skipped.
- Different `resources.arsc` / `AndroidManifest.xml` (or any other differing path) raises an error: real resource merging needs `aapt2`.
- `META-INF/*.SF`, `*.RSA`, `*.DSA`, `*.EC` and `MANIFEST.MF` are removed unless `--keep-signatures` is given — re-sign the result.

---

## 🖥️ Desktop GUI

`apkit gui` (or the `apkit-gui` script) opens a three-tab Tkinter window that needs no extra install:

- **Align & Verify** — open an APK, list every entry with its alignment status, save an aligned copy, or verify offsets.
- **Manifest** — parse a binary `AndroidManifest.xml`, read package/version/SDK/permissions, and save a copy with `debuggable` toggled.
- **Signature & Merge** — decode the APK Sig Block, show the chunked SHA-256 and signer details, write the APKit integrity pair, and merge split APKs.

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Verify APK alignment & signature digests without JDK
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/apkit
    apkit zipalign build/app-raw.apk -o dist/app-aligned.apk
    apkit verify-align dist/app-aligned.apk
```

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/apkit
cd apkit
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
