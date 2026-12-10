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
| `apkit/apksig.py` | `APK Sig Block 42` parser/writer, 1 MiB leaf-chunk Merkle SHA-256 calculator, and split-APK merger |
| `apkit/__main__.py` | CLI entrypoint (`zipalign`, `verify-align`, `manifest`, `sig-inspect`, `merge-apks`) |

---

## ⚙️ Core Logic Explained

1. **Exact ZIP Offset Alignment (`apkit.zipalign`)**: For every `ZIP_STORED` file (`resources.arsc`, `lib/*/*.so`), payload data starts at `lfh_offset + 30 + len(filename) + len(extra)`. `zipalign_bytes()` injects exact zero-bytes into the Local File Header's `extra` field so `(payload_start % req_align) == 0` while updating Central Directory `lfh_offset` pointers.
2. **Binary `AXML` StringPool & Attribute Patching (`apkit.axml`)**: Decodes UTF-8 or UTF-16LE `ResStringPool` chunks and walks XML element chunks. `patch_axml_debuggable()` flips the `TYPE_INT_BOOLEAN` value word (`-1` vs `0`) in place inside `<application>` without invalidating chunk sizes.
3. **APK Signature Scheme v2 Merkle Chunk Tree (`apkit.apksig`)**: Strips any existing `APK Sig Block 42` before Central Directory, patches the EOCD Central Directory offset back to section 1 end per Google's v2 specification, hashes every 1 MiB leaf chunk (`0xA5 + uint32(len) + chunk`), computes the root hash (`0x5A + uint32(count) + leaves`), and embeds/verifies ID `0x7109871A`.

> [!NOTE]
> `apkit` computes and verifies APK Signing Block 1 MiB chunk SHA-256 integrity and merges/aligns unsigned bundles cleanly; X.509 RSA/ECDSA signature creation still requires a keystore / signing key.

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

# 3. Inspect APK Signing Block v2 / stamp chunk digest / merge split APKs
apkit sig-inspect app-aligned.apk --stamp-digest app-digested.apk
apkit merge-apks base.apk config.arm64_v8a.apk -o universal.apk
```

<details>
<summary>📋 Sample Output (<code>apkit verify-align</code> &amp; <code>apkit sig-inspect</code>)</summary>

```text
Zipaligned -> aligned.apk (158 B)
Alignment OK
{'has_sig_block': True, 'ids': ['0x7109871A'], 'chunk_sha256': 'f7e336b4ff2e4fcf71f458fa5e2aa3bef5060dac6889168864be57022b711a49', 'v2_digest_match': True}
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `apkit zipalign <apk>` | `-o <out.apk>` *(req)* | Align `ZIP_STORED` files (`4 B`) & `.so` native libraries (`4096 B`) |
| `apkit verify-align <apk>` | — | Check offset alignment of all stored entries (exits `1` on mismatch) |
| `apkit manifest <axml>` | `--patch-debuggable <0\|1>`, `-o <out.xml>` | Inspect compiled `AndroidManifest.xml` or flip `debuggable` flag |
| `apkit sig-inspect <apk>` | `--stamp-digest <out.apk>` | Inspect `APK Sig Block 42`, verify v2 chunk SHA-256, or write digest block |
| `apkit merge-apks <apks...>` | `-o <out.apk>` *(req)* | Merge base + split APKs into a zipaligned universal `.apk` |

---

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
