<div align="center">

# 📱 APKit

### Zero-JVM Android `zipalign`, Binary `AXML`, Split-APK Merger & APK Sig Block v2 Tool

*Align `resources.arsc` & `.so` native libraries (4 B / 4096 B), inspect/patch binary `AndroidManifest.xml`, verify `APK Sig Block 42` 1 MiB chunk SHA-256 digests, and merge split APKs in pure Python*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Dependencies: Pure Stdlib](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## ⚡ Quick Start

```powershell
pip install -e .
apkit zipalign unaligned.apk -o aligned.apk
apkit verify-align aligned.apk
apkit manifest AndroidManifest.xml --patch-debuggable 1 -o AndroidManifest.debug.xml
apkit sig-inspect aligned.apk
apkit merge-apks base.apk config.arm64_v8a.apk -o universal.apk
```

## 🧪 Testing & Scope

```powershell
python -m unittest discover -s tests -v
```

*(Note: Provides zero-JVM alignment, binary XML editing, split-APK merging, and `APK Sig Block 42` SHA-256 Merkle chunk verification; does not perform X.509 RSA/ECDSA private-key signing without user cryptographic keys.)*
