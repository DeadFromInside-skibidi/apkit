# Changelog

## 0.1.0

Initial public release.

### Added
- Zero-JVM `zipalign` aligner (4 B stored resources + 4096 B `.so` page alignment) and verifier (`apkit.zipalign`).
- Android binary XML (`AXML`) parser, synthetic test generator, and `debuggable` patcher (`apkit.axml`).
- `APK Sig Block 42` 1 MiB chunk SHA-256 computer/verifier and split-APK merger (`apkit.apksig`).
