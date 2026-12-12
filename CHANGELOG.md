# Changelog

## 0.2.0

Correctness and usability pass. `zipalign` now copies raw ZIP data instead of
re-deflating, the signature block is parsed as real v2/v3 structures, and the
digest-stamping feature no longer claims to be a signature.

### Added
- `apkit inspect` and `apkit verify` commands with `--json` output.
- `apkit.inspector` module shared by the CLI and the new GUI.
- Tkinter GUI (`apkit gui`, `apkit-gui`): Align & Verify, Manifest, Signature & Merge tabs.
- `apkit zipalign --align`, `--page-align-so` options and `--json`.
- `verify_target()` checks alignment, ZIP integrity and signature digest match.
- Manifest patching falls back to the resource ID (`0x0101000F`) when the
  attribute name is missing, and also fixes the attribute type byte.
- `build_synthetic_axml()` accepts a version code and can omit the resource ID.

### Changed
- `zipalign` copies compressed bytes verbatim, preserves CRC/sizes/attributes,
  ZIP comments and trailing data; alignment uses the Android `0xD935` extra
  field and strips a previous one, so repeated runs are byte-identical.
- `sig-inspect --stamp-digest` writes an APKit integrity pair (`0x61706B74`)
  instead of a fake v2 block; `inspect` reports `apkit_digest_match`.
- `merge_split_apks()` rejects conflicting files (including different
  `resources.arsc`/`AndroidManifest.xml`) and strips stale `META-INF`
  signature files by default, preserving entry metadata.
- Binary XML and signing-block parsers bounds-check every length prefix and
  raise `ValueError` instead of `struct.error`.
- `apkit manifest --patch-debuggable` without `-o` writes in place and keeps a
  `.bak` backup.

### Fixed
- Data-descriptor (flag bit 3) and multi-disk ZIP handling in the aligner.
- `verify-align` no longer flags signed APKs as misaligned.

## 0.1.0

Initial public release.

### Added
- Zero-JVM `zipalign` aligner (4 B stored resources + 4096 B `.so` page alignment) and verifier (`apkit.zipalign`).
- Android binary XML (`AXML`) parser, synthetic test generator, and `debuggable` patcher (`apkit.axml`).
- `APK Sig Block 42` 1 MiB chunk SHA-256 computer/verifier and split-APK merger (`apkit.apksig`).
