# Contributing to APKit

Thanks for helping improve **APKit**! Keep alignment, binary XML parsing, and APK Signature Block checks purely stdlib with zero JVM dependency.

## Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/apkit
cd apkit
pip install -e .
python -m unittest discover -s tests -v
```

## Codebase Map

| Module | Role |
|---|---|
| `apkit/zipalign.py` | 4 B / 4096 B Local File Header aligner & offset verifier (raw ZIP copy) |
| `apkit/axml.py` | Android binary XML parser & `debuggable` attribute toggle |
| `apkit/apksig.py` | `APK Sig Block 42` reader/writer, v2/v3 signer decoder, 1 MiB SHA-256 Merkle tree & split-APK merger |
| `apkit/inspector.py` | Shared APK/AXML inspection & verification |
| `apkit/__main__.py` | `apkit` CLI entrypoint |
| `apkit/gui.py` | Tkinter desktop GUI |

## Ground Rules

- **Never recompress** in `zipalign`: copy `RawEntry.data` and keep CRC, sizes, flags and timestamps.
- **Bounds-check every field** read from an APK or AXML file; raise `ValueError` with a clear message, never `struct.error`.
- **Do not fake signatures.** Only the APKit integrity pair (`0x61706B74`) may be written; v2/v3 signing belongs to `apksigner`.
- Keep behavior deterministic (fixed ZIP timestamps in merge, idempotent alignment).
- Add a test in `tests/test_apkit.py` for every parser branch you touch, then run the suite.
