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
| `apkit/zipalign.py` | 4 B / 4096 B Local File Header aligner & offset verifier |
| `apkit/axml.py` | Android binary XML parser & `debuggable` attribute toggle |
| `apkit/apksig.py` | `APK Sig Block 42` reader/writer, 1 MiB SHA-256 Merkle tree & split-APK merger |
| `apkit/__main__.py` | `apkit` CLI entrypoint |
