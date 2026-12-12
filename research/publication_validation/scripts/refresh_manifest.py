#!/usr/bin/env python3
"""Refresh the SHA-256 file list after an intentional artifact update."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


OUT = Path(__file__).resolve().parents[1]
MANIFEST = OUT / "23_REPRODUCIBILITY_MANIFEST.json"


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    manifest["files"] = [
        {"path": str(path.relative_to(OUT)), "sha256": digest(path), "bytes": path.stat().st_size}
        for path in sorted(OUT.rglob("*"))
        if path.is_file() and path != MANIFEST
    ]
    MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sys.stdout.write(f"refreshed {len(manifest['files'])} file hashes\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
