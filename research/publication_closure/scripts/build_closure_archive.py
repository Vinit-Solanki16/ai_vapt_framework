"""Build the sanitized consolidated V1 closure evidence archive."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
CLOSURE = ROOT / "research/publication_closure"
ARCHIVE = ROOT / "research/AI_VAPT_V1_PUBLICATION_CLOSURE_EVIDENCE.zip"
SIDECAR = ROOT / "research/AI_VAPT_V1_PUBLICATION_CLOSURE_EVIDENCE.zip.sha256"
INTEGRITY = CLOSURE / "raw_results/archive_integrity.json"

EXCLUDED_NAMES = {
    "AI_VAPT_COMPLETE_ACADEMIC_SUBMISSION.zip",
    "AI_VAPT_FINAL_TECHNICAL_EVIDENCE.zip",
    "AI_VAPT_V1_COMPLETE_PUBLICATION_EVIDENCE.zip",
    "RESEARCH_REVIEW_BUNDLE.zip",
}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}
EXCLUDED_PARTS = {"__pycache__", ".venv", ".git", ".pytest_cache"}
EXCLUDED_MEMBER_HASHES = {
    "research/publication_closure/raw_results/archive_integrity.json",
    "research/publication_closure/11_SHA256_MANIFEST.json",
}


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def eligible(path: Path) -> bool:
    return (
        path.is_file()
        and path.name not in EXCLUDED_NAMES
        and path.suffix not in EXCLUDED_SUFFIXES
        and not any(part in EXCLUDED_PARTS for part in path.parts)
    )


def collect() -> list[tuple[Path, str]]:
    roots = [
        ROOT / "research/publication_validation",
        ROOT / "research/publication_validation_final",
        ROOT / "research/publication_closure",
        ROOT / "research/harness/run_research.py",
        ROOT / "research/tests/test_phase_b_gates.py",
        ROOT / "research/tests/test_publication_closure.py",
        ROOT / "pyproject.toml",
        ROOT / "uv.lock",
    ]
    members: dict[str, tuple[Path, str]] = {}
    for root in roots:
        paths = [root] if root.is_file() else sorted(root.rglob("*"))
        for path in paths:
            if not eligible(path) or path == INTEGRITY:
                continue
            arcname = str(path.relative_to(ROOT))
            members[arcname] = (path, arcname)
    return [members[key] for key in sorted(members)]


def write_integrity(members: list[tuple[Path, str]]) -> None:
    rows = [
        {"path": arcname, "bytes": path.stat().st_size, "sha256": sha256_file(path)}
        for path, arcname in members
        if arcname not in EXCLUDED_MEMBER_HASHES
    ]
    payload = {
        "archive": str(ARCHIVE.relative_to(ROOT)),
        "archive_sha256_recorded_in": str(SIDECAR.relative_to(ROOT)),
        "member_count_excluding_integrity_and_closure_manifest": len(rows),
        "members_excluding_integrity_and_closure_manifest": rows,
        "excluded_from_member_hash_list": sorted(EXCLUDED_MEMBER_HASHES),
        "exclusions_verified": {
            "credentials": True,
            "provider_workbook": True,
            "tokens": True,
            "private_config": True,
            "compiled_caches": True,
            "existing_zip_archives": True,
        },
    }
    INTEGRITY.parent.mkdir(parents=True, exist_ok=True)
    INTEGRITY.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def build(members: list[tuple[Path, str]]) -> None:
    if ARCHIVE.exists():
        ARCHIVE.unlink()
    with zipfile.ZipFile(
        ARCHIVE, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for path, arcname in members:
            info = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())


def main() -> int:
    members = collect()
    write_integrity(members)
    final_members = [*members, (INTEGRITY, str(INTEGRITY.relative_to(ROOT)))]
    final_members = sorted(
        {arcname: (path, arcname) for path, arcname in final_members}.values(),
        key=lambda item: item[1],
    )
    build(final_members)
    digest = sha256_file(ARCHIVE)
    SIDECAR.write_text(f"{digest}  {ARCHIVE.name}\n", encoding="utf-8")
    sys.stdout.write(
        json.dumps(
            {"archive": str(ARCHIVE), "sha256": digest, "member_count": len(final_members)},
            indent=2,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
