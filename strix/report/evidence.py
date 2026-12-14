"""Authentic Evidence Management & Cryptographic Hashing for AI-VAPT.

Guarantees evidence integrity by:
1. Hashing actual original evidence bytes (HTTP responses, raw diagnostic captures, PoC output).
2. Storing evidence artifacts with stable references on disk (`strix_runs/<run_id>/evidence/<finding_id>_evidence.txt`).
3. Recording SHA-256, byte size, evidence type, capture timestamp, and request/response context.
4. Verifying evidence hashes upon load and reporting to detect modified or missing artifacts.
5. Accurately distinguishing authentic cryptographic hashes from legacy synthetic hashes.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


def _utc_now() -> str:
    return _dt.datetime.now(_dt.UTC).isoformat()


def is_legacy_synthetic_hash(finding_id: str, title: str, hash_val: str | None) -> bool:
    """Check if a given hash was generated using the legacy synthetic formula: sha256(f'{id}:{title}')."""
    if not hash_val or not finding_id or not title:
        return False
    synthetic = hashlib.sha256(f"{finding_id}:{title}".encode()).hexdigest()
    return hash_val.lower() == synthetic.lower()


_JWT_PATTERN = re.compile(r"(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.)([a-zA-Z0-9_-]{10,})")
_BEARER_PATTERN = re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)([^\s\r\n\"'<>]+)")
_COOKIE_HDR_PATTERN = re.compile(
    r"(?im)((?:^|\s)(?:Set-Cookie|Cookie)\s*:\s*[^=\r\n;]+=)([^\r\n;\s]+)"
)
_SESSION_KV_PATTERN = re.compile(
    r"(?i)\b(PHPSESSID|JSESSIONID|connect\.sid|session_id|sessionid|sid|access_token|refresh_token|id_token|api_key|apikey)\s*([=:])\s*([\"']?)([A-Za-z0-9._~+/-]{8,})\3"
)
_PROVIDER_KEY_PATTERN = re.compile(
    r"\b(sk-or-v1-[A-Za-z0-9]{16,}|gsk_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{20,})\b"
)


def redact_jwt_tokens(text: str | None) -> str:
    """Redact raw JWT signatures and live bearer credentials from report and evidence text."""
    if not text:
        return ""
    return _JWT_PATTERN.sub(r"\1[REDACTED_SIGNATURE]", str(text))


def sanitize_sensitive_report_text(text: str | None) -> str:
    """Redact cookies, bearer tokens, session identifiers, and API keys for distributed exports."""
    if not text:
        return ""
    cleaned = redact_jwt_tokens(str(text))
    cleaned = _BEARER_PATTERN.sub(r"\1[REDACTED_TOKEN]", cleaned)
    cleaned = _COOKIE_HDR_PATTERN.sub(r"\1[REDACTED_COOKIE]", cleaned)
    cleaned = _SESSION_KV_PATTERN.sub(r"\1\2\3[REDACTED_CREDENTIAL]\3", cleaned)
    cleaned = _PROVIDER_KEY_PATTERN.sub("[REDACTED_API_KEY]", cleaned)
    return cleaned


def sanitize_finding_for_export(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a finding with sensitive tokens/cookies redacted and dual hashes preserved."""
    sanitized = dict(finding)
    orig_hash = sanitized.get("original_evidence_hash") or sanitized.get("evidence_hash")
    if orig_hash:
        sanitized["original_evidence_hash"] = str(orig_hash)

    evidence_fields = (
        "reproducible_request",
        "reproducible_response",
        "verification_response",
        "evidence_snippet",
        "evidence",
        "poc_script_code",
    )
    for field in evidence_fields:
        val = sanitized.get(field)
        if isinstance(val, str) and val:
            sanitized[field] = sanitize_sensitive_report_text(val)

    vb = sanitized.get("verification")
    if isinstance(vb, dict):
        vb_copy = dict(vb)
        for field in ("reproducible_request", "verification_response"):
            val = vb_copy.get(field)
            if isinstance(val, str) and val:
                vb_copy[field] = sanitize_sensitive_report_text(val)
        sanitized["verification"] = vb_copy

    primary_sanitized = (
        sanitized.get("reproducible_response")
        or sanitized.get("verification_response")
        or sanitized.get("evidence_snippet")
        or sanitized.get("evidence")
        or sanitized.get("reproducible_request")
        or ""
    )
    if isinstance(primary_sanitized, str) and primary_sanitized.strip():
        sanitized["sanitized_export_hash"] = hashlib.sha256(
            primary_sanitized.encode("utf-8", errors="replace")
        ).hexdigest()
    elif orig_hash:
        sanitized["sanitized_export_hash"] = str(orig_hash)

    return sanitized


def sanitize_run_for_export(run_data: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow-copied run dict with findings and trace evidence sanitized for distribution."""
    exported = dict(run_data)
    findings = exported.get("findings")
    if isinstance(findings, list):
        exported["findings"] = [
            sanitize_finding_for_export(f) if isinstance(f, dict) else f for f in findings
        ]
    candidates = exported.get("candidates")
    if isinstance(candidates, list):
        clean_cands = []
        for c in candidates:
            if isinstance(c, dict):
                c_copy = dict(c)
                for cf in ("evidence", "evidence_detail", "output", "detail"):
                    if isinstance(c_copy.get(cf), str) and c_copy[cf]:
                        c_copy[cf] = sanitize_sensitive_report_text(c_copy[cf])
                clean_cands.append(c_copy)
            else:
                clean_cands.append(c)
        exported["candidates"] = clean_cands
    return exported


def _content_bytes(value: str | bytes | None) -> bytes:
    if value is None:
        return b""
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def _select_primary_content(
    request_data: str | bytes | None,
    response_data: str | bytes | None,
    raw_snippet: str | None,
) -> bytes:
    """Select the payload whose digest is the evidence hash.

    A response is preferred, then a raw snippet, then the request.  The
    request fallback is intentional: request-only captures are valid benign
    evidence and must verify under the same contract used during recording.
    """
    for value in (response_data, raw_snippet, request_data):
        content = _content_bytes(value)
        if content and content.strip():
            return content
    return b""


def _envelope_primary_hash(envelope: dict[str, Any]) -> str:
    response = _content_bytes(envelope.get("response"))
    if response and response.strip():
        return hashlib.sha256(response).hexdigest()
    return hashlib.sha256(_content_bytes(envelope.get("request"))).hexdigest()


def _expected_metadata(
    envelope: dict[str, Any],
    evidence_file: str,
    evidence_size: int,
    envelope_hash: str,
) -> dict[str, Any]:
    return {
        "finding_id": envelope.get("finding_id", ""),
        "title": envelope.get("title", ""),
        "evidence_hash": envelope.get("evidence_hash"),
        "evidence_envelope_hash": envelope_hash,
        "evidence_size": evidence_size,
        "evidence_type": envelope.get("evidence_type", "http_exchange"),
        "evidence_file": evidence_file,
        "captured_at": envelope.get("captured_at", ""),
        "envelope": envelope,
    }


def record_authentic_evidence(
    run_dir: Path,
    finding_id: str,
    request_data: str | bytes | None = None,
    response_data: str | bytes | None = None,
    raw_snippet: str | None = None,
    evidence_type: str = "http_exchange",
    title: str = "",
    target: str = "",
) -> dict[str, Any]:
    """Store authentic evidence artifact on disk and compute its genuine SHA-256 hash.

    Enforces C07, C08, and C13:
    - Path containment and finding ID sanitization to prevent traversal outside evidence dir.
    - Versioned canonical evidence envelope hashing request, response, tool, target, and timestamp.
    - Atomic write with tempfile and sync; returns evidence_intact=False on write failure.
    """
    content_bytes = _select_primary_content(request_data, response_data, raw_snippet)
    if not content_bytes:
        return {
            "evidence_hash": None,
            "evidence_size": 0,
            "evidence_file": None,
            "evidence_type": "none",
            "evidence_hash_type": "missing",
            "evidence_timestamp": _utc_now(),
            "evidence_intact": False,
        }

    # C08 Fix: Path containment & finding ID sanitization
    safe_finding_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", str(finding_id or "finding"))
    rel_path = f"evidence/{safe_finding_id}_evidence.txt"

    # Cryptographic hash of the selected authentic content bytes.  The
    # canonical envelope is separately hashed so envelope tampering cannot be
    # hidden behind an unchanged response body.
    ev_hash = hashlib.sha256(content_bytes).hexdigest()

    # C13 Fix: Canonical versioned evidence envelope covering complete interaction
    captured_at = _utc_now()
    envelope = {
        "version": "1.0",
        "finding_id": safe_finding_id,
        "title": str(title or ""),
        "target": str(target or ""),
        "evidence_type": str(evidence_type or "http_exchange"),
        "request": str(request_data) if request_data else "",
        "response": str(response_data or raw_snippet or ""),
        "evidence_hash": ev_hash,
        "evidence_hash_scope": "primary_content_precedence=response>raw_snippet>request",
        "captured_at": captured_at,
    }
    canonical_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope_hash = hashlib.sha256(canonical_bytes).hexdigest()
    ev_size = len(canonical_bytes)

    # C07 Fix: Atomic write to avoid partial or corrupted writes
    evidence_written = False
    try:
        evidence_dir = (run_dir / "evidence").resolve()
        evidence_file = (run_dir / rel_path).resolve()
        if not evidence_file.is_relative_to(evidence_dir):
            logger.error("Path traversal attempt detected for finding_id '%s'", finding_id)
            return {
                "evidence_hash": None,
                "evidence_size": 0,
                "evidence_file": None,
                "evidence_type": "traversal_rejected",
                "evidence_hash_type": "error",
                "evidence_timestamp": _utc_now(),
                "evidence_intact": False,
            }
        evidence_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("wb", dir=evidence_dir, delete=False) as tf:
            tf.write(canonical_bytes)
            tf.flush()
            os.fsync(tf.fileno())
            temp_path = Path(tf.name)
        temp_path.replace(evidence_file)

        # Write metadata sidecar atomically
        meta_file = (evidence_dir / f"{safe_finding_id}_meta.json").resolve()
        meta_bytes = json.dumps(
            {
                "finding_id": safe_finding_id,
                "title": envelope["title"],
                "evidence_hash": ev_hash,
                "evidence_envelope_hash": envelope_hash,
                "evidence_size": ev_size,
                "evidence_type": envelope["evidence_type"],
                "evidence_file": rel_path,
                "captured_at": captured_at,
                "envelope": envelope,
            },
            indent=2,
        ).encode("utf-8")
        with tempfile.NamedTemporaryFile("wb", dir=evidence_dir, delete=False) as tf:
            tf.write(meta_bytes)
            tf.flush()
            os.fsync(tf.fileno())
            temp_meta = Path(tf.name)
        temp_meta.replace(meta_file)

        evidence_written = evidence_file.is_file() and evidence_file.stat().st_size == ev_size
    except Exception as exc:
        logger.warning("Failed to persist evidence artifact for %s: %s", finding_id, exc)
        evidence_written = False

    if not evidence_written:
        return {
            "evidence_hash": ev_hash,
            "evidence_size": 0,
            "evidence_file": None,
            "evidence_type": evidence_type,
            "evidence_hash_type": "authentic_sha256",
            "evidence_timestamp": captured_at,
            "evidence_intact": False,
        }

    return {
        "evidence_hash": ev_hash,
        "evidence_envelope_hash": envelope_hash,
        "evidence_size": ev_size,
        "evidence_file": rel_path,
        "evidence_type": evidence_type,
        "evidence_hash_type": "authentic_sha256",
        "evidence_timestamp": captured_at,
        "evidence_intact": True,
    }


def verify_evidence_integrity(run_dir: Path, finding: dict[str, Any]) -> dict[str, Any]:
    """Verify evidence content, canonical envelope, and metadata consistency.

    Identifies:
    - 'intact': Authentic content, envelope, and metadata all match.
    - 'modified': Evidence file exists but hash differs (tampering/corruption).
    - 'metadata_modified': Evidence bytes are intact but the sidecar disagrees
      with the canonical envelope.
    - 'metadata_missing': Evidence exists but its required sidecar is absent.
    - 'legacy_synthetic': Legacy historical run with synthetic string hash (no genuine capture on disk).
    - 'missing': Stated evidence file is missing.
    """
    finding_id = finding.get("id", "")
    title = finding.get("title", "")
    recorded_hash = finding.get("evidence_hash")
    rel_file = finding.get("evidence_file")

    if not recorded_hash:
        return {
            "status": "missing",
            "evidence_intact": False,
            "message": "No evidence hash recorded for finding.",
        }

    # Check if this matches a legacy synthetic hash
    if is_legacy_synthetic_hash(finding_id, title, recorded_hash):
        return {
            "status": "legacy_synthetic",
            "evidence_intact": False,
            "recorded_hash": recorded_hash,
            "message": "Historical synthetic hash (SHA-256 of finding ID and title). Original evidence capture absent.",
        }

    if not rel_file:
        # Check standard default evidence path
        candidate_rel = f"evidence/{finding_id}_evidence.txt"
        if (run_dir / candidate_rel).is_file():
            rel_file = candidate_rel
        else:
            return {
                "status": "missing",
                "evidence_intact": False,
                "recorded_hash": recorded_hash,
                "message": f"Evidence artifact file reference missing for {finding_id}.",
            }

    evidence_root = (run_dir / "evidence").resolve()
    ev_path = (run_dir / str(rel_file)).resolve()
    if not ev_path.is_relative_to(evidence_root):
        return {
            "status": "modified",
            "evidence_intact": False,
            "recorded_hash": recorded_hash,
            "evidence_file": str(rel_file),
            "message": "Evidence artifact path escapes the evidence directory.",
        }
    if not ev_path.is_file():
        return {
            "status": "missing",
            "evidence_intact": False,
            "recorded_hash": recorded_hash,
            "evidence_file": str(rel_file),
            "message": f"Evidence artifact file '{rel_file}' not found on disk.",
        }

    try:
        actual_bytes = ev_path.read_bytes()
        actual_envelope_hash = hashlib.sha256(actual_bytes).hexdigest()
        try:
            env_data = json.loads(actual_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            env_data = None
        if isinstance(env_data, dict):
            primary_hash = _envelope_primary_hash(env_data)
            if primary_hash.lower() != str(recorded_hash).lower():
                return {
                    "status": "modified",
                    "evidence_intact": False,
                    "expected_hash": recorded_hash,
                    "actual_hash": primary_hash,
                    "evidence_file": str(rel_file),
                    "message": "Primary evidence content hash mismatch.",
                }
            recorded_envelope_hash = finding.get("evidence_envelope_hash")
            if (
                recorded_envelope_hash
                and actual_envelope_hash.lower() != str(recorded_envelope_hash).lower()
            ):
                return {
                    "status": "modified",
                    "evidence_intact": False,
                    "expected_hash": recorded_envelope_hash,
                    "actual_hash": actual_envelope_hash,
                    "evidence_file": str(rel_file),
                    "message": "Canonical evidence envelope hash mismatch.",
                }
            meta_path = ev_path.parent / f"{env_data.get('finding_id', '')}_meta.json"
            if not meta_path.is_file():
                return {
                    "status": "metadata_missing",
                    "evidence_intact": False,
                    "evidence_artifact_intact": True,
                    "evidence_hash": primary_hash,
                    "evidence_file": str(rel_file),
                    "message": "Evidence sidecar metadata is missing.",
                }
            try:
                metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                metadata = None
            expected_metadata = _expected_metadata(
                env_data, str(rel_file), len(actual_bytes), actual_envelope_hash
            )
            if metadata != expected_metadata:
                return {
                    "status": "metadata_modified",
                    "evidence_intact": False,
                    "evidence_artifact_intact": True,
                    "evidence_hash": primary_hash,
                    "evidence_file": str(rel_file),
                    "message": "Evidence artifact is intact but its metadata sidecar differs from the canonical envelope.",
                }
            return {
                "status": "intact",
                "evidence_intact": True,
                "evidence_hash": primary_hash,
                "evidence_envelope_hash": actual_envelope_hash,
                "evidence_size": len(actual_bytes),
                "evidence_file": str(rel_file),
            }
        return {
            "status": "modified",
            "evidence_intact": False,
            "expected_hash": recorded_hash,
            "actual_hash": actual_envelope_hash,
            "evidence_file": str(rel_file),
            "message": "Cryptographic hash mismatch. Evidence artifact has been modified or corrupted.",
        }
    except Exception as exc:
        return {
            "status": "error",
            "evidence_intact": False,
            "message": f"Error reading evidence artifact: {exc}",
        }
