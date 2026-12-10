"""Unit tests for AI-VAPT 2.0 Python parity static AppSec scanner."""

from __future__ import annotations

import struct

from strix.core.appsec import (
    analyze_binary_bytes,
    analyze_text_artifact,
    redact_sensitive_text,
)


def test_python_static_text_rules_detect_sast_iac_container_and_ci() -> None:
    sample = "\n".join(
        [
            'cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
            "FROM python:latest",
            'cidr_blocks = ["0.0.0.0/0"]',
            "permissions: write-all",
            'android:debuggable="true"',
        ]
    )
    findings = analyze_text_artifact("sample_bundle.txt", sample)
    domains = {f.domain for f in findings}
    assert "source_code" in domains
    assert "container_supply_chain" in domains
    assert "cloud_iac" in domains
    assert "devsecops" in domains
    assert "mobile_app" in domains
    assert all(len(f.evidence_sha256) == 64 for f in findings)


def test_python_confidentiality_redaction() -> None:
    raw = "AWS_KEY=AKIAIOSFODNN7EXAMPLE contact=lead@example.org"
    redacted, count = redact_sensitive_text(raw)
    assert count == 2
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "lead@example.org" not in redacted


def test_python_binary_elf_hardening_parser() -> None:
    buf = bytearray(256)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    struct.pack_into("<HH", buf, 16, 2, 62)  # ET_EXEC (non-PIE), x86_64
    buf[120:130] = b"strcpy\x00xxx"
    report = analyze_binary_bytes("test.elf", bytes(buf))
    assert report.file_format == "ELF"
    assert report.architecture == "x86_64"
    assert report.pie_or_aslr == "disabled"
    assert "strcpy" in report.dangerous_symbols
