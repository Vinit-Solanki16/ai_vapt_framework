"""Pure-Python AI-VAPT 2.0 multi-domain static security analyzers (SAST, Secrets, Container, IaC, Mobile, Binary Hardening).

Designed for zero external binary dependencies on GitHub Codespaces (4 vCPU / 16 GB RAM)
while integrating cleanly with Strix's GAP-1 scoring, SHA-256 evidence digests, and fail-closed scope guard.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AppSecFinding:
    finding_id: str
    domain: str
    title: str
    severity: str
    cvss: float
    cwe_id: str
    location: str
    excerpt: str
    remediation: str
    evidence_sha256: str
    verification_status: str = "confirmed"


@dataclass(frozen=True)
class BinaryHardeningReport:
    file_name: str
    file_format: str
    architecture: str
    bitness: str
    sha256: str
    shannon_entropy: float
    pie_or_aslr: str
    nx_or_dep: str
    relro: str
    stack_canary: str
    code_signature: str
    dangerous_symbols: list[str] = field(default_factory=list)


_TEXT_RULES: tuple[tuple[str, str, str, float, str, str, re.Pattern[str]], ...] = (
    (
        "source_code",
        "Dynamic SQL Query Construction",
        "critical",
        9.1,
        "CWE-89",
        "Use parameterized queries / prepared statements instead of string interpolation.",
        re.compile(r"\b(?:execute|query)\s*\(\s*(?:f[\"']|`[^`]*\$\{)", re.IGNORECASE),
    ),
    (
        "source_code",
        "OS Command Execution with Shell Interpretation",
        "critical",
        9.4,
        "CWE-78",
        "Use argument arrays with shell=False and strict allowlist validation.",
        re.compile(
            r"subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|os\.system\s*\(", re.IGNORECASE
        ),
    ),
    (
        "source_code",
        "Unsafe Deserialization (pickle / yaml.load)",
        "critical",
        9.0,
        "CWE-502",
        "Use yaml.safe_load() or strict JSON schema validation.",
        re.compile(r"\b(?:pickle\.loads?|yaml\.load\s*\([^)]*(?!SafeLoader))", re.IGNORECASE),
    ),
    (
        "source_code",
        "Hardcoded Secret or Credential Material",
        "critical",
        9.3,
        "CWE-798",
        "Rotate exposed credentials immediately and inject via environment variables or secret vault.",
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{24,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
        ),
    ),
    (
        "container_supply_chain",
        "Container Running as Root or Unpinned :latest Tag",
        "high",
        7.3,
        "CWE-250",
        "Pin base images by digest and configure a non-root USER instruction.",
        re.compile(
            r"^\s*FROM\s+\S+:latest\b|privileged\s*:\s*true|/var/run/docker\.sock", re.IGNORECASE
        ),
    ),
    (
        "cloud_iac",
        "Overly Permissive Cloud Network or IAM Policy",
        "critical",
        9.1,
        "CWE-284",
        "Restrict CIDR ranges, enable encryption at rest, and apply least-privilege IAM.",
        re.compile(
            r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"|acl\s*=\s*"public-read"|Action"\s*:\s*"\*"',
            re.IGNORECASE,
        ),
    ),
    (
        "mobile_app",
        "Insecure Mobile Manifest / Transport Setting",
        "high",
        7.4,
        "CWE-319",
        "Disable debuggable builds, cleartext HTTP traffic, and global iOS ATS bypasses.",
        re.compile(
            r'android:debuggable\s*=\s*"true"|usesCleartextTraffic\s*=\s*"true"|NSAllowsArbitraryLoads',
            re.IGNORECASE,
        ),
    ),
    (
        "devsecops",
        "Insecure CI/CD Workflow Permission or Script Injection",
        "high",
        8.5,
        "CWE-78",
        "Scope GITHUB_TOKEN to read-only and bind event fields via intermediate env vars.",
        re.compile(
            r"permissions\s*:\s*write-all|\$\{\{\s*github\.event\.(?:issue|pull_request)\.",
            re.IGNORECASE,
        ),
    ),
)

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (
        re.compile(
            r"\b(?:sk-or-v1-[A-Za-z0-9]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)


def redact_sensitive_text(text: str) -> tuple[str, int]:
    """Redact credentials and email PII prior to external AI provider transmission."""
    redacted = text
    count = 0
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted, n = pattern.subn(replacement, redacted)
        count += n
    return redacted, count


def _evidence_digest(location: str, excerpt: str) -> str:
    return hashlib.sha256(f"{location}|{excerpt}".encode()).hexdigest()


def analyze_text_artifact(file_name: str, text: str) -> list[AppSecFinding]:
    """Run deterministic multi-domain static rules across a single text artifact."""
    findings: list[AppSecFinding] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        for domain, title, severity, cvss, cwe_id, remediation, regex in _TEXT_RULES:
            if regex.search(line):
                excerpt = line.strip()[:300]
                loc = f"{file_name}:{idx}"
                digest = _evidence_digest(loc, excerpt)
                findings.append(
                    AppSecFinding(
                        finding_id=f"PY-{digest[:8].upper()}",
                        domain=domain,
                        title=title,
                        severity=severity,
                        cvss=cvss,
                        cwe_id=cwe_id,
                        location=loc,
                        excerpt=excerpt,
                        remediation=remediation,
                        evidence_sha256=digest,
                    )
                )
    return findings


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def analyze_binary_bytes(file_name: str, data: bytes) -> BinaryHardeningReport:
    """Static defensive hardening & integrity analysis of ELF/PE/Mach-O headers without execution."""
    sha256 = hashlib.sha256(data).hexdigest()
    entropy = _shannon_entropy(data)
    ascii_text = data.decode("latin-1", errors="ignore")
    dangerous = [
        s
        for s in ("strcpy", "strcat", "gets", "sprintf", "system")
        if re.search(rf"\b{s}\b", ascii_text)
    ]

    file_format = "Unknown"
    arch = "Unknown"
    bitness = "Unknown"
    pie_aslr = "unknown"
    nx_dep = "unknown"
    relro = "n/a"
    canary = (
        "detected"
        if "__stack_chk_fail" in ascii_text or "__security_cookie" in ascii_text
        else "not_detected"
    )
    code_sig = "unknown"

    if len(data) >= 20 and data[:4] == b"\x7fELF":
        file_format = "ELF"
        is64 = data[4] == 2
        bitness = "64-bit" if is64 else "32-bit"
        endian = "<" if data[5] == 1 else ">"
        e_type, e_machine = struct.unpack(f"{endian}HH", data[16:20])
        arch = {62: "x86_64", 183: "ARM64", 3: "x86", 40: "ARM"}.get(e_machine, hex(e_machine))
        pie_aslr = "enabled" if e_type == 3 else ("disabled" if e_type == 2 else "unknown")
        relro = "partial" if b"GNU_RELRO" in data else "none"
        nx_dep = "enabled" if b"GNU_STACK" in data else "unknown"
    elif len(data) >= 64 and data[:2] == b"MZ":
        file_format = "PE"
        pe_off = struct.unpack("<I", data[60:64])[0]
        if pe_off + 24 < len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
            machine = struct.unpack("<H", data[pe_off + 4 : pe_off + 6])[0]
            arch = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "ARM64"}.get(machine, hex(machine))
            opt = pe_off + 24
            if opt + 72 <= len(data):
                magic = struct.unpack("<H", data[opt : opt + 2])[0]
                bitness = "64-bit" if magic == 0x20B else "32-bit"
                dll_chars = struct.unpack("<H", data[opt + 70 : opt + 72])[0]
                pie_aslr = "enabled" if (dll_chars & 0x0040) else "disabled"
                nx_dep = "enabled" if (dll_chars & 0x0100) else "disabled"
                code_sig = "absent"

    return BinaryHardeningReport(
        file_name=file_name,
        file_format=file_format,
        architecture=arch,
        bitness=bitness,
        sha256=sha256,
        shannon_entropy=entropy,
        pie_or_aslr=pie_aslr,
        nx_or_dep=nx_dep,
        relro=relro,
        stack_canary=canary,
        code_signature=code_sig,
        dangerous_symbols=dangerous,
    )
