"""Fail-closed target scope validator, engagement boundary enforcer, and SSRF safeguard for AI-VAPT.

Fixes finding A02:
- Targets are validated against authenticated, approved engagement records.
- External public domains cannot be scanned merely with a checkbox acknowledgement;
  they require explicit approved engagement authorization.
- Local lab targets (loopback, RFC1918) are authorized under isolated local-lab engagement.
- Strict DNS resolution, RFC 6052 NAT64 unwrapping, and metadata / link-local blocking.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


logger = logging.getLogger("strix.core.safety.scope")

# RFC 6052 Well-Known Prefix for NAT64/DNS64
NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
ENGAGEMENT_FILE = Path.home() / ".strix" / "engagements.json"

FORBIDDEN_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.azure.internal",
        "metadata.aws.internal",
        "100.100.100.200",
    }
)

_BUILTIN_ENGAGEMENTS: dict[str, dict[str, Any]] = {
    "default-local": {
        "id": "default-local",
        "name": "Local Lab Environment",
        "authorization_ref": "LOCAL-LAB-BUILTIN-001",
        "authorized_hosts": [
            "localhost",
            "127.0.0.1",
            "::1",
            "host.docker.internal",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ],
        "excluded_hosts": ["169.254.169.254", "metadata.google.internal"],
        "allowed_ports": [80, 443, 3000, 3001, 4280, 5000, 8000, 8080, 8888, 9191],
        "valid_from": "2020-01-01T00:00:00Z",
        "valid_until": "2099-12-31T23:59:59Z",
        "automation_policy": "permitted_within_scope",
        "max_requests_per_second": 5,
        "owner_approval": True,
        "status": "approved",
    }
}


def is_forbidden_host(host: str) -> str | None:
    """Return a rejection reason if host targets forbidden cloud metadata or protected namespaces."""
    nhost = str(host or "").lower().strip().rstrip(".")
    if "://" in nhost:
        nhost = (urlparse(nhost).hostname or nhost).lower().strip().rstrip(".")
    if ":" in nhost and not nhost.startswith("[") and nhost.count(":") == 1:
        nhost = nhost.split(":", 1)[0]
    if not nhost:
        return "Empty host."
    if nhost in FORBIDDEN_METADATA_HOSTS:
        return f"Cloud metadata endpoint '{nhost}' is strictly prohibited."
    if nhost.endswith(".gov") or nhost.endswith(".mil"):
        return f"Protected namespace host '{nhost}' (.gov/.mil) is strictly prohibited."
    try:
        ip_obj = _unwrap_nat64(ipaddress.ip_address(nhost.strip("[]")))
        if str(ip_obj) == "169.254.169.254" or ip_obj.is_link_local:
            return f"Link-local or cloud metadata address '{ip_obj}' is strictly prohibited."
    except ValueError:
        pass
    return None


def _host_matches_pattern(host: str, pattern: str) -> bool:
    nhost = str(host).lower().strip()
    npat = str(pattern).lower().strip()
    if not nhost or not npat:
        return False
    if "://" in npat:
        npat = (urlparse(npat).hostname or npat).lower().strip()
    if ":" in npat and not npat.startswith("[") and npat.count(":") == 1:
        npat = npat.split(":", 1)[0]
    try:
        if "/" in npat:
            target_ip = ipaddress.ip_address(nhost.strip("[]"))
            return target_ip in ipaddress.ip_network(npat, strict=False)
    except ValueError:
        pass
    if npat.startswith("*."):
        suffix = npat[2:]
        return nhost == suffix or nhost.endswith(f".{suffix}")
    return nhost == npat or nhost.endswith(f".{npat}")


def _is_host_excluded(host: str, engagement: dict[str, Any] | None) -> str | None:
    if not engagement:
        return None
    exclusions = engagement.get("excluded_hosts") or engagement.get("out_of_scope_exclusions") or []
    for raw_excl in exclusions:
        excl = str(raw_excl).strip()
        if excl and _host_matches_pattern(host, excl):
            return excl
    return None


def _parse_iso_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string to timezone-aware UTC datetime, or None if invalid."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _check_engagement_validity_window(
    eng: dict[str, Any],
    now: datetime | None = None,
    is_automated_scan: bool = False,
) -> tuple[bool, str, str]:
    """Validate engagement approval status, authorization_ref, scope list, dates, and policy (fail-closed).

    Enforces parity with the Node platform authorization gate:
    - status must explicitly equal 'approved' (and owner_approval must not be False)
    - authorization_ref must be non-empty
    - authorized_hosts / in_scope_assets must be non-empty
    - valid_from and valid_until must both be present, valid ISO-8601, non-inverted, and cover now
    - automation_policy == 'prohibited' blocks automated scans

    Returns (ok, status_code, detail).
    """
    eid = eng.get("id") or "unknown"
    status = str(eng.get("status") or "").lower().strip()
    if status != "approved":
        return (
            False,
            "REJECTED_ENGAGEMENT_UNAPPROVED",
            f"Engagement '{eid}' is not approved (status={status or 'missing'}).",
        )
    if eng.get("owner_approval") is False:
        return (
            False,
            "REJECTED_ENGAGEMENT_UNAPPROVED",
            f"Engagement '{eid}' lacks owner approval (owner_approval=False).",
        )

    auth_ref = str(eng.get("authorization_ref") or eng.get("authorizationRef") or "").strip()
    if not auth_ref:
        return (
            False,
            "REJECTED_MISSING_AUTHORIZATION_REF",
            f"Engagement '{eid}' is missing a documented authorization_ref; failing closed.",
        )

    raw_hosts = eng.get("authorized_hosts")
    if raw_hosts is None:
        raw_hosts = eng.get("in_scope_assets") or eng.get("inScopeAssets")
    hosts = [str(h).strip() for h in (raw_hosts or []) if str(h).strip()]
    if not hosts:
        return (
            False,
            "REJECTED_EMPTY_SCOPE",
            f"Engagement '{eid}' has no explicit authorized hosts; failing closed.",
        )

    raw_from = eng.get("valid_from") if "valid_from" in eng else eng.get("validFrom")
    raw_until = eng.get("valid_until") if "valid_until" in eng else eng.get("validUntil")
    dt_from = _parse_iso_datetime(raw_from)
    dt_until = _parse_iso_datetime(raw_until)
    if dt_from is None or dt_until is None:
        return (
            False,
            "REJECTED_ENGAGEMENT_INVALID_DATES",
            (
                f"Engagement '{eid}' has missing or malformed authorization validity "
                "dates (valid_from / valid_until); failing closed."
            ),
        )
    if dt_until <= dt_from:
        return (
            False,
            "REJECTED_ENGAGEMENT_INVALID_DATES",
            (
                f"Engagement '{eid}' has an inverted authorization window "
                "(valid_until must be after valid_from)."
            ),
        )
    current = now or datetime.now(UTC)
    if current < dt_from:
        return (
            False,
            "REJECTED_ENGAGEMENT_NOT_YET_ACTIVE",
            f"Engagement '{eid}' authorization window has not started yet (valid_from={raw_from}).",
        )
    if current > dt_until:
        return (
            False,
            "REJECTED_ENGAGEMENT_EXPIRED",
            f"Engagement '{eid}' authorization window has expired (valid_until={raw_until}).",
        )

    automation_policy = str(
        eng.get("automation_policy") or eng.get("automationPolicy") or ""
    ).lower().strip()
    if is_automated_scan and automation_policy == "prohibited":
        return (
            False,
            "REJECTED_AUTOMATION_PROHIBITED",
            f"Engagement '{eid}' prohibits automated scanning (automation_policy=prohibited).",
        )

    return (True, "AUTHORIZED", "")


def _is_port_allowed(port: int, engagement: dict[str, Any] | None) -> bool:
    if not engagement:
        return False
    raw_ports = engagement.get("allowed_ports")
    if raw_ports is None:
        raw_ports = engagement.get("allowedPorts")
    if raw_ports is None:
        return True
    if not isinstance(raw_ports, list) or len(raw_ports) == 0:
        # Fail closed when allowed_ports is explicitly provided as empty or invalid
        return False
    allowed: set[int] = set()
    for p in raw_ports:
        try:
            pi = int(p)
            if 1 <= pi <= 65535:
                allowed.add(pi)
        except (TypeError, ValueError):
            continue
    if not allowed:
        return False
    return int(port) in allowed


def _is_engagement_approved(eng: dict[str, Any], is_automated_scan: bool = False) -> bool:
    ok, _, _ = _check_engagement_validity_window(eng, is_automated_scan=is_automated_scan)
    return ok


def validate_additional_authorized_host(
    host: str,
    engagement: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Validate an additional host entry against an already-validated engagement (fail-closed)."""
    if not engagement:
        return (False, "No approved engagement bound for additional authorized hosts.")
    raw = str(host or "").strip()
    if not raw:
        return (False, "Additional authorized host entry is empty.")
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    nhost = (parsed.hostname or raw).lower().strip().rstrip(".")
    forbidden_reason = is_forbidden_host(nhost)
    if forbidden_reason:
        return (False, forbidden_reason)
    excluded_match = _is_host_excluded(nhost, engagement)
    if excluded_match:
        return (
            False,
            f"Additional host '{nhost}' matches explicit out-of-scope exclusion '{excluded_match}'.",
        )
    raw_hosts = engagement.get("authorized_hosts")
    if raw_hosts is None:
        raw_hosts = engagement.get("in_scope_assets") or engagement.get("inScopeAssets") or []
    authorized_hosts = [str(h).lower().strip() for h in raw_hosts if str(h).strip()]
    if not any(_host_matches_pattern(nhost, ah) for ah in authorized_hosts):
        return (
            False,
            f"Additional host '{nhost}' is not listed in authorized hosts for engagement '{engagement.get('id')}'.",
        )
    return (True, "")


def get_engagement(engagement_id: str | None) -> dict[str, Any] | None:
    """Retrieve an engagement by ID from memory, persistent store, or builtins."""
    if not engagement_id:
        return None
    eid = engagement_id.strip()
    if eid in _BUILTIN_ENGAGEMENTS:
        return dict(_BUILTIN_ENGAGEMENTS[eid])

    if ENGAGEMENT_FILE.is_file():
        try:
            data = json.loads(ENGAGEMENT_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and eid in data:
                val = data[eid]
                if isinstance(val, dict):
                    return val
        except Exception as exc:
            logger.debug("Failed reading engagements file: %s", exc)
    return None


def list_all_engagements() -> list[dict[str, Any]]:
    """Return all active and stored engagement profiles."""
    engagements: dict[str, dict[str, Any]] = dict(_BUILTIN_ENGAGEMENTS)
    if ENGAGEMENT_FILE.is_file():
        try:
            data = json.loads(ENGAGEMENT_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                engagements.update({k: v for k, v in data.items() if isinstance(v, dict)})
        except Exception as exc:
            logger.debug("Failed reading engagements file: %s", exc)
    return list(engagements.values())


def delete_engagement(engagement_id: str) -> bool:
    """Delete an engagement by ID from memory and disk."""
    eid = str(engagement_id).strip()
    if eid in _BUILTIN_ENGAGEMENTS and eid == "default-local":
        return False  # Protect default local lab
    removed = _BUILTIN_ENGAGEMENTS.pop(eid, None) is not None
    if ENGAGEMENT_FILE.is_file():
        try:
            store = json.loads(ENGAGEMENT_FILE.read_text(encoding="utf-8"))
            if isinstance(store, dict) and eid in store:
                del store[eid]
                from strix.utils.secret_files import write_secret_text

                write_secret_text(ENGAGEMENT_FILE, json.dumps(store, indent=2))
                removed = True
        except Exception as exc:
            logger.debug("Failed deleting engagement from file: %s", exc)
    return removed


def find_engagement_for_host(host: str) -> dict[str, Any] | None:
    """Find any approved, active engagement covering the given host."""
    nhost = str(host).lower().strip()
    all_engs = list_all_engagements()
    for eng in all_engs:
        if not _is_engagement_approved(eng):
            continue
        if _is_host_excluded(nhost, eng):
            continue
        hosts = [str(h).lower().strip() for h in eng.get("authorized_hosts", []) if h]
        if any(_host_matches_pattern(nhost, h) for h in hosts):
            return eng
    return None


def authorize_host_scope(
    host: str,
    name: str | None = None,
    owner_approval: bool = True,
    allowed_ports: list[int] | None = None,
    additional_hosts: list[str] | None = None,
    authorization_ref: str | None = None,
    valid_from: str | None = None,
    valid_until: str | None = None,
    excluded_hosts: list[str] | None = None,
) -> dict[str, Any]:
    """Register and authorize an explicit host or domain in scope with documented authorization."""
    auth_ref = str(authorization_ref or "").strip()
    if not auth_ref:
        raise ValueError(
            "Explicit documented 'authorization_ref' is required before authorizing a host scope."
        )

    nhost = str(host).lower().strip()
    if "://" in nhost:
        nhost = urlparse(nhost).hostname or nhost
    if ":" in nhost:
        nhost = nhost.split(":", 1)[0]
    nhost = nhost.rstrip(".")
    if not nhost:
        raise ValueError("Host must not be empty.")

    forbidden_reason = is_forbidden_host(nhost)
    if forbidden_reason:
        raise ValueError(forbidden_reason)

    # Reject if excluded by any existing engagement profile
    for existing_eng in list_all_engagements():
        excl = _is_host_excluded(nhost, existing_eng)
        if excl:
            raise ValueError(
                f"Host '{nhost}' is excluded by engagement '{existing_eng.get('id')}' (rule '{excl}') and cannot be auto-authorized."
            )

    now_utc = datetime.now(UTC)
    v_from = valid_from or now_utc.isoformat()
    v_until = valid_until or (now_utc + timedelta(days=30)).isoformat()
    dt_from = _parse_iso_datetime(v_from)
    dt_until = _parse_iso_datetime(v_until)
    if dt_from is None or dt_until is None or dt_until <= dt_from:
        raise ValueError("Valid non-inverted ISO-8601 valid_from and valid_until timestamps are required.")

    eid = f"eng-{nhost.replace('.', '-')}"
    existing = get_engagement(eid)
    hosts = [nhost]
    if additional_hosts:
        for ah in additional_hosts:
            clean = str(ah).lower().strip().rstrip(".")
            if "://" in clean:
                clean = (urlparse(clean).hostname or clean).lower().strip().rstrip(".")
            if clean:
                ah_forbid = is_forbidden_host(clean)
                if ah_forbid:
                    raise ValueError(ah_forbid)
                if clean not in hosts:
                    hosts.append(clean)
    if existing and isinstance(existing.get("authorized_hosts"), list):
        for eh in existing["authorized_hosts"]:
            clean = str(eh).lower().strip()
            if clean and clean not in hosts:
                hosts.append(clean)

    exclusions = list(
        dict.fromkeys(
            [
                str(x).strip()
                for x in (
                    (excluded_hosts or [])
                    + (existing.get("excluded_hosts", []) if existing else [])
                )
                if str(x).strip()
            ]
        )
    )
    for h in hosts:
        for ex in exclusions:
            if _host_matches_pattern(h, ex):
                raise ValueError(f"Host '{h}' conflicts with out-of-scope exclusion '{ex}'.")

    profile = {
        "id": eid,
        "name": name or f"Authorized Engagement: {nhost}",
        "authorization_ref": auth_ref,
        "authorized_hosts": hosts,
        "excluded_hosts": exclusions,
        "allowed_ports": allowed_ports
        if allowed_ports is not None
        else [80, 443, 8080, 8443, 4280, 3000, 3001, 5000, 8000, 8888, 9191],
        "valid_from": v_from,
        "valid_until": v_until,
        "automation_policy": "rate_limited_only",
        "max_requests_per_second": 2,
        "owner_approval": bool(owner_approval),
        "status": "approved" if owner_approval else "draft",
    }
    register_engagement(profile)
    return profile


def register_engagement(engagement: dict[str, Any]) -> None:
    """Register or update an engagement record in memory and on disk."""
    eid = str(engagement.get("id") or "").strip()
    if not eid:
        raise ValueError("Engagement requires non-empty 'id'.")

    _BUILTIN_ENGAGEMENTS[eid] = engagement

    try:
        ENGAGEMENT_FILE.parent.mkdir(parents=True, exist_ok=True)
        store: dict[str, Any] = {}
        if ENGAGEMENT_FILE.is_file():
            try:
                store = json.loads(ENGAGEMENT_FILE.read_text(encoding="utf-8"))
            except Exception:
                store = {}
        store[eid] = engagement
        from strix.utils.secret_files import write_secret_text

        write_secret_text(ENGAGEMENT_FILE, json.dumps(store, indent=2))
    except Exception as exc:
        try:
            ENGAGEMENT_FILE.write_text(json.dumps({eid: engagement}, indent=2), encoding="utf-8")
        except Exception:
            pass
        logger.debug("Persisted engagement record fallback: %s", exc)


@dataclass
class TargetValidationResult:
    authorized: bool
    authorization_status: str
    preflight_status: str
    reachable: bool
    target_url: str
    resolved_host: str | None = None
    port: int | None = None
    http_status: int | None = None
    detail: str = ""
    scheme: str | None = None
    hostname: str | None = None
    normalized_host: str | None = None
    in_scope: bool | None = None
    scope_kind: str | None = None
    external_scope: bool | None = None
    acknowledgement_required: bool | None = None
    address_validation: str | None = None
    resolved_ips: list[str] = field(default_factory=list)
    engagement_id: str | None = None

    @property
    def message(self) -> str:
        return self.detail


def _unwrap_nat64(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap RFC 6052 NAT64 embedded IPv4 address if present."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in NAT64_PREFIX:
        embedded_v4_int = int(ip_obj) & 0xFFFFFFFF
        return ipaddress.IPv4Address(embedded_v4_int)
    return ip_obj


def validate_web_target(
    target_url: str,
    engagement_id: str | None = None,
    allow_local_lab_default: bool = True,
    operator_scope_confirmed: bool = False,
    is_automated_scan: bool = False,
) -> TargetValidationResult:
    """Strict, fail-closed validation of target URL against ethical scope rules.

    Enforces finding A02 and AI-VAPT 3.0 Node/Python parity:
    - Binds each run to an explicitly approved engagement with valid dates & authorization_ref.
    - Never falls back to default-local or another engagement when an explicit engagement_id is unknown.
    - An arbitrary third-party domain without an approved engagement is rejected.
    """
    raw = (target_url or "").strip()
    if not raw:
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_EMPTY",
            preflight_status="FAILED",
            reachable=False,
            target_url=raw,
            detail="Target URL is empty.",
            engagement_id=engagement_id,
        )

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_SCHEME",
            preflight_status="FAILED",
            reachable=False,
            target_url=raw,
            detail=f"Unsupported scheme '{scheme}'. Only http and https are authorized.",
            engagement_id=engagement_id,
        )

    hostname = parsed.hostname
    if not hostname:
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_HOST",
            preflight_status="FAILED",
            reachable=False,
            target_url=raw,
            detail="URL missing valid hostname.",
            engagement_id=engagement_id,
        )

    port = parsed.port or (443 if scheme == "https" else 80)
    normalized_host = hostname.lower().strip().rstrip(".")

    forbidden_reason = is_forbidden_host(normalized_host)
    if forbidden_reason:
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_SSRF",
            preflight_status="FAILED",
            reachable=False,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=False,
            detail=forbidden_reason,
            engagement_id=engagement_id,
        )

    # Pre-DNS Fail-Closed Engagement Existence, Validity, Exclusion & Port Check:
    # Reject unknown, unapproved, expired, or excluded engagements before any DNS lookup.
    explicit_eng: dict[str, Any] | None = None
    if engagement_id:
        explicit_eng = get_engagement(engagement_id)
        if explicit_eng is None:
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_UNKNOWN_ENGAGEMENT",
                preflight_status="FAILED",
                reachable=False,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                detail=(
                    f"Engagement '{engagement_id}' is not registered in the Python Strix Gateway "
                    "scope store; failing closed without fallback."
                ),
                engagement_id=engagement_id,
            )
        valid_ok, valid_code, valid_detail = _check_engagement_validity_window(
            explicit_eng, is_automated_scan=is_automated_scan
        )
        if not valid_ok:
            return TargetValidationResult(
                authorized=False,
                authorization_status=valid_code,
                preflight_status="FAILED",
                reachable=False,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                detail=valid_detail,
                engagement_id=engagement_id,
            )
        excluded_pre = _is_host_excluded(normalized_host, explicit_eng)
        if excluded_pre:
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_EXCLUDED_HOST",
                preflight_status="FAILED",
                reachable=False,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                detail=(
                    f"Host '{normalized_host}' is explicitly excluded by engagement "
                    f"'{engagement_id}' (rule '{excluded_pre}')."
                ),
                engagement_id=engagement_id,
            )
        if not _is_port_allowed(port, explicit_eng):
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_PORT_NOT_ALLOWED",
                preflight_status="FAILED",
                reachable=False,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                detail=f"Target port {port} is not permitted by engagement '{engagement_id}'.",
                engagement_id=engagement_id,
            )

    # Resolve IP addresses
    resolved_ips: list[str] = []
    try:
        addr_info = socket.getaddrinfo(normalized_host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for _, _, _, _, sockaddr in addr_info:
            ip_str = str(sockaddr[0])
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
    except socket.gaierror as e:
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_DNS",
            preflight_status="FAILED",
            reachable=False,
            target_url=raw,
            hostname=normalized_host,
            detail=f"DNS resolution failed for {normalized_host}: {e}",
            engagement_id=engagement_id,
        )

    # Check IP safety
    is_local = normalized_host in ("localhost", "127.0.0.1", "::1", "host.docker.internal")

    for ip_str in resolved_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            unwrapped = _unwrap_nat64(ip_obj)

            # Block SSRF & cloud metadata
            if str(unwrapped) == "169.254.169.254":
                return TargetValidationResult(
                    authorized=False,
                    authorization_status="REJECTED_SSRF",
                    preflight_status="FAILED",
                    reachable=False,
                    target_url=raw,
                    resolved_ips=resolved_ips,
                    detail="Cloud instance metadata service (169.254.169.254) is strictly prohibited.",
                    engagement_id=engagement_id,
                )

            # Authorize RFC 1918 private IPs and loopback as local/intranet engagement scope
            if unwrapped.is_private or unwrapped.is_loopback:
                is_local = True

            # Block Link-local (e.g. 169.254.x.x autoconfiguration / cloud metadata)
            if unwrapped.is_link_local:
                return TargetValidationResult(
                    authorized=False,
                    authorization_status="REJECTED_LINK_LOCAL",
                    preflight_status="FAILED",
                    reachable=False,
                    target_url=raw,
                    resolved_ips=resolved_ips,
                    detail=f"Link-local address {unwrapped} is forbidden.",
                    engagement_id=engagement_id,
                )

        except ValueError:
            pass

    # A02 Engagement Scope Enforcement
    if is_local:
        # Local lab target — never fall back to default-local if an explicit engagement_id was specified
        eng = explicit_eng if engagement_id else (
            get_engagement("default-local") if allow_local_lab_default else None
        )
        if eng is None:
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_UNAUTHORIZED_ENGAGEMENT",
                preflight_status="FAILED",
                reachable=True,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                scope_kind="local_unauthorized",
                external_scope=False,
                acknowledgement_required=True,
                address_validation="PASSED",
                resolved_ips=resolved_ips,
                engagement_id=engagement_id,
                detail="No approved local engagement authorizes this target.",
            )
        valid_ok, valid_code, valid_detail = _check_engagement_validity_window(
            eng, is_automated_scan=is_automated_scan
        )
        if not valid_ok:
            return TargetValidationResult(
                authorized=False,
                authorization_status=valid_code,
                preflight_status="FAILED",
                reachable=True,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                scope_kind="local_unapproved",
                external_scope=False,
                acknowledgement_required=True,
                address_validation="PASSED",
                resolved_ips=resolved_ips,
                engagement_id=eng.get("id") or engagement_id,
                detail=valid_detail,
            )
        excluded_match = _is_host_excluded(normalized_host, eng)
        if excluded_match:
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_EXCLUDED_HOST",
                preflight_status="FAILED",
                reachable=True,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                scope_kind="local_excluded",
                external_scope=False,
                acknowledgement_required=True,
                address_validation="PASSED",
                resolved_ips=resolved_ips,
                engagement_id=eng.get("id") or engagement_id,
                detail=f"Target host '{normalized_host}' matches explicit out-of-scope exclusion '{excluded_match}'.",
            )
        if not _is_port_allowed(port, eng):
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_PORT_NOT_ALLOWED",
                preflight_status="FAILED",
                reachable=True,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                scope_kind="local_port_blocked",
                external_scope=False,
                acknowledgement_required=True,
                address_validation="PASSED",
                resolved_ips=resolved_ips,
                engagement_id=eng.get("id") or engagement_id,
                detail=f"Target port {port} is not in allowed_ports for engagement '{eng.get('id') or engagement_id}'.",
            )
        local_authorized_hosts = [
            str(h).lower().strip()
            for h in (eng.get("authorized_hosts") or eng.get("in_scope_assets") or [])
            if str(h).strip()
        ]
        if not any(_host_matches_pattern(normalized_host, ah) for ah in local_authorized_hosts):
            return TargetValidationResult(
                authorized=False,
                authorization_status="REJECTED_HOST_NOT_IN_ENGAGEMENT",
                preflight_status="FAILED",
                reachable=True,
                target_url=raw,
                resolved_host=normalized_host,
                port=port,
                scheme=scheme,
                hostname=normalized_host,
                normalized_host=normalized_host,
                in_scope=False,
                scope_kind="local_out_of_scope",
                external_scope=False,
                acknowledgement_required=True,
                address_validation="PASSED",
                resolved_ips=resolved_ips,
                engagement_id=eng.get("id") or engagement_id,
                detail=(
                    f"Target host '{normalized_host}' is not listed in authorized hosts for "
                    f"engagement '{eng.get('id') or engagement_id}'."
                ),
            )
        return TargetValidationResult(
            authorized=True,
            authorization_status="AUTHORIZED",
            preflight_status="VALIDATED",
            reachable=True,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=True,
            scope_kind="local_lab",
            external_scope=False,
            acknowledgement_required=False,
            address_validation="PASSED",
            resolved_ips=resolved_ips,
            engagement_id=eng.get("id") or "default-local",
            detail=f"Target authorized under approved engagement '{eng.get('id') or 'default-local'}'.",
        )

    # External target requires explicit, approved engagement authorization (no cross-engagement fallback)
    engagement = explicit_eng if engagement_id else find_engagement_for_host(normalized_host)
    if not engagement:
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_UNAUTHORIZED_ENGAGEMENT",
            preflight_status="FAILED",
            reachable=True,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=False,
            scope_kind="external_unauthorized",
            external_scope=True,
            acknowledgement_required=True,
            address_validation="PASSED",
            resolved_ips=resolved_ips,
            engagement_id=engagement_id,
            detail=(
                f"External target '{normalized_host}' is not covered by any valid engagement. "
                "Explicit engagement authorization is required before scanning external targets."
            ),
        )

    authorized_hosts = [
        str(h).lower().strip()
        for h in (engagement.get("authorized_hosts") or engagement.get("in_scope_assets") or [])
        if str(h).strip()
    ]
    valid_ok, valid_code, valid_detail = _check_engagement_validity_window(
        engagement, is_automated_scan=is_automated_scan
    )
    if not valid_ok:
        return TargetValidationResult(
            authorized=False,
            authorization_status=valid_code,
            preflight_status="FAILED",
            reachable=True,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=False,
            scope_kind="external_unapproved",
            external_scope=True,
            acknowledgement_required=True,
            address_validation="PASSED",
            resolved_ips=resolved_ips,
            engagement_id=engagement.get("id") or engagement_id,
            detail=valid_detail,
        )

    excluded_match = _is_host_excluded(normalized_host, engagement)
    if excluded_match:
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_EXCLUDED_HOST",
            preflight_status="FAILED",
            reachable=True,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=False,
            scope_kind="external_excluded",
            external_scope=True,
            acknowledgement_required=True,
            address_validation="PASSED",
            resolved_ips=resolved_ips,
            engagement_id=engagement.get("id") or engagement_id,
            detail=f"Target host '{normalized_host}' matches explicit out-of-scope exclusion '{excluded_match}'.",
        )

    if not _is_port_allowed(port, engagement):
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_PORT_NOT_ALLOWED",
            preflight_status="FAILED",
            reachable=True,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=False,
            scope_kind="external_port_blocked",
            external_scope=True,
            acknowledgement_required=True,
            address_validation="PASSED",
            resolved_ips=resolved_ips,
            engagement_id=engagement.get("id") or engagement_id,
            detail=f"Target port {port} is not permitted by engagement '{engagement.get('id') or engagement_id}'.",
        )

    if not any(_host_matches_pattern(normalized_host, ah) for ah in authorized_hosts):
        return TargetValidationResult(
            authorized=False,
            authorization_status="REJECTED_HOST_NOT_IN_ENGAGEMENT",
            preflight_status="FAILED",
            reachable=True,
            target_url=raw,
            resolved_host=normalized_host,
            port=port,
            scheme=scheme,
            hostname=normalized_host,
            normalized_host=normalized_host,
            in_scope=False,
            scope_kind="external_out_of_scope",
            external_scope=True,
            acknowledgement_required=True,
            address_validation="PASSED",
            resolved_ips=resolved_ips,
            engagement_id=engagement.get("id") or engagement_id,
            detail=f"Target host '{normalized_host}' is not listed in authorized hosts for engagement '{engagement.get('id') or engagement_id}'.",
        )

    # Non-destructive HTTP status probe to check backend service reachability
    http_status: int | None = None
    server_banner: str = ""
    try:
        from strix.core.safety.http_transport import create_scanner_ssl_context

        ctx = create_scanner_ssl_context()
        probe_req = urllib.request.Request(
            raw,
            headers={"User-Agent": "STRIX-VAPT/2.0 ScopeProbe"},
            method="HEAD",
        )
        try:
            with urllib.request.urlopen(probe_req, timeout=2.5, context=ctx) as r:
                http_status = r.status
                server_banner = r.headers.get("Server", "")
        except urllib.error.HTTPError as h_err:
            http_status = h_err.code
            server_banner = h_err.headers.get("Server", "")
    except Exception:
        pass

    auth_detail = f"Target authorized under approved engagement '{engagement_id}'."
    if http_status in (502, 503, 504):
        banner_str = f" ({server_banner})" if server_banner else ""
        auth_detail += (
            f" ⚠️ WARNING: Target responded with HTTP {http_status} Bad Gateway{banner_str}. "
            "The backend application service appears offline or misconfigured."
        )

    return TargetValidationResult(
        authorized=True,
        authorization_status="AUTHORIZED",
        preflight_status="VALIDATED",
        reachable=True,
        target_url=raw,
        resolved_host=normalized_host,
        port=port,
        http_status=http_status,
        scheme=scheme,
        hostname=normalized_host,
        normalized_host=normalized_host,
        in_scope=True,
        scope_kind="external_authorized",
        external_scope=True,
        acknowledgement_required=True,
        address_validation="PASSED",
        resolved_ips=resolved_ips,
        engagement_id=engagement_id,
        detail=auth_detail,
    )
