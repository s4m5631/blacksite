"""Target validation and scope enforcement — the most safety-critical module.

Rule: nothing may touch a target unless it matches a registered Target of the workspace
AND the global emergency stop is off. Every decision is audit-logged.
"""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .config import settings
from .models import SystemState, Target, Workspace

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class ScopeError(ValueError):
    """Raised when a target is invalid or out of scope."""


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    matched_target_id: int | None = None


def normalise_target(raw: str) -> tuple[str, str]:
    """Validate a user-supplied scope entry. Returns (kind, normalised_value)."""
    value = raw.strip().lower().rstrip(".")
    if not value or any(c in value for c in " \t\n*?\\@"):
        raise ScopeError("Target must be a bare domain, IP address, or CIDR (no wildcards, paths or spaces).")

    # IP or CIDR
    try:
        if "/" not in raw:
            ip = ipaddress.ip_address(value)
            _reject_dangerous(ip)
            return "ip", str(ip)
    except ValueError:
        pass
    if "/" in raw.strip():
        try:
            net = ipaddress.ip_network(raw.strip(), strict=True)
        except ValueError as e:
            raise ScopeError(f"Invalid CIDR: {e}") from e
        minimum = settings.min_ipv4_prefix if net.version == 4 else 112
        if net.prefixlen < minimum:
            raise ScopeError(f"CIDR too broad: /{net.prefixlen}. Minimum allowed is /{minimum}.")
        _reject_dangerous(net.network_address)
        return "cidr", str(net)

    # Domain
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or not all(_LABEL.match(l) for l in labels):
        raise ScopeError("Not a valid domain name.")
    if labels[-1].isdigit():
        raise ScopeError("Not a valid domain name (numeric TLD).")
    return "domain", value


def _reject_dangerous(ip: ipaddress._BaseAddress) -> None:
    """Private/lab and loopback ranges are allowed. Ranges that are never a legitimate scan target are not."""
    if ip.is_loopback:          # 127.0.0.0/8 and ::1 are fine (local labs); note ::1 is flagged "reserved" by Python
        return
    if ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip.is_reserved:
        raise ScopeError(f"{ip} is multicast/unspecified/link-local/reserved (includes cloud metadata 169.254.x.x).")


_FORBIDDEN_IN_CANDIDATE = set("\\@ \t\r\n")


def extract_host(candidate: str) -> str:
    """Return the lowercase host of a URL, host:port or bare host; "" if it cannot be determined safely.

    Fails closed on anything ambiguous. Python's URL parser and browsers/HTTP clients disagree on inputs
    such as ``http://evil.com\\@example.com`` (backslash) or ``user@host``; accepting them would let a
    request reach a host different from the one we checked. So backslashes, '@', whitespace and control
    characters are rejected outright.
    """
    c = candidate.strip()
    if not c or any(ch in _FORBIDDEN_IN_CANDIDATE or ord(ch) < 32 or ord(ch) == 127 for ch in c):
        return ""
    try:                                   # bare IPv4/IPv6 address
        return str(ipaddress.ip_address(c))
    except ValueError:
        pass
    try:
        host = urlparse(c if "://" in c else "//" + c).hostname or ""
    except ValueError:
        return ""
    host = host.lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    # Numeric-looking but not a valid dotted IP (leading zeros, 0x.., single integer): clients may read these
    # as octal/hex/decimal addresses, so refuse them instead of guessing.
    if host.replace(".", "").isdigit() or host.startswith("0x"):
        return ""
    return host


def check_scope(targets: list[Target], candidate: str) -> ScopeDecision:
    host = extract_host(candidate)
    if not host:
        return ScopeDecision(False, "Could not determine a host from the input.")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None

    for t in targets:
        if addr is not None:
            if t.kind == "ip" and addr == ipaddress.ip_address(t.value):
                return ScopeDecision(True, f"Exact IP match with {t.value}", t.id)
            if t.kind == "cidr" and addr.version == ipaddress.ip_network(t.value).version \
                    and addr in ipaddress.ip_network(t.value):
                return ScopeDecision(True, f"Inside authorised range {t.value}", t.id)
        elif t.kind == "domain" and (host == t.value or host.endswith("." + t.value)):
            return ScopeDecision(True, f"Matches authorised domain {t.value}", t.id)
    return ScopeDecision(False, f"{host} is not in the authorised scope of this workspace.")


def emergency_stop_active(db: Session) -> bool:
    state = db.scalars(select(SystemState)).first()
    return bool(state and state.emergency_stop)


def authorise_operation(db: Session, workspace: Workspace, candidate: str, *, user_id: int | None,
                        operation: str) -> ScopeDecision:
    """Single gate every module must call before touching a target. Raises ScopeError if refused."""
    if emergency_stop_active(db):
        audit.record(db, "operation.blocked", user_id=user_id, workspace_id=workspace.id,
                     detail=f"{operation} on {candidate}: emergency stop active", outcome="denied")
        raise ScopeError("Emergency stop is active. All operations are halted.")
    decision = check_scope(list(workspace.targets), candidate)
    audit.record(db, "operation.authorised" if decision.allowed else "operation.blocked",
                 user_id=user_id, workspace_id=workspace.id,
                 detail=f"{operation} on {candidate}: {decision.reason}",
                 outcome="ok" if decision.allowed else "denied")
    if not decision.allowed:
        raise ScopeError(decision.reason)
    return decision
