"""Security utilities: input validation, SSRF protection, path sanitization, and redaction."""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import socket
import stat
from pathlib import Path
from urllib.parse import urlparse

from scout.core.errors import SecurityError, ValidationError

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EMAIL_RE = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_ALLOWED_SCHEMES = frozenset({"http", "https"})


def validate_username(username: str) -> str:
    """Validate and normalize a username before URL substitution."""
    cleaned = username.strip()
    if not cleaned or not _USERNAME_RE.match(cleaned):
        raise ValidationError(
            f"Invalid username '{username}'. Allowed: 1-64 chars [A-Za-z0-9._-]."
        )
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise SecurityError(f"Unsafe characters in username '{username}'.")
    return cleaned


def validate_email(email: str) -> str:
    """Validate (RFC 5322 subset) and normalize (trim + lowercase) an email address."""
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise ValidationError(f"Invalid email address: '{email}'.")
    return cleaned


def validate_domain(domain: str) -> str:
    """Validate and normalize a domain name or extract host from a URL."""
    cleaned = domain.strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme not in _ALLOWED_SCHEMES:
            raise SecurityError(f"Disallowed URL scheme: '{parsed.scheme}'.")
        cleaned = (parsed.hostname or "").lower()
    cleaned = cleaned.rstrip(".")
    if cleaned in {"localhost", "localhost.localdomain"} or cleaned.endswith(".local"):
        raise SecurityError(f"Local/internal domain is not allowed: '{cleaned}'.")
    if not cleaned or not _DOMAIN_RE.match(cleaned):
        raise ValidationError(f"Invalid domain name: '{domain}'.")
    return cleaned


def is_private_ip(ip_str: str) -> bool:
    """Return True if the IP address is private, loopback, link-local, multicast, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url_ssrf(url: str, resolve_dns: bool = False) -> str:
    """Validate a URL against SSRF (scheme whitelist + private IP/localhost block)."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise SecurityError(f"Blocked URL scheme '{parsed.scheme}' in '{url}'.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValidationError(f"URL has no hostname: '{url}'.")
    if host in {"localhost", "localhost.localdomain", "0.0.0.0"} or host.endswith(".internal"):
        raise SecurityError(f"Blocked internal host '{host}' (SSRF protection).")

    # Check if host is a literal IP address
    try:
        if is_private_ip(host):
            raise SecurityError(f"Blocked private/reserved IP '{host}' (SSRF protection).")
    except ValueError:
        pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 80, proto=socket.IPPROTO_TCP)
            for info in infos:
                addr = str(info[4][0])
                if is_private_ip(addr):
                    raise SecurityError(
                        f"Host '{host}' resolved to private IP '{addr}' (SSRF protection)."
                    )
        except socket.gaierror:
            # DNS resolution failures are handled by the HTTP client itself.
            pass

    return url


def sanitize_path(user_path: str | Path, base_dir: Path | None = None, must_exist: bool = False) -> Path:
    """Sanitize a filesystem path and prevent path traversal outside base_dir if provided."""
    raw = str(user_path)
    if "\x00" in raw:
        raise SecurityError("Null byte in path is not allowed.")
    resolved = Path(raw).expanduser().resolve()
    if base_dir is not None:
        base_resolved = base_dir.expanduser().resolve()
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise SecurityError(
                f"Path traversal blocked: '{resolved}' is outside '{base_resolved}'."
            ) from exc
    if must_exist and not resolved.exists():
        raise ValidationError(f"File does not exist: '{resolved}'.")
    return resolved


def set_private_permissions(path: Path) -> None:
    """Apply restrictive owner-only permissions (0600 on POSIX; best-effort on Windows)."""
    if os.name == "posix" and path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def set_private_dir_permissions(path: Path) -> None:
    """Apply restrictive owner-only directory permissions (0700 on POSIX; best-effort on Windows)."""
    if os.name == "posix" and path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IRWXU)


def mask_secret(value: str | None) -> str:
    """Return a masked representation of a secret value."""
    if not value:
        return ""
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}{'*' * min(len(value) - 4, 8)}{value[-2:]}"
