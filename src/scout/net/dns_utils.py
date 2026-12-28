"""Cross-OS async DNS resolver factory with safe public fallback."""

from __future__ import annotations

import dns.asyncresolver
import dns.resolver

_FALLBACK_NAMESERVERS = ["1.1.1.1", "8.8.8.8"]


def make_async_resolver(lifetime: float = 5.0) -> dns.asyncresolver.Resolver:
    """Create an async DNS resolver, falling back to public nameservers if unconfigured.

    Handles minimal Linux containers or broken `/etc/resolv.conf` where
    `dns.asyncresolver.Resolver()` raises `NoResolverConfiguration`.
    """
    try:
        resolver = dns.asyncresolver.Resolver()
    except (dns.resolver.NoResolverConfiguration, OSError, Exception):
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = list(_FALLBACK_NAMESERVERS)
    if not resolver.nameservers:
        resolver.nameservers = list(_FALLBACK_NAMESERVERS)
    resolver.lifetime = lifetime
    return resolver
