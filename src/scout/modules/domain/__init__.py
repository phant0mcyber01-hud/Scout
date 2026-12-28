"""Domain/Web OSINT module (FR-40..FR-46): RDAP/WHOIS, DNS, CT logs, SSL, HTTP tech & redirects."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from pathlib import Path
from typing import Any

import certifi
from cryptography import x509

from scout.core.models import ModuleResult, ModuleStatus
from scout.core.security import validate_domain
from scout.net.dns_utils import make_async_resolver
from scout.sdk.base import BaseModule, Context

_DNS_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA")
_TECH_HEADERS = ("server", "x-powered-by", "x-generator", "x-aspnet-version", "via", "cf-ray")


class DomainModule(BaseModule):
    name = "domain"
    version = "1.1.0"
    api_version = ">=1.0,<2.0"
    description = "Domain intelligence: RDAP/WHOIS, async DNS, crt.sh CT logs, SSL, redirects, headers, threat-intel"
    inputs = {"domain"}
    priority = 40
    _manifest_path = Path(__file__).resolve().parent / "plugin.yaml"

    async def _query_dns(self, domain: str) -> dict[str, list[str]]:
        resolver = make_async_resolver(lifetime=5.0)

        async def _resolve(rtype: str) -> tuple[str, list[str]]:
            try:
                answers = await resolver.resolve(domain, rtype)
                return rtype, [str(r) for r in answers]
            except Exception:
                return rtype, []

        pairs = await asyncio.gather(*(_resolve(rt) for rt in _DNS_TYPES))
        return {k: v for k, v in pairs if v}

    async def _query_rdap_or_whois(self, domain: str, ctx: Context) -> dict[str, Any]:
        # Primary: fast async RDAP
        try:
            resp = await ctx.http.get(f"https://rdap.org/domain/{domain}", retries=1)
            if resp.status_code == 200:
                data = resp.json()
                events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
                nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]
                return {
                    "source": "rdap",
                    "handle": data.get("handle"),
                    "status": data.get("status", []),
                    "events": events,
                    "nameservers": nameservers,
                }
        except Exception:
            pass

        # Fallback: python-whois in worker thread
        def _whois_sync() -> dict[str, Any]:
            import whois  # type: ignore[import-untyped]

            w = whois.whois(domain)
            return {
                "source": "whois",
                "registrar": getattr(w, "registrar", None),
                "creation_date": str(getattr(w, "creation_date", "")),
                "expiration_date": str(getattr(w, "expiration_date", "")),
                "name_servers": list(getattr(w, "name_servers", None) or []),
            }

        try:
            return await asyncio.to_thread(_whois_sync)
        except Exception as exc:
            return {"source": "none", "error": str(exc)}

    async def _query_ct_logs(self, domain: str, ctx: Context) -> dict[str, Any]:
        if not ctx.config.modules.domain.enable_ct:
            return {"status": "skipped", "subdomains": []}
        try:
            resp = await ctx.http.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                timeout=max(ctx.config.net.timeout, 10.0),
                retries=1,
            )
            if resp.status_code != 200:
                return {"status": "error", "reason": f"http_{resp.status_code}", "subdomains": []}
            entries = resp.json()
            if not isinstance(entries, list):
                return {"status": "error", "reason": "invalid_payload", "subdomains": []}
            subs: set[str] = set()
            suffix = f".{domain}"
            for row in entries:
                if not isinstance(row, dict):
                    continue
                raw_name = str(row.get("name_value", ""))
                for line in raw_name.splitlines():
                    cleaned = line.strip().lower().lstrip("*.")
                    if cleaned.endswith(suffix):
                        subs.add(cleaned)
            sorted_subs = sorted(subs)[:200]
            return {"status": "ok", "count": len(subs), "subdomains": sorted_subs}
        except Exception as exc:
            return {"status": "error", "reason": str(exc), "subdomains": []}

    async def _inspect_ssl(self, domain: str) -> dict[str, Any]:
        def _parse_der(der: bytes, verified: bool, verify_error: str | None = None) -> dict[str, Any]:
            cert = x509.load_der_x509_certificate(der)
            subject_cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            issuer_cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            try:
                san_ext = cert.extensions.get_extension_for_oid(
                    x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                )
                sans = list(san_ext.value.get_values_for_type(x509.DNSName))
            except x509.ExtensionNotFound:
                sans = []
            info: dict[str, Any] = {
                "status": "ok" if verified else "unverified",
                "verified": verified,
                "subject_cn": subject_cn[0].value if subject_cn else "",
                "issuer_cn": issuer_cn[0].value if issuer_cn else "",
                "san": sans[:50],
                "not_before": cert.not_valid_before_utc.isoformat(),
                "not_after": cert.not_valid_after_utc.isoformat(),
            }
            if verify_error:
                info["verify_error"] = verify_error
            return info

        def _fetch_cert() -> dict[str, Any]:
            ctx_ssl = ssl.create_default_context(cafile=certifi.where())
            try:
                with (
                    socket.create_connection((domain, 443), timeout=5.0) as sock,
                    ctx_ssl.wrap_socket(sock, server_hostname=domain) as ssock,
                ):
                    der = ssock.getpeercert(binary_form=True)
                    if not der:
                        return {"status": "error", "reason": "empty_cert"}
                    return _parse_der(der, verified=True)
            except ssl.SSLCertVerificationError as verify_exc:
                # Still extract expired/self-signed cert details while marking verified=False
                unverified = ssl.create_default_context()
                unverified.check_hostname = False
                unverified.verify_mode = ssl.CERT_NONE
                with (
                    socket.create_connection((domain, 443), timeout=5.0) as sock,
                    unverified.wrap_socket(sock, server_hostname=domain) as ssock,
                ):
                    der = ssock.getpeercert(binary_form=True)
                    if not der:
                        return {"status": "error", "reason": str(verify_exc)}
                    return _parse_der(der, verified=False, verify_error=str(verify_exc))

        try:
            return await asyncio.to_thread(_fetch_cert)
        except Exception as exc:
            return {"status": "error", "reason": str(exc)}

    async def _probe_http(self, domain: str, ctx: Context) -> dict[str, Any]:
        url = f"https://{domain}"
        chain: list[dict[str, Any]] = []
        tech_headers: dict[str, str] = {}
        final_url = url
        alive = False
        status_code: int | None = None

        try:
            resp = await ctx.http.get(url, follow_redirects=True, retries=1)
            alive = True
            status_code = resp.status_code
            final_url = str(resp.url)
            for hop in resp.history[:10]:
                chain.append({"url": str(hop.url), "status": hop.status_code})
            chain.append({"url": final_url, "status": resp.status_code})
            for h in _TECH_HEADERS:
                if h in resp.headers:
                    tech_headers[h] = resp.headers[h]
        except Exception as exc:
            return {"alive": False, "error": str(exc)}

        # Check robots.txt and sitemap.xml concurrently
        async def _exists(path: str) -> bool:
            try:
                r = await ctx.http.get(f"https://{domain}{path}", retries=0, timeout=4.0)
                return r.status_code == 200
            except Exception:
                return False

        has_robots, has_sitemap = await asyncio.gather(
            _exists("/robots.txt"),
            _exists("/sitemap.xml"),
        )
        return {
            "alive": alive,
            "status_code": status_code,
            "final_url": final_url,
            "redirect_chain": chain,
            "headers": tech_headers,
            "has_robots_txt": has_robots,
            "has_sitemap_xml": has_sitemap,
        }

    async def _check_shodan(self, domain: str, ctx: Context) -> dict[str, Any]:
        api_key = ctx.get_secret("shodan")
        if not api_key:
            return {"status": "skipped", "reason": "missing_api_key"}
        try:
            resp = await ctx.http.get(
                f"https://api.shodan.io/dns/domain/{domain}?key={api_key}",
                retries=1,
            )
            if resp.status_code != 200:
                return {"status": "error", "reason": f"http_{resp.status_code}"}
            data = resp.json()
            subdomains = data.get("subdomains", [])
            records = data.get("data", [])
            return {
                "status": "ok",
                "tags": data.get("tags", []),
                "subdomains": subdomains[:100] if isinstance(subdomains, list) else [],
                "records_count": len(records) if isinstance(records, list) else 0,
            }
        except Exception as exc:
            return {"status": "error", "reason": str(exc)}

    async def _check_virustotal(self, domain: str, ctx: Context) -> dict[str, Any]:
        api_key = ctx.get_secret("virustotal")
        if not api_key:
            return {"status": "skipped", "reason": "missing_api_key"}
        try:
            resp = await ctx.http.get(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                headers={"x-apikey": api_key},
                retries=1,
            )
            if resp.status_code != 200:
                return {"status": "error", "reason": f"http_{resp.status_code}"}
            attrs = (resp.json().get("data") or {}).get("attributes") or {}
            return {
                "status": "ok",
                "reputation": attrs.get("reputation"),
                "last_analysis_stats": attrs.get("last_analysis_stats", {}),
                "categories": attrs.get("categories", {}),
            }
        except Exception as exc:
            return {"status": "error", "reason": str(exc)}

    async def _check_urlscan(self, domain: str, ctx: Context) -> dict[str, Any]:
        api_key = ctx.get_secret("urlscan")
        if not api_key:
            return {"status": "skipped", "reason": "missing_api_key"}
        try:
            resp = await ctx.http.get(
                f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=5",
                headers={"API-Key": api_key},
                retries=1,
            )
            if resp.status_code != 200:
                return {"status": "error", "reason": f"http_{resp.status_code}"}
            data = resp.json()
            results = data.get("results") or []
            recent = [
                {
                    "url": (r.get("page") or {}).get("url"),
                    "ip": (r.get("page") or {}).get("ip"),
                    "server": (r.get("page") or {}).get("server"),
                    "result": r.get("result"),
                }
                for r in results[:5]
                if isinstance(r, dict)
            ]
            return {
                "status": "ok",
                "total": data.get("total", len(recent)),
                "recent_scans": recent,
            }
        except Exception as exc:
            return {"status": "error", "reason": str(exc)}

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        start = time.perf_counter()
        domain = validate_domain(query)

        dns_records, whois_info, ct_info, ssl_info, http_info, shodan_info, vt_info, urlscan_info = (
            await asyncio.gather(
                self._query_dns(domain),
                self._query_rdap_or_whois(domain, ctx),
                self._query_ct_logs(domain, ctx),
                self._inspect_ssl(domain),
                self._probe_http(domain, ctx),
                self._check_shodan(domain, ctx),
                self._check_virustotal(domain, ctx),
                self._check_urlscan(domain, ctx),
            )
        )

        threat_intel = {
            "shodan": shodan_info,
            "virustotal": vt_info,
            "urlscan": urlscan_info,
        }
        findings: list[dict[str, Any]] = [
            {"type": "dns", "records": dns_records},
            {"type": "whois", **whois_info},
            {"type": "ct_logs", **ct_info},
            {"type": "ssl", **ssl_info},
            {"type": "http", **http_info},
            {"type": "threat_intel", **threat_intel},
        ]
        summary = {
            "domain": domain,
            "dns_record_types": sorted(dns_records.keys()),
            "subdomains_found": len(ct_info.get("subdomains", [])),
            "ssl_valid": ssl_info.get("status") == "ok",
            "http_alive": bool(http_info.get("alive")),
            "final_url": http_info.get("final_url"),
            "threat_intel": {k: v["status"] for k, v in threat_intel.items()},
        }
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=domain,
            status=ModuleStatus.OK,
            findings=findings,
            summary=summary,
            duration_ms=elapsed_ms,
        )
