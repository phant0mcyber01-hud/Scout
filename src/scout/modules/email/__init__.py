"""Email OSINT module (FR-20..FR-25): RFC 5322, MX/SPF/DMARC, HIBP v3, public services, local dump."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from scout.core.models import ModuleResult, ModuleStatus
from scout.core.security import sanitize_path, validate_email
from scout.net.dns_utils import make_async_resolver
from scout.sdk.base import BaseModule, Context

_DEFAULT_SERVICES_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "email_services.yaml"


class EmailModule(BaseModule):
    name = "email"
    version = "1.0.0"
    api_version = ">=1.0,<2.0"
    description = "Email validation, DNS MX/SPF/DMARC, HIBP v3 breaches, and public service checks"
    inputs = {"email"}
    priority = 20
    _manifest_path = Path(__file__).resolve().parent / "plugin.yaml"

    async def _check_dns(self, domain: str) -> dict[str, Any]:
        resolver = make_async_resolver(lifetime=5.0)
        result: dict[str, Any] = {
            "domain": domain,
            "mx": [],
            "spf": None,
            "dmarc": None,
        }

        async def _q(name: str, rtype: str) -> list[str]:
            try:
                answers = await resolver.resolve(name, rtype)
                return [str(r).strip('"') for r in answers]
            except Exception:
                return []

        mx_records, txt_records, dmarc_records = await asyncio.gather(
            _q(domain, "MX"),
            _q(domain, "TXT"),
            _q(f"_dmarc.{domain}", "TXT"),
        )
        result["mx"] = mx_records
        for txt in txt_records:
            if "v=spf1" in txt.lower():
                result["spf"] = txt
                break
        for txt in dmarc_records:
            if "v=dmarc1" in txt.lower():
                result["dmarc"] = txt
                break
        return result

    async def _check_hibp(self, email: str, ctx: Context) -> dict[str, Any]:
        if not ctx.config.modules.email.enable_hibp:
            return {"status": "skipped", "reason": "disabled", "breaches": []}
        api_key = ctx.get_secret("hibp")
        if not api_key:
            return {"status": "skipped", "reason": "missing_api_key", "breaches": []}

        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false"
        try:
            resp = await ctx.http.get(
                url,
                headers={"hibp-api-key": api_key, "user-agent": "Scout-OSINT/1.0"},
            )
            if resp.status_code == 404:
                return {"status": "ok", "breaches": []}
            if resp.status_code == 200:
                raw = resp.json()
                breaches = [
                    {
                        "name": b.get("Name", ""),
                        "date": b.get("BreachDate", ""),
                        "data_classes": b.get("DataClasses", []),
                        "domain": b.get("Domain", ""),
                    }
                    for b in raw
                ]
                return {"status": "ok", "breaches": breaches}
            return {"status": "error", "reason": f"http_{resp.status_code}", "breaches": []}
        except Exception as exc:
            return {"status": "error", "reason": str(exc), "breaches": []}

    async def _check_services(self, email: str, ctx: Context) -> list[dict[str, Any]]:
        custom = ctx.options.get("services_file") or ctx.config.modules.email.services_file
        path = sanitize_path(custom, must_exist=True) if custom else _DEFAULT_SERVICES_FILE
        services = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        md5_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
        sha256_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()

        async def _probe(svc: dict[str, Any]) -> dict[str, Any]:
            name = str(svc.get("name", "unknown"))
            method = str(svc.get("method", "GET")).upper()
            endpoint = str(svc.get("endpoint", "")).format(
                email=quote(email), md5=md5_hash, sha256=sha256_hash
            )
            indicator = svc.get("found_indicator") or {}
            country = str(svc.get("country", ""))
            entry: dict[str, Any] = {
                "service": name,
                "country": country,
                "status": "not_found",
            }
            try:
                resp = await ctx.http.request(method, endpoint, retries=1)
                expected_code = indicator.get("status_code")
                if expected_code is not None and resp.status_code != int(expected_code):
                    return entry
                body_contains = indicator.get("body_contains")
                if body_contains and str(body_contains) not in resp.text:
                    return entry
                json_gt = indicator.get("json_path_gt_zero")
                if json_gt:
                    data = resp.json()
                    if int(data.get(str(json_gt), 0)) <= 0:
                        return entry
                entry["status"] = "found"
                entry["url"] = endpoint
                return entry
            except Exception as exc:
                entry["status"] = "error"
                entry["error"] = str(exc)
                return entry

        return list(await asyncio.gather(*(_probe(s) for s in services)))

    def _check_local_dump(self, email: str, dump_path: str | None) -> dict[str, Any]:
        if not dump_path:
            return {"status": "skipped", "reason": "not_configured", "matches": []}
        path = sanitize_path(dump_path, must_exist=True)
        matches: list[dict[str, Any]] = []
        try:
            if path.suffix.lower() in {".sqlite", ".db"}:
                with contextlib.closing(sqlite3.connect(str(path))) as conn:
                    rows = conn.execute(
                        "SELECT email, source FROM breaches WHERE lower(email) = ?", (email,)
                    ).fetchall()
                    matches = [{"email": r[0], "source": r[1]} for r in rows]
            elif path.suffix.lower() == ".csv":
                with path.open("r", encoding="utf-8", errors="ignore") as f:
                    for row in csv.DictReader(f):
                        if (row.get("email") or "").strip().lower() == email:
                            matches.append(dict(row))
            return {"status": "ok", "matches": matches}
        except Exception as exc:
            return {"status": "error", "reason": str(exc), "matches": []}

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        start = time.perf_counter()
        email = validate_email(query)
        domain = email.split("@", 1)[1]

        dump_cfg = ctx.options.get("local_dump_path") or ctx.config.modules.email.local_dump_path
        dns_info, hibp_info, service_results, local_dump = await asyncio.gather(
            self._check_dns(domain),
            self._check_hibp(email, ctx),
            self._check_services(email, ctx),
            asyncio.to_thread(self._check_local_dump, email, dump_cfg),
        )

        found_services = [s for s in service_results if s["status"] == "found"]
        country_map: dict[str, int] = {}
        for s in found_services:
            c = s.get("country") or "UNKNOWN"
            country_map[c] = country_map.get(c, 0) + 1

        findings: list[dict[str, Any]] = [
            {"type": "dns", **dns_info},
            {"type": "hibp", **hibp_info},
            {"type": "local_dump", **local_dump},
            {"type": "services", "checked": len(service_results), "results": service_results},
        ]
        summary = {
            "email": email,
            "domain": domain,
            "has_mx": bool(dns_info["mx"]),
            "has_spf": bool(dns_info["spf"]),
            "has_dmarc": bool(dns_info["dmarc"]),
            "hibp_status": hibp_info["status"],
            "hibp_reason": hibp_info.get("reason"),
            "breaches_count": len(hibp_info.get("breaches", [])),
            "services_found": len(found_services),
            "services_by_country": country_map,
        }
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=email,
            status=ModuleStatus.OK,
            findings=findings,
            summary=summary,
            duration_ms=elapsed_ms,
        )
