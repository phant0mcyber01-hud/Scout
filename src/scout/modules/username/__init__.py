"""Username enumeration module (FR-10..FR-18)."""

from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path
from typing import Any

import yaml

from scout.core.errors import NetworkError, SecurityError
from scout.core.models import ModuleResult, ModuleStatus
from scout.core.security import sanitize_path, validate_username
from scout.sdk.base import BaseModule, Context

_DEFAULT_SITES_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "sites.yaml"


class UsernameModule(BaseModule):
    name = "username"
    version = "1.0.0"
    api_version = ">=1.0,<2.0"
    description = "Asynchronous username enumeration across public platforms"
    inputs = {"username"}
    priority = 10
    _manifest_path = Path(__file__).resolve().parent / "plugin.yaml"

    def _load_sites(self, ctx: Context) -> list[dict[str, Any]]:
        custom_path = ctx.options.get("sites_file") or ctx.config.modules.username.sites_file
        path = sanitize_path(custom_path, must_exist=True) if custom_path else _DEFAULT_SITES_FILE

        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(raw, list):
            return []
        limit = int(ctx.options.get("sites_limit") or ctx.config.modules.username.sites_limit)
        return raw[:limit]

    async def _check_site(
        self,
        site: dict[str, Any],
        username: str,
        ctx: Context,
    ) -> dict[str, Any]:
        name = str(site.get("name", "unknown"))
        url_template = str(site.get("url_template", ""))
        url = url_template.format(username=username)
        check_type = str(site.get("check_type", "status_code"))
        pos_statuses = set(site.get("positive_status", [200]))
        neg_statuses = set(site.get("negative_status", [404]))
        pos_regex = site.get("positive_regex")
        neg_regex = site.get("negative_regex")

        base_entry: dict[str, Any] = {
            "site": name,
            "url": url,
            "tags": site.get("tags", []),
            "country": site.get("country", ""),
            "status": "error",
            "http_status": None,
            "confidence": 0.0,
        }

        try:
            follow = check_type != "redirect"
            resp = await ctx.http.get(url, follow_redirects=follow)
            base_entry["http_status"] = resp.status_code

            if resp.status_code in {403, 429, 503}:
                base_entry["status"] = "blocked"
                base_entry["confidence"] = 0.0
                return base_entry

            if check_type == "redirect":
                if resp.status_code in pos_statuses:
                    base_entry["status"] = "found"
                    base_entry["confidence"] = 0.90
                elif resp.status_code in neg_statuses or resp.is_redirect:
                    base_entry["status"] = "not_found"
                    base_entry["confidence"] = 0.90
                else:
                    base_entry["status"] = "uncertain"
                    base_entry["confidence"] = 0.40
                return base_entry

            if check_type == "body_regex":
                if resp.status_code in neg_statuses:
                    base_entry["status"] = "not_found"
                    base_entry["confidence"] = 0.95
                    return base_entry
                body = resp.text
                if neg_regex and re.search(str(neg_regex).format(username=username), body, re.I):
                    base_entry["status"] = "not_found"
                    base_entry["confidence"] = 0.95
                    return base_entry
                if pos_regex:
                    if re.search(str(pos_regex).format(username=username), body, re.I):
                        base_entry["status"] = "found"
                        base_entry["confidence"] = 0.95
                    else:
                        base_entry["status"] = "not_found"
                        base_entry["confidence"] = 0.85
                    return base_entry
                if resp.status_code in pos_statuses:
                    base_entry["status"] = "found"
                    base_entry["confidence"] = 0.80
                else:
                    base_entry["status"] = "uncertain"
                    base_entry["confidence"] = 0.40
                return base_entry

            if check_type == "header":
                header_name = str(site.get("header_name", ""))
                header_val = resp.headers.get(header_name, "")
                if header_name and header_val:
                    base_entry["status"] = "found"
                    base_entry["confidence"] = 0.85
                elif resp.status_code in neg_statuses:
                    base_entry["status"] = "not_found"
                    base_entry["confidence"] = 0.90
                else:
                    base_entry["status"] = "uncertain"
                    base_entry["confidence"] = 0.40
                return base_entry

            # Default: status_code
            if resp.status_code in pos_statuses:
                base_entry["status"] = "found"
                base_entry["confidence"] = 0.95
            elif resp.status_code in neg_statuses:
                base_entry["status"] = "not_found"
                base_entry["confidence"] = 0.95
            else:
                base_entry["status"] = "uncertain"
                base_entry["confidence"] = 0.35
            return base_entry
        except (NetworkError, SecurityError) as exc:
            base_entry["status"] = "error"
            base_entry["error"] = str(exc)
            return base_entry
        except Exception as exc:
            base_entry["status"] = "error"
            base_entry["error"] = str(exc)
            return base_entry

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        start = time.perf_counter()
        username = validate_username(query)
        sites = self._load_sites(ctx)
        total = len(sites)
        completed = 0
        findings: list[dict[str, Any]] = []

        async def _worker(site: dict[str, Any]) -> dict[str, Any]:
            nonlocal completed
            res = await self._check_site(site, username, ctx)
            completed += 1
            ctx.report_progress(self.name, completed, total, str(site.get("name", "")))
            return res

        results = await asyncio.gather(*(_worker(s) for s in sites))
        counts = {"found": 0, "not_found": 0, "uncertain": 0, "blocked": 0, "error": 0}
        for item in results:
            st = str(item.get("status", "error"))
            counts[st] = counts.get(st, 0) + 1
            if st in {"found", "uncertain", "blocked"}:
                findings.append(item)

        findings.sort(key=lambda x: (x["status"] != "found", -float(x.get("confidence", 0.0)), x["site"]))
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        status = ModuleStatus.OK if counts["error"] < max(1, total) else ModuleStatus.PARTIAL
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=username,
            status=status,
            findings=findings,
            summary={"checked": total, **counts},
            duration_ms=elapsed_ms,
        )
