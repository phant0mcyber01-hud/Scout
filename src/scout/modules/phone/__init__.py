"""Phone OSINT module (FR-30..FR-32 + PhoneInfoga-style footprints & Google Dorks)."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import phonenumbers
from phonenumbers import PhoneNumber, PhoneNumberType, carrier, geocoder, timezone

from scout.core.errors import ValidationError
from scout.core.models import ModuleResult, ModuleStatus
from scout.sdk.base import BaseModule, Context

_LINE_TYPE_NAMES: dict[int, str] = {
    PhoneNumberType.FIXED_LINE: "fixed_line",
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
    PhoneNumberType.SHARED_COST: "shared_cost",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "uan",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}


def build_phone_formats(parsed: PhoneNumber) -> dict[str, str]:
    """Build common string representations of a phone number for OSINT search footprints."""
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    rfc3966 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)

    digits = e164.lstrip("+")
    national_digits = re.sub(r"\D+", "", national)
    dashed = re.sub(r"[\s()]+", "-", national).strip("-")
    dotted = re.sub(r"[\s()-]+", ".", national).strip(".")

    formats: dict[str, str] = {
        "e164": e164,
        "digits": digits,
        "international": intl,
        "national": national,
        "national_digits": national_digits,
        "dashed": dashed,
        "dotted": dotted,
        "rfc3966": rfc3966,
    }
    if parsed.country_code == 7 and len(digits) == 11:
        formats["local_8"] = "8" + digits[1:]
    return formats


def generate_phone_dorks(formats: dict[str, str]) -> list[dict[str, str]]:
    """Generate categorized PhoneInfoga-style search dorks for open-web OSINT."""
    # Deduplicated core formats for concise OR queries
    core_keys = ("e164", "international", "national", "national_digits", "local_8")
    unique_terms: list[str] = []
    for k in core_keys:
        val = formats.get(k, "").strip()
        if val and val not in unique_terms:
            unique_terms.append(val)
    or_expr = " OR ".join(f'"{t}"' for t in unique_terms[:4])
    group_expr = f"({or_expr})"

    specs: list[tuple[str, str, str, str]] = [
        ("general", "Google — All formats", or_expr, "google"),
        ("general", "Google — In-text mentions", f'intext:"{formats["e164"]}" OR intext:"{formats["national"]}"', "google"),
        ("general", "DuckDuckGo — All formats", or_expr, "duckduckgo"),
        ("general", "Yandex — All formats", or_expr, "yandex"),
        ("social_media", "Facebook", f"site:facebook.com {group_expr}", "google"),
        ("social_media", "Instagram", f"site:instagram.com {group_expr}", "google"),
        ("social_media", "LinkedIn", f"site:linkedin.com {group_expr}", "google"),
        ("social_media", "X / Twitter", f"(site:x.com OR site:twitter.com) {group_expr}", "google"),
        ("social_media", "VK / OK", f"(site:vk.com OR site:ok.ru) {group_expr}", "google"),
        ("social_media", "Telegram / Reddit", f"(site:t.me OR site:reddit.com) {group_expr}", "google"),
        (
            "classifieds",
            "Classifieds (Avito / OLX / Craigslist / Gumtree)",
            f"(site:avito.ru OR site:olx.ua OR site:olx.kz OR site:olx.pl OR site:craigslist.org OR site:gumtree.com) {group_expr}",
            "google",
        ),
        (
            "reputation",
            "Reputation & Caller Directories",
            f"(site:whocallsme.com OR site:tellows.com OR site:shouldianswer.com OR site:sync.me OR site:zvonili.com) {group_expr}",
            "google",
        ),
        (
            "documents",
            "Public Documents (PDF/DOC/XLS/CSV/TXT)",
            f"(filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:csv OR filetype:txt) {group_expr}",
            "google",
        ),
        (
            "documents",
            "Pastes & Code (Pastebin / GitHub)",
            f"(site:pastebin.com OR site:gist.github.com OR site:github.com) {group_expr}",
            "google",
        ),
        (
            "disposable",
            "Disposable / Public SMS Providers",
            f"(site:receive-smss.com OR site:sms24.me OR site:quackr.io OR site:freephonenum.com) {group_expr}",
            "google",
        ),
    ]

    dorks: list[dict[str, str]] = []
    for category, label, query, engine in specs:
        encoded = quote_plus(query)
        if engine == "duckduckgo":
            url = f"https://duckduckgo.com/?q={encoded}"
        elif engine == "yandex":
            url = f"https://yandex.com/search/?text={encoded}"
        else:
            url = f"https://www.google.com/search?q={encoded}"
        dorks.append(
            {
                "category": category,
                "label": label,
                "engine": engine,
                "query": query,
                "url": url,
            }
        )
    return dorks


class PhoneModule(BaseModule):
    name = "phone"
    version = "1.1.0"
    api_version = ">=1.0,<2.0"
    description = "Phone OSINT: E.164/carrier/region/line type, messenger deep-links, and PhoneInfoga-style dorks"
    inputs = {"phone"}
    priority = 30
    _manifest_path = Path(__file__).resolve().parent / "plugin.yaml"

    async def _check_numverify(self, digits: str, ctx: Context) -> dict[str, Any]:
        api_key = ctx.get_secret("numverify")
        if not api_key:
            return {"status": "skipped", "reason": "missing_api_key"}
        url = f"https://apilayer.net/api/validate?access_key={api_key}&number={digits}&format=1"
        try:
            resp = await ctx.http.get(url, retries=1)
            if resp.status_code == 200:
                return {"status": "ok", "data": resp.json()}
            return {"status": "error", "reason": f"http_{resp.status_code}"}
        except Exception as exc:
            return {"status": "error", "reason": str(exc)}

    async def run(self, query: str, ctx: Context) -> ModuleResult:
        start = time.perf_counter()
        raw = query.strip()
        default_region = str(ctx.options.get("region") or "").upper() or None
        try:
            parsed = phonenumbers.parse(raw, default_region)
        except phonenumbers.NumberParseException as exc:
            raise ValidationError(f"Invalid phone number '{query}': {exc}") from exc

        is_possible = phonenumbers.is_possible_number(parsed)
        is_valid = phonenumbers.is_valid_number(parsed)
        formats = build_phone_formats(parsed)
        e164 = formats["e164"]
        digits = formats["digits"]

        region_code = phonenumbers.region_code_for_number(parsed) or ""
        location = geocoder.description_for_number(parsed, "en") or ""
        carrier_name = carrier.name_for_number(parsed, "en") or ""
        num_type = _LINE_TYPE_NAMES.get(phonenumbers.number_type(parsed), "unknown")
        tzs = list(timezone.time_zones_for_number(parsed))

        presence_links = {
            "whatsapp": f"https://wa.me/{digits}",
            "telegram": f"https://t.me/+{digits}",
            "viber": f"viber://chat?number=%2B{digits}",
            "signal": f"https://signal.me/#p/+{digits}",
        }
        dorks = generate_phone_dorks(formats)
        numverify = await self._check_numverify(digits, ctx)

        findings: list[dict[str, Any]] = [
            {
                "type": "parsed",
                "e164": e164,
                "international": formats["international"],
                "national": formats["national"],
                "formats": formats,
                "country_code": parsed.country_code,
                "region_code": region_code,
                "location": location,
                "carrier": carrier_name,
                "line_type": num_type,
                "timezones": tzs,
                "is_possible": is_possible,
                "is_valid": is_valid,
            },
            {
                "type": "presence_links",
                "links": presence_links,
            },
            {
                "type": "google_dorks",
                "count": len(dorks),
                "dorks": dorks,
            },
            {
                "type": "numverify",
                **numverify,
            },
        ]
        summary = {
            "e164": e164,
            "valid": is_valid,
            "country": region_code,
            "location": location,
            "carrier": carrier_name,
            "line_type": num_type,
            "dorks_generated": len(dorks),
        }
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return ModuleResult(
            module=self.name,
            version=self.version,
            query=e164,
            status=ModuleStatus.OK,
            findings=findings,
            summary=summary,
            duration_ms=elapsed_ms,
        )
