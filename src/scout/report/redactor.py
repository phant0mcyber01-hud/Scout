"""Sensitive field redaction prior to report export (FR-66)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, quote_plus

import phonenumbers

from scout.core.models import Report
from scout.core.orchestrator import compute_report_sha256
from scout.modules.phone import build_phone_formats

_EMAIL_RE = re.compile(r"([a-zA-Z0-9_.+-]{1,2})[a-zA-Z0-9_.+-]*@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)")
# Match explicit international phone numbers (+ followed by 8..15 digits/separators), avoiding ISO dates
_INTL_PHONE_RE = re.compile(r"\+\d[\d\s\-()]{6,16}\d")


def _collect_phone_tokens(report: Report) -> list[str]:
    tokens: set[str] = set()
    for q in report.queries:
        if q.get("type") == "phone" and q.get("value"):
            raw = q["value"]
            tokens.add(raw)
            try:
                parsed = phonenumbers.parse(raw, None)
                for fmt_val in build_phone_formats(parsed).values():
                    if len(fmt_val) >= 7:
                        tokens.add(fmt_val)
                        tokens.add(quote(fmt_val))
                        tokens.add(quote_plus(fmt_val))
            except Exception:
                pass
    # Replace longest tokens first so partial substrings don't leave trailing digits
    return sorted(tokens, key=len, reverse=True)


def _redact_string(
    value: str,
    fields: set[str],
    target_nicks: set[str],
    phone_tokens: list[str],
) -> str:
    out = value
    if "email" in fields:
        out = _EMAIL_RE.sub(r"\1***@\2", out)
    if "phone" in fields:
        for tok in phone_tokens:
            out = out.replace(tok, "[REDACTED_PHONE]")
        out = _INTL_PHONE_RE.sub("[REDACTED_PHONE]", out)
    if ("nick" in fields or "username" in fields) and target_nicks:
        for nick in target_nicks:
            if len(nick) >= 2:
                masked = nick[0] + "***" + nick[-1]
                # Avoid corrupting domain TLDs like `.com` by requiring non-dot boundary before nick
                pattern = rf"(?<![A-Za-z0-9.]){re.escape(nick)}(?![A-Za-z0-9])"
                out = re.sub(pattern, masked, out, flags=re.IGNORECASE)
    return out


def _walk(
    obj: Any,
    fields: set[str],
    target_nicks: set[str],
    phone_tokens: list[str],
) -> Any:
    if isinstance(obj, str):
        return _redact_string(obj, fields, target_nicks, phone_tokens)
    if isinstance(obj, list):
        return [_walk(x, fields, target_nicks, phone_tokens) for x in obj]
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for k, v in obj.items():
            kl = k.lower()
            if kl in fields and isinstance(v, str):
                result[k] = "[REDACTED]"
            else:
                result[k] = _walk(v, fields, target_nicks, phone_tokens)
        return result
    return obj


def redact_report(report: Report, fields: list[str]) -> Report:
    """Return a redacted copy of `report` with updated SHA-256 signature."""
    norm_fields = {f.strip().lower() for f in fields if f.strip()}
    if not norm_fields:
        return report

    target_nicks = {
        q["value"] for q in report.queries if q.get("type") == "username" and q.get("value")
    }
    phone_tokens = _collect_phone_tokens(report) if "phone" in norm_fields else []
    raw = report.model_dump(mode="json")
    raw["queries"] = _walk(raw["queries"], norm_fields, target_nicks, phone_tokens)
    raw["modules"] = _walk(raw["modules"], norm_fields, target_nicks, phone_tokens)
    raw["meta"]["redacted_fields"] = sorted(norm_fields)

    redacted = Report.model_validate(raw)
    redacted.meta.content_sha256 = compute_report_sha256(redacted)
    return redacted
