"""Utility to merge upstream Sherlock JSON site lists into src/scout/data/sites.yaml."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

SHERLOCK_DATA_URL = (
    "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json"
)


def convert_sherlock_entry(name: str, entry: dict[str, Any], include_nsfw: bool = False) -> dict[str, Any] | None:
    if not include_nsfw and entry.get("isNSFW"):
        return None
    url = entry.get("url")
    error_type = entry.get("errorType")
    if not isinstance(url, str) or "{}" not in url or not url.startswith(("http://", "https://")):
        return None
    # Escape any stray braces before substituting {} -> {username}
    template = url.replace("{", "{{").replace("}", "}}").replace("{{}}", "{username}", 1)
    try:
        template.format(username="testuser")
    except Exception:
        return None

    clean_name = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")
    if not clean_name:
        return None

    out: dict[str, Any] = {
        "name": clean_name,
        "url_template": template,
        "tags": [],
        "country": "",
    }
    if error_type == "status_code":
        out["check_type"] = "status_code"
        out["positive_status"] = [200]
        out["negative_status"] = [404]
    elif error_type == "message" and entry.get("errorMsg"):
        msg = entry["errorMsg"]
        if isinstance(msg, list):
            msg = msg[0]
        escaped = re.escape(str(msg)).replace("{", "{{").replace("}", "}}")
        out["check_type"] = "body_regex"
        out["positive_status"] = [200]
        out["negative_regex"] = escaped
    elif error_type == "response_url":
        out["check_type"] = "redirect"
        out["positive_status"] = [200]
        out["negative_status"] = [301, 302, 404]
    else:
        return None
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Update Scout sites.yaml from upstream Sherlock list")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("src/scout/data/sites.yaml"),
        help="Destination sites.yaml path",
    )
    parser.add_argument("--limit", type=int, default=450, help="Max total sites to store")
    args = parser.parse_args()

    existing: list[dict[str, Any]] = []
    if args.out.exists():
        existing = yaml.safe_load(args.out.read_text(encoding="utf-8")) or []
    seen = {str(s["name"]).lower() for s in existing}
    seen_urls = {str(s.get("url_template", "")).lower() for s in existing}

    resp = httpx.get(SHERLOCK_DATA_URL, timeout=15.0)
    resp.raise_for_status()
    upstream: dict[str, Any] = resp.json()

    added = 0
    for site_name, raw_entry in upstream.items():
        if len(existing) >= args.limit:
            break
        if not isinstance(raw_entry, dict):
            continue
        converted = convert_sherlock_entry(site_name, raw_entry)
        if (
            converted
            and converted["name"] not in seen
            and converted["url_template"].lower() not in seen_urls
        ):
            existing.append(converted)
            seen.add(converted["name"])
            seen_urls.add(converted["url_template"].lower())
            added += 1

    args.out.write_text(
        yaml.safe_dump(existing, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    print(f"Updated {args.out}: added {added} sites (total {len(existing)}).")


if __name__ == "__main__":
    main()
