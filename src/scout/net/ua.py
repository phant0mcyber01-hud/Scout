"""User-Agent and Accept-Language rotation (FR-15)."""

from __future__ import annotations

import random
from pathlib import Path

_DEFAULT_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
]

_ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9,en-US;q=0.8",
    "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
    "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7",
    "es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7",
]


class UserAgentRotator:
    """Rotates realistic browser User-Agent and Accept-Language headers."""

    def __init__(self, ua_file: Path | None = None, enabled: bool = True) -> None:
        self.enabled = enabled
        path = ua_file or (Path(__file__).resolve().parent.parent / "data" / "ua_list.txt")
        self._agents: list[str] = []
        if path.exists():
            self._agents = [
                line.strip()
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        if not self._agents:
            self._agents = list(_DEFAULT_UAS)

    @property
    def count(self) -> int:
        return len(self._agents)

    def headers(self) -> dict[str, str]:
        if not self.enabled:
            return {
                "User-Agent": self._agents[0],
                "Accept-Language": _ACCEPT_LANGUAGES[0],
            }
        return {
            "User-Agent": random.choice(self._agents),
            "Accept-Language": random.choice(_ACCEPT_LANGUAGES),
        }
