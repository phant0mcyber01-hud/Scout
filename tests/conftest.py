"""Shared pytest fixtures for Scout tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from PIL import Image

from scout.cache.sqlite_cache import SQLiteCache
from scout.core.config import ScoutConfig


@pytest.fixture()
def tmp_config(tmp_path: Path) -> ScoutConfig:
    cfg = ScoutConfig()
    cfg.cache.path = str(tmp_path / "cache" / "scout.sqlite")
    cfg.app.out_dir = str(tmp_path / "output")
    cfg.app.log_dir = str(tmp_path / "logs")
    return cfg


@pytest.fixture()
def tmp_cache(tmp_path: Path) -> SQLiteCache:
    return SQLiteCache(tmp_path / "test_cache.sqlite", default_ttl=60)


@pytest.fixture()
def sample_png(tmp_path: Path) -> Path:
    path = tmp_path / "sample.png"
    img = Image.new("RGB", (32, 32), color=(40, 120, 200))
    img.save(path, format="PNG")
    return path
