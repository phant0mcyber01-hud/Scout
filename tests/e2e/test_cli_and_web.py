"""E2E tests for Scout CLI and FastAPI Web-UI / REST API."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from scout.cli.app import app as cli_app
from scout.core.config import ScoutConfig
from scout.web.app import create_app

runner = CliRunner()


def test_cli_basic_commands(tmp_path: Path, sample_png: Path) -> None:
    res = runner.invoke(cli_app, ["--version"])
    assert res.exit_code == 0
    assert "Scout" in res.stdout

    res = runner.invoke(cli_app, ["--no-color", "plugins", "list"])
    assert res.exit_code == 0
    assert "username" in res.stdout
    assert "domain" in res.stdout

    res = runner.invoke(
        cli_app,
        ["--no-color", "--no-cache", "--out-dir", str(tmp_path), "--output", "console,json", "phone", "+14155552671"],
    )
    assert res.exit_code == 0
    assert "+14155552671" in res.stdout
    assert list(tmp_path.glob("scout_*.json"))
    assert (tmp_path / "metrics.json").exists()

    # plugins info command
    res_info = runner.invoke(cli_app, ["--no-color", "plugins", "info", "username"])
    assert res_info.exit_code == 0
    assert "username" in res_info.stdout
    assert "api_version" in res_info.stdout

    # config get/set commands (including refusal to write plaintext secrets)
    res_get = runner.invoke(cli_app, ["--no-color", "config", "get", "app.profile"])
    assert res_get.exit_code == 0
    assert "standard" in res_get.stdout

    cfg_target = tmp_path / "test_config.yaml"
    res_set = runner.invoke(
        cli_app, ["--no-color", "config", "set", "net.timeout", "12.5", "--file", str(cfg_target)]
    )
    assert res_set.exit_code == 0
    assert cfg_target.exists()
    assert "12.5" in cfg_target.read_text(encoding="utf-8")

    res_secret = runner.invoke(
        cli_app,
        ["--no-color", "config", "set", "secrets.hibp_api_key", "plaintext_key", "--file", str(cfg_target)],
    )
    assert res_secret.exit_code == 1

    res = runner.invoke(
        cli_app,
        ["--no-color", "--no-cache", "image", str(sample_png)],
    )
    assert res.exit_code == 0
    assert "image/png" in res.stdout

    res = runner.invoke(
        cli_app,
        ["--no-color", "--dry-run", "report", "--nick", "johndoe,alice", "--domain", "example.com,iana.org"],
    )
    assert res.exit_code == 0
    assert "johndoe" in res.stdout
    assert "alice" in res.stdout
    assert "iana.org" in res.stdout

    # Multi-target phone via comma
    res = runner.invoke(
        cli_app,
        ["--no-color", "--no-cache", "phone", "+14155552671,+442079460958"],
    )
    assert res.exit_code == 0
    assert "+14155552671" in res.stdout
    # Unknown output format must fail validation with exit code 1
    bad_fmt = runner.invoke(cli_app, ["--no-color", "--output", "htmll", "phone", "+14155552671"])
    assert bad_fmt.exit_code == 1


@pytest.mark.asyncio
async def test_web_ui_and_rest_api(tmp_config: ScoutConfig) -> None:
    web = create_app(config=tmp_config, auth_token="secret-token-123")
    transport = httpx.ASGITransport(app=web)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Unauthorized without token
        assert (await client.get("/api/v1/plugins")).status_code == 401

        headers = {"X-Scout-Token": "secret-token-123"}
        resp = await client.get("/", headers=headers)
        assert resp.status_code == 200
        assert "Scout" in resp.text
        assert "Content-Security-Policy" in resp.headers

        plugins = (await client.get("/api/v1/plugins", headers=headers)).json()
        assert len(plugins) >= 5

        cfg = (await client.get("/api/v1/config", headers=headers)).json()
        assert "secrets" in cfg

        # Invalid profile must return 400 immediately
        bad_prof = await client.post(
            "/api/v1/jobs",
            headers=headers,
            json={"queries": [{"type": "phone", "value": "+14155552671"}], "profile": "invalid_prof"},
        )
        assert bad_prof.status_code == 400

        # Submit a phone job via REST API
        created = await client.post(
            "/api/v1/jobs",
            headers=headers,
            json={"queries": [{"type": "phone", "value": "+14155552671"}], "profile": "quick"},
        )
        assert created.status_code == 200
        job_id = created.json()["job_id"]

        # Wait briefly for background phone job to complete
        for _ in range(20):
            detail = await client.get(f"/api/v1/jobs/{job_id}", headers=headers)
            assert detail.status_code == 200
            if detail.json()["status"] == "completed":
                break
            await asyncio.sleep(0.05)

        assert detail.json()["status"] == "completed"
        assert detail.json()["report"]["modules"][0]["summary"]["e164"] == "+14155552671"

        # Verify export endpoints
        exp_json = await client.get(f"/api/v1/jobs/{job_id}/export/json", headers=headers)
        assert exp_json.status_code == 200
        exp_html = await client.get(f"/api/v1/jobs/{job_id}/export/html", headers=headers)
        assert exp_html.status_code == 200
        assert "<html" in exp_html.text.lower()
