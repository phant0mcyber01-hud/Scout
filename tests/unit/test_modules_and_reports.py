"""Unit & contract tests for OSINT modules, Orchestrator, and Report exporters."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import jsonschema
import pytest
import respx

from scout.cache.sqlite_cache import SQLiteCache
from scout.core.config import ScoutConfig
from scout.core.models import InputType, JobSpec, ModuleResult, ModuleStatus, QueryItem
from scout.core.orchestrator import Orchestrator, compute_report_sha256
from scout.core.registry import PluginRegistry
from scout.net.client import ScoutHttpClient
from scout.report.exporters import export_report, render_csv, render_html, render_markdown
from scout.report.redactor import redact_report
from scout.report.schema import REPORT_SCHEMA_V1
from scout.sdk.base import BaseModule, Context


@pytest.mark.asyncio
async def test_username_module_strategies(tmp_path: Path, tmp_config: ScoutConfig) -> None:
    sites_file = tmp_path / "custom_sites.yaml"
    sites_file.write_text(
        """
- name: site_status_ok
  url_template: "https://example.com/u/{username}"
  check_type: status_code
  positive_status: [200]
  negative_status: [404]
- name: site_status_404
  url_template: "https://example.org/u/{username}"
  check_type: status_code
  positive_status: [200]
  negative_status: [404]
- name: site_regex_found
  url_template: "https://example.net/{username}"
  check_type: body_regex
  positive_status: [200]
  positive_regex: "profile:{username}"
- name: site_redirect_missing
  url_template: "https://example.edu/{username}"
  check_type: redirect
  positive_status: [200]
  negative_status: [302]
""",
        encoding="utf-8",
    )

    with respx.mock() as mock:
        mock.get("https://example.com/u/alice").mock(return_value=httpx.Response(200, text="hi"))
        mock.get("https://example.org/u/alice").mock(return_value=httpx.Response(404))
        mock.get("https://example.net/alice").mock(return_value=httpx.Response(200, text="profile:alice"))
        mock.get("https://example.edu/alice").mock(return_value=httpx.Response(302, headers={"Location": "/login"}))

        async with ScoutHttpClient(tmp_config.net) as http:
            orch = Orchestrator(tmp_config, http_client=http)
            spec = JobSpec(
                queries=[QueryItem(type=InputType.USERNAME, value="alice", options={"sites_file": str(sites_file)})],
                profile="quick",
                use_cache=False,
            )
            report = await orch.execute(spec)

    assert len(report.modules) == 1
    mod = report.modules[0]
    assert mod.status == ModuleStatus.OK
    assert mod.summary["found"] == 2
    assert mod.summary["not_found"] == 2

    # Contract validation against JSON Schema v1.0
    jsonschema.validate(instance=report.model_dump(mode="json"), schema=REPORT_SCHEMA_V1)
    assert report.meta.content_sha256 == compute_report_sha256(report)


@pytest.mark.asyncio
async def test_email_module_skips_hibp_without_key_and_checks_local_csv(
    tmp_path: Path, tmp_config: ScoutConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump_csv = tmp_path / "dump.csv"
    dump_csv.write_text("email,source\nalice@example.com,public_test_dataset\n", encoding="utf-8")

    services_yaml = tmp_path / "services.yaml"
    services_yaml.write_text(
        """
- name: gravatar
  method: GET
  endpoint: "https://www.gravatar.com/{md5}.json"
  found_indicator:
    status_code: 200
    body_contains: "entry"
  country: US
""",
        encoding="utf-8",
    )

    from scout.modules.email import EmailModule

    async def _fake_dns(self: EmailModule, domain: str) -> dict[str, object]:
        return {"domain": domain, "mx": ["10 mail.example.com."], "spf": "v=spf1 ~all", "dmarc": "v=DMARC1; p=none"}

    monkeypatch.setattr(EmailModule, "_check_dns", _fake_dns)

    with respx.mock() as mock:
        mock.get(url__regex=r"https://www\.gravatar\.com/.*\.json").mock(
            return_value=httpx.Response(200, json={"entry": [{"id": "1"}]})
        )
        async with ScoutHttpClient(tmp_config.net) as http:
            orch = Orchestrator(tmp_config, http_client=http)
            spec = JobSpec(
                queries=[
                    QueryItem(
                        type=InputType.EMAIL,
                        value="Alice@Example.com",
                        options={"local_dump_path": str(dump_csv), "services_file": str(services_yaml)},
                    )
                ],
                use_cache=False,
            )
            report = await orch.execute(spec)

    mod = report.modules[0]
    assert mod.status == ModuleStatus.OK
    assert mod.summary["hibp_status"] == "skipped"
    assert mod.summary["hibp_reason"] == "missing_api_key"
    assert mod.summary["services_found"] == 1
    assert mod.summary["has_mx"] is True


@pytest.mark.asyncio
async def test_phone_and_image_modules_and_exporters(
    tmp_path: Path, tmp_config: ScoutConfig, sample_png: Path
) -> None:
    orch = Orchestrator(tmp_config)
    spec = JobSpec(
        queries=[
            QueryItem(type=InputType.PHONE, value="+14155552671"),
            QueryItem(type=InputType.IMAGE, value=str(sample_png), options={"strip_metadata": True}),
        ],
        use_cache=True,
    )
    report = await orch.execute(spec)
    assert len(report.modules) == 2

    phone_mod = next(m for m in report.modules if m.module == "phone")
    assert phone_mod.summary["e164"] == "+14155552671"
    assert phone_mod.summary["country"] == "US"
    assert phone_mod.summary["dorks_generated"] >= 10
    dorks_finding = next(f for f in phone_mod.findings if f.get("type") == "google_dorks")
    categories = {d["category"] for d in dorks_finding["dorks"]}
    assert {"general", "social_media", "classifieds", "reputation", "documents", "disposable"}.issubset(categories)

    img_mod = next(m for m in report.modules if m.module == "image")
    assert img_mod.summary["magic_mime"] == "image/png"
    assert img_mod.summary["dimensions"] == "32x32"
    assert img_mod.summary["phash"] is not None
    assert Path(img_mod.summary["sanitized_copy"]).exists()

    # Second run should hit cache
    report2 = await orch.execute(spec)
    assert report2.meta.metrics.cache_hits == 2

    # Redaction & export: must hide all phone formats without mangling ISO dates
    redacted = redact_report(report, ["phone"])
    redacted_json = json.dumps(redacted.model_dump(mode="json"))
    assert "+14155552671" not in redacted_json
    assert "4155552671" not in redacted_json
    assert redacted.created_at[:10] == report.created_at[:10]

    files = export_report(report, ["json", "html", "md", "csv"], tmp_path / "exports", redact_fields=["phone"])
    assert len(files) == 4
    assert "<html" in render_html(report).lower()
    assert "# Scout OSINT Report" in render_markdown(report)
    assert "job_id,module,query" in render_csv(report)


@pytest.mark.asyncio
async def test_orchestrator_isolates_module_errors(tmp_config: ScoutConfig, tmp_cache: SQLiteCache) -> None:
    class FailingModule(BaseModule):
        name = "boom"
        version = "1.0.0"
        inputs = {"username"}

        async def run(self, query: str, ctx: Context) -> ModuleResult:
            raise RuntimeError("simulated module crash")

    class OkModule(BaseModule):
        name = "okmod"
        version = "1.0.0"
        inputs = {"username"}

        async def run(self, query: str, ctx: Context) -> ModuleResult:
            return ModuleResult(module=self.name, query=query, summary={"ok": True})

    reg = PluginRegistry()
    reg.register(FailingModule())
    reg.register(OkModule())

    orch = Orchestrator(tmp_config, registry=reg, cache=tmp_cache)
    report = await orch.execute(
        JobSpec(queries=[QueryItem(type=InputType.USERNAME, value="tester")], use_cache=False)
    )
    statuses = {m.module: m.status for m in report.modules}
    assert statuses["boom"] == ModuleStatus.ERROR
    assert statuses["okmod"] == ModuleStatus.OK


def test_sites_database_integrity_and_size() -> None:
    import re

    import yaml

    from scout.core.security import validate_url_ssrf
    from scout.modules.username import _DEFAULT_SITES_FILE

    sites = yaml.safe_load(_DEFAULT_SITES_FILE.read_text(encoding="utf-8"))
    assert isinstance(sites, list)
    assert len(sites) >= 400

    names: set[str] = set()
    for site in sites:
        name = site["name"]
        assert name not in names, f"Duplicate site name: {name}"
        names.add(name)
        assert site["check_type"] in {"status_code", "body_regex", "header", "redirect"}
        url = site["url_template"].format(username="testuser")
        validate_url_ssrf(url)
        if site.get("positive_regex"):
            re.compile(str(site["positive_regex"]).format(username="testuser"))
        if site.get("negative_regex"):
            re.compile(str(site["negative_regex"]).format(username="testuser"))


@pytest.mark.asyncio
async def test_ct_logs_strict_subdomain_suffix_and_cache_normalization(
    tmp_config: ScoutConfig,
) -> None:
    from scout.modules.domain import DomainModule

    mod = DomainModule()
    with respx.mock() as mock:
        mock.get("https://crt.sh/?q=%25.example.com&output=json").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"name_value": "api.example.com\n*.dev.example.com"},
                    {"name_value": "notexample.com"},
                    {"name_value": "example.com"},
                ],
            )
        )
        async with ScoutHttpClient(tmp_config.net) as http:
            from scout.core.logging import get_logger

            ctx = Context(http=http, cache=None, logger=get_logger("test"), config=tmp_config, job_id="j1")
            ct = await mod._query_ct_logs("example.com", ctx)
            assert ct["subdomains"] == ["api.example.com", "dev.example.com"]

    # Cache normalization: "+1 415-555-2671" should hit cache stored for "+14155552671"
    orch = Orchestrator(tmp_config)
    await orch.execute(JobSpec(queries=[QueryItem(type=InputType.PHONE, value="+14155552671")]))
    rep2 = await orch.execute(JobSpec(queries=[QueryItem(type=InputType.PHONE, value="+1 415-555-2671")]))
    assert rep2.meta.metrics.cache_hits == 1


@pytest.mark.asyncio
async def test_domain_threat_intel_integrations(tmp_config: ScoutConfig) -> None:
    from scout.core.logging import get_logger
    from scout.modules.domain import DomainModule

    mod = DomainModule()
    async with ScoutHttpClient(tmp_config.net) as http:
        ctx = Context(http=http, cache=None, logger=get_logger("test"), config=tmp_config, job_id="ti-1")
        # Without keys all three providers skip cleanly
        assert (await mod._check_shodan("example.com", ctx))["status"] == "skipped"
        assert (await mod._check_virustotal("example.com", ctx))["status"] == "skipped"
        assert (await mod._check_urlscan("example.com", ctx))["status"] == "skipped"

        # With VirusTotal key configured, query is executed and parsed
        cfg_with_key = tmp_config.model_copy(deep=True)
        cfg_with_key.secrets.virustotal_api_key = "vt-test-key"
        ctx_vt = Context(http=http, cache=None, logger=get_logger("test"), config=cfg_with_key, job_id="ti-2")
        with respx.mock() as mock:
            mock.get("https://www.virustotal.com/api/v3/domains/example.com").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "reputation": 10,
                                "last_analysis_stats": {"harmless": 80, "malicious": 0},
                                "categories": {"Forcepoint": "information technology"},
                            }
                        }
                    },
                )
            )
            vt = await mod._check_virustotal("example.com", ctx_vt)
            assert vt["status"] == "ok"
            assert vt["reputation"] == 10
            assert vt["last_analysis_stats"]["malicious"] == 0
