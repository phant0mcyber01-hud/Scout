"""Multi-format report exporters: JSON, HTML, Markdown, CSV, and optional PDF (FR-17, FR-60..66)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scout.core.models import Report
from scout.core.security import set_private_dir_permissions, set_private_permissions
from scout.report.redactor import redact_report

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def render_json(report: Report) -> str:
    return json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)


def render_html(report: Report) -> str:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html.j2")
    return template.render(report=report)


def render_markdown(report: Report) -> str:
    lines: list[str] = [
        f"# Scout OSINT Report (`{report.job_id}`)",
        "",
        f"- **Created:** {report.created_at}",
        f"- **Profile:** `{report.profile}`",
        f"- **Duration:** {report.meta.duration_ms} ms",
        f"- **Purpose:** {report.purpose}",
        f"- **SHA-256:** `{report.meta.content_sha256}`",
        "",
        f"> **Disclaimer:** {report.disclaimer}",
        "",
    ]
    for mod in report.modules:
        lines.append(f"## Module: `{mod.module}` (`{mod.query}`)")
        lines.append("")
        lines.append(f"- **Status:** `{mod.status.value}` | **Duration:** {mod.duration_ms} ms | **Cached:** {mod.cached}")
        if mod.summary:
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(mod.summary, indent=2, ensure_ascii=False))
            lines.append("```")
        if mod.findings:
            lines.append("")
            lines.append("### Findings")
            lines.append("")
            for f in mod.findings:
                if "site" in f and "url" in f:
                    lines.append(
                        f"- **{f['site']}** (`{f.get('status')}`, conf={f.get('confidence')}): {f['url']}"
                    )
                else:
                    lines.append(f"- `{f.get('type', 'item')}`: `{json.dumps(f, ensure_ascii=False)[:300]}`")
        if mod.errors:
            lines.append("")
            lines.append(f"**Errors:** {'; '.join(mod.errors)}")
        lines.append("")
    return "\n".join(lines)


def render_csv(report: Report) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["job_id", "module", "query", "status", "finding_key", "url_or_value", "confidence"])
    for mod in report.modules:
        if not mod.findings:
            writer.writerow([report.job_id, mod.module, mod.query, mod.status.value, "", "", ""])
            continue
        for f in mod.findings:
            if "site" in f:
                writer.writerow(
                    [
                        report.job_id,
                        mod.module,
                        mod.query,
                        f.get("status", mod.status.value),
                        f.get("site", ""),
                        f.get("url", ""),
                        f.get("confidence", ""),
                    ]
                )
            else:
                writer.writerow(
                    [
                        report.job_id,
                        mod.module,
                        mod.query,
                        mod.status.value,
                        f.get("type", "finding"),
                        json.dumps(f, ensure_ascii=False),
                        "",
                    ]
                )
    return buf.getvalue()


def export_report(
    report: Report,
    formats: list[str],
    out_dir: str | Path,
    redact_fields: list[str] | None = None,
) -> list[Path]:
    """Export a Report to one or more formats and return written file paths."""
    final_report = redact_report(report, redact_fields or [])
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    set_private_dir_permissions(target_dir)
    stem = f"scout_{final_report.job_id[:8]}"
    written: list[Path] = []

    for fmt in formats:
        fmt_clean = fmt.strip().lower()
        if fmt_clean == "console":
            continue
        if fmt_clean == "json":
            path = target_dir / f"{stem}.json"
            path.write_text(render_json(final_report), encoding="utf-8")
            set_private_permissions(path)
            written.append(path)
        elif fmt_clean == "html":
            path = target_dir / f"{stem}.html"
            path.write_text(render_html(final_report), encoding="utf-8")
            set_private_permissions(path)
            written.append(path)
        elif fmt_clean in {"md", "markdown"}:
            path = target_dir / f"{stem}.md"
            path.write_text(render_markdown(final_report), encoding="utf-8")
            set_private_permissions(path)
            written.append(path)
        elif fmt_clean == "csv":
            path = target_dir / f"{stem}.csv"
            path.write_text(render_csv(final_report), encoding="utf-8")
            set_private_permissions(path)
            written.append(path)
        elif fmt_clean == "pdf":
            path = target_dir / f"{stem}.pdf"
            html_content = render_html(final_report)
            try:
                import weasyprint  # type: ignore[import-not-found]

                weasyprint.HTML(string=html_content).write_pdf(str(path))
                set_private_permissions(path)
                written.append(path)
            except ImportError as exc:
                raise RuntimeError(
                    "PDF export requires optional dependency `weasyprint`. "
                    "Install with `pip install 'scout-osint[pdf]'`."
                ) from exc
    return written
