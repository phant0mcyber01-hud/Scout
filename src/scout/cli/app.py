"""Scout CLI built with Typer and Rich (FR-01, §5)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from scout import __version__
from scout.cache.sqlite_cache import SQLiteCache
from scout.core.config import ScoutConfig, load_config
from scout.core.errors import ExitCode, ScoutError, ValidationError
from scout.core.i18n import t
from scout.core.logging import setup_logging
from scout.core.models import InputType, JobSpec, ModuleStatus, QueryItem, Report
from scout.core.orchestrator import Orchestrator
from scout.core.registry import PluginRegistry
from scout.core.security import set_private_dir_permissions, set_private_permissions
from scout.report.exporters import export_report
from scout.report.redactor import redact_report

app = typer.Typer(
    name="scout",
    help="Scout — modular OSINT aggregation framework",
    no_args_is_help=True,
    rich_markup_mode="rich",
)
config_app = typer.Typer(help="Manage Scout configuration")
plugins_app = typer.Typer(help="Inspect and manage Scout plugins")
cache_app = typer.Typer(help="Inspect and purge Scout cache")
app.add_typer(config_app, name="config")
app.add_typer(plugins_app, name="plugins")
app.add_typer(cache_app, name="cache")


@dataclass
class CLIState:
    config: ScoutConfig
    console: Console
    profile: str = "standard"
    output_formats: list[str] = field(default_factory=lambda: ["console"])
    out_dir: str = "./output"
    no_cache: bool = False
    cache_ttl: int | None = None
    redact: list[str] = field(default_factory=list)
    dry_run: bool = False
    quiet: bool = False
    verbose: bool = False
    locale: str = "ru"


def _parse_duration_seconds(expr: str) -> int:
    m = re.fullmatch(r"(\d+)\s*([smhd]?)", expr.strip().lower())
    if not m:
        raise ValidationError(f"Invalid duration '{expr}'. Examples: 30m, 24h, 7d.")
    val = int(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return val * mult


def _split_targets(values: str | list[str] | None, allow_existing_path: bool = False) -> list[str]:
    """Split comma-separated and/or repeated CLI target arguments, preserving order."""
    if not values:
        return []
    raw_list = [values] if isinstance(values, str) else values
    seen: set[str] = set()
    out: list[str] = []
    for chunk in raw_list:
        if allow_existing_path and Path(chunk.strip()).exists():
            items = [chunk.strip()]
        else:
            items = [part.strip() for part in chunk.split(",")]
        for cleaned in items:
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
    return out


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"Scout {__version__}")
        raise typer.Exit(0)


_VALID_OUTPUT_FORMATS = frozenset({"console", "json", "html", "md", "markdown", "csv", "pdf"})


@app.callback()
def global_options(
    ctx: typer.Context,
    profile: Annotated[str | None, typer.Option("--profile", help="Execution profile: quick, standard, deep, stealth")] = None,
    output: Annotated[str, typer.Option("--output", help="Comma-separated outputs: console,json,html,md,csv,pdf")] = "console",
    out_dir: Annotated[str | None, typer.Option("--out-dir", help="Directory for exported reports")] = None,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Bypass SQLite cache")] = False,
    cache_ttl: Annotated[int | None, typer.Option("--cache-ttl", help="Override cache TTL in seconds")] = None,
    proxy: Annotated[str | None, typer.Option("--proxy", help="HTTP/SOCKS5 proxy URL")] = None,
    proxy_file: Annotated[str | None, typer.Option("--proxy-file", help="Path to proxies.txt")] = None,
    threads: Annotated[int | None, typer.Option("--threads", help="Max concurrent requests")] = None,
    timeout: Annotated[float | None, typer.Option("--timeout", help="HTTP request timeout in seconds")] = None,
    redact: Annotated[str | None, typer.Option("--redact", help="Comma-separated fields to redact (email,phone,nick)")] = None,
    insecure: Annotated[bool, typer.Option("--insecure", help="Disable TLS verification (NOT recommended)")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", help="Minimal output")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", help="Verbose debug logging")] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable ANSI colors")] = False,
    locale: Annotated[str | None, typer.Option("--locale", help="UI language: ru or en")] = None,
    config_path: Annotated[str | None, typer.Option("--config", help="Path to config.yaml")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Preview execution plan without network calls")] = False,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show Scout version and exit"),
    ] = False,
) -> None:
    _ = version

    disable_color = no_color or bool(os.getenv("NO_COLOR"))
    console = Console(no_color=disable_color, quiet=quiet)

    try:
        cfg = load_config(config_path=config_path, profile=profile)
    except ScoutError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(int(exc.exit_code)) from exc

    if out_dir:
        cfg.app.out_dir = out_dir
    if threads is not None:
        cfg.net.max_concurrency = max(1, threads)
    if timeout is not None:
        cfg.net.timeout = max(0.5, timeout)
    if proxy:
        cfg.net.proxy.enabled = True
        cfg.net.proxy.url = proxy
    if proxy_file:
        cfg.net.proxy.enabled = True
        cfg.net.proxy.list_file = proxy_file
    if insecure:
        cfg.net.verify_tls = False

    active_locale = locale or cfg.app.locale
    if insecure and not quiet:
        console.print(f"[bold yellow]{t('insecure_warning', active_locale)}[/bold yellow]")

    log_level = "DEBUG" if verbose else cfg.app.log_level
    setup_logging(level=log_level, log_dir=cfg.app.log_dir, redact_logs=cfg.app.redact_logs)

    formats = [f.strip().lower() for f in output.split(",") if f.strip()]
    invalid_formats = [f for f in formats if f not in _VALID_OUTPUT_FORMATS]
    if invalid_formats:
        valid_str = ", ".join(sorted(_VALID_OUTPUT_FORMATS))
        console.print(f"[red]Error:[/red] Unknown output format(s): {', '.join(invalid_formats)}. Valid: {valid_str}")
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    redact_list = [f.strip().lower() for f in (redact or "").split(",") if f.strip()]

    ctx.obj = CLIState(
        config=cfg,
        console=console,
        profile=cfg.app.profile,
        output_formats=formats,
        out_dir=cfg.app.out_dir,
        no_cache=no_cache,
        cache_ttl=cache_ttl,
        redact=redact_list,
        dry_run=dry_run,
        quiet=quiet,
        verbose=verbose,
        locale=active_locale,
    )


def _render_console_report(report: Report, console: Console) -> None:
    console.print(
        Panel.fit(
            f"[bold cyan]Scout OSINT Report[/bold cyan]  [dim]{report.job_id}[/dim]\n"
            f"Profile: [bold]{report.profile}[/bold] | Duration: [bold]{report.meta.duration_ms} ms[/bold] | "
            f"Requests: {report.meta.metrics.requests_total} (failed: {report.meta.metrics.requests_failed}) | "
            f"Cache hits: {report.meta.metrics.cache_hits}",
            border_style="cyan",
        )
    )

    for mod in report.modules:
        style = "green" if mod.status == ModuleStatus.OK else ("yellow" if mod.status in {ModuleStatus.PARTIAL, ModuleStatus.SKIPPED} else "red")
        table = Table(
            title=f"[bold]{mod.module}[/bold] ({mod.query}) [{style}]{mod.status.value}[/{style}] — {mod.duration_ms} ms",
            show_lines=False,
        )
        table.add_column("Key / Site", style="cyan", no_wrap=True)
        table.add_column("Value / URL")

        if mod.summary:
            for k, v in mod.summary.items():
                table.add_row(str(k), json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v))

        found_sites = [f for f in mod.findings if f.get("site") and f.get("status") == "found"]
        for f in found_sites[:25]:
            table.add_row(f"[green]{f['site']}[/green]", str(f.get("url", "")))
        if len(found_sites) > 25:
            table.add_row("...", f"+{len(found_sites) - 25} more (export to JSON/HTML to view all)")

        # Display phone presence deep-links inside table, and full un-truncated dorks below
        dorks_to_print: list[dict[str, str]] = []
        for f in mod.findings:
            if f.get("type") == "presence_links" and isinstance(f.get("links"), dict):
                for messenger, link in f["links"].items():
                    table.add_row(f"[magenta]{messenger}[/magenta]", str(link))
            elif f.get("type") == "google_dorks" and isinstance(f.get("dorks"), list):
                dorks_to_print.extend(f["dorks"])

        if mod.errors:
            table.add_row("[red]errors[/red]", "; ".join(mod.errors))

        console.print(table)

        if dorks_to_print:
            console.print(f"[bold blue]Search Dorks ({mod.query}):[/bold blue]")
            for dork in dorks_to_print:
                cat = dork.get("category", "dork")
                console.print(
                    f"  [dim]\\[{cat}][/dim] [bold]{dork.get('label', '')}[/bold]\n"
                    f"    Query: [cyan]{dork.get('query', '')}[/cyan]\n"
                    f"    URL:   {dork.get('url', '')}",
                    soft_wrap=True,
                )

    console.print(f"[dim]{report.disclaimer}[/dim]")


def _run_job(state: CLIState, queries: list[QueryItem], modules: list[str] | None = None) -> None:
    spec = JobSpec(
        queries=queries,
        modules=modules,
        profile=state.profile,
        use_cache=not state.no_cache,
        cache_ttl=state.cache_ttl,
        redact_fields=state.redact,
        dry_run=state.dry_run,
    )
    orch = Orchestrator(state.config)

    prev_sigterm = None
    has_sigterm = hasattr(signal, "SIGTERM")

    def _handle_sigterm(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    try:
        if has_sigterm:
            try:
                prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            except (ValueError, OSError):
                has_sigterm = False
        if state.dry_run:
            report = asyncio.run(orch.execute(spec))
        else:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("{task.completed}/{task.total}"),
                TimeElapsedColumn(),
                console=state.console,
                transient=True,
                disable=state.quiet,
            ) as progress:
                tasks: dict[str, int] = {}

                def _cb(mod_name: str, done: int, total: int, msg: str) -> None:
                    if mod_name not in tasks:
                        tasks[mod_name] = progress.add_task(f"[cyan]{mod_name}[/cyan]", total=max(1, total))
                    progress.update(
                        tasks[mod_name],
                        completed=done,
                        total=max(1, total),
                        description=f"[cyan]{mod_name}[/cyan] {msg}",
                    )

                report = asyncio.run(orch.execute(spec, progress_cb=_cb))
    except KeyboardInterrupt:
        state.console.print(f"\n[yellow]{t('interrupted', state.locale)}[/yellow]")
        raise typer.Exit(int(ExitCode.INTERRUPTED)) from None
    except ScoutError as exc:
        state.console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(int(exc.exit_code)) from exc
    finally:
        if has_sigterm and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)

    final_report = redact_report(report, state.redact) if state.redact else report

    if "console" in state.output_formats:
        _render_console_report(final_report, state.console)

    file_formats = [f for f in state.output_formats if f != "console"]
    if file_formats:
        written = export_report(final_report, file_formats, state.out_dir, redact_fields=state.redact)
        for p in written:
            state.console.print(f"[green]{t('report_saved', state.locale, path=str(p.resolve()))}[/green]")
        out_path = Path(state.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        set_private_dir_permissions(out_path)
        metrics_path = out_path / "metrics.json"
        metrics_payload = {
            "job_id": final_report.job_id,
            "profile": final_report.profile,
            **final_report.meta.metrics.model_dump(mode="json"),
        }
        metrics_path.write_text(json.dumps(metrics_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        set_private_permissions(metrics_path)

    # Exit code per §5
    if any(m.status == ModuleStatus.ERROR for m in report.modules):
        raise typer.Exit(int(ExitCode.PARTIAL_SUCCESS))


@app.command()
def nick(
    ctx: typer.Context,
    username: Annotated[str, typer.Argument(help="Target username(s), comma-separated (e.g. alice,bob)")],
    sites_file: Annotated[str | None, typer.Option("--sites-file", help="Custom sites YAML file")] = None,
) -> None:
    """Check one or more usernames across public platforms."""
    state: CLIState = ctx.obj
    opts = {"sites_file": sites_file} if sites_file else {}
    targets = _split_targets(username)
    if not targets:
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    _run_job(state, [QueryItem(type=InputType.USERNAME, value=t, options=opts) for t in targets], modules=["username"])


@app.command()
def email(
    ctx: typer.Context,
    address: Annotated[str, typer.Argument(help="Target email address(es), comma-separated")],
    dump: Annotated[str | None, typer.Option("--dump", help="Optional local CSV/SQLite breach dump")] = None,
) -> None:
    """Inspect one or more emails: DNS (MX/SPF/DMARC), HIBP v3 breaches, and public services."""
    state: CLIState = ctx.obj
    opts = {"local_dump_path": dump} if dump else {}
    targets = _split_targets(address)
    if not targets:
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    _run_job(state, [QueryItem(type=InputType.EMAIL, value=t, options=opts) for t in targets], modules=["email"])


@app.command()
def phone(
    ctx: typer.Context,
    number: Annotated[str, typer.Argument(help="Target phone number(s), comma-separated (e.g. +14155552671,+442079460958)")],
    region: Annotated[str | None, typer.Option("--region", help="Default ISO country code (e.g. RU, US)")] = None,
) -> None:
    """Parse one or more phone numbers and generate messenger deep-links."""
    state: CLIState = ctx.obj
    opts = {"region": region} if region else {}
    targets = _split_targets(number)
    if not targets:
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    _run_job(state, [QueryItem(type=InputType.PHONE, value=t, options=opts) for t in targets], modules=["phone"])


@app.command()
def domain(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Target domain(s) or URL(s), comma-separated")],
) -> None:
    """Collect RDAP/WHOIS, DNS records, CT subdomains, SSL cert, and HTTP tech headers."""
    state: CLIState = ctx.obj
    targets = _split_targets(target)
    if not targets:
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    _run_job(state, [QueryItem(type=InputType.DOMAIN, value=t) for t in targets], modules=["domain"])


@app.command()
def image(
    ctx: typer.Context,
    path: Annotated[str, typer.Argument(help="Path(s) to local image file(s), comma-separated")],
    strip_metadata: Annotated[bool, typer.Option("--strip-metadata", help="Write a sanitized copy without metadata")] = False,
) -> None:
    """Extract EXIF/GPS/XMP metadata, magic-bytes MIME, and cryptographic/perceptual hashes."""
    state: CLIState = ctx.obj
    opts = {"strip_metadata": strip_metadata}
    targets = _split_targets(path, allow_existing_path=True)
    if not targets:
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    _run_job(state, [QueryItem(type=InputType.IMAGE, value=t, options=opts) for t in targets], modules=["image"])


@app.command()
def report(
    ctx: typer.Context,
    nick_val: Annotated[list[str] | None, typer.Option("--nick", help="Username target(s), comma-separated or repeatable")] = None,
    email_val: Annotated[list[str] | None, typer.Option("--email", help="Email target(s), comma-separated or repeatable")] = None,
    phone_val: Annotated[list[str] | None, typer.Option("--phone", help="Phone target(s), comma-separated or repeatable")] = None,
    domain_val: Annotated[list[str] | None, typer.Option("--domain", help="Domain target(s), comma-separated or repeatable")] = None,
    image_val: Annotated[list[str] | None, typer.Option("--image", help="Image path target(s), comma-separated or repeatable")] = None,
) -> None:
    """Run multiple targets and produce a unified OSINT report."""
    state: CLIState = ctx.obj
    queries: list[QueryItem] = []
    for val in _split_targets(nick_val):
        queries.append(QueryItem(type=InputType.USERNAME, value=val))
    for val in _split_targets(email_val):
        queries.append(QueryItem(type=InputType.EMAIL, value=val))
    for val in _split_targets(phone_val):
        queries.append(QueryItem(type=InputType.PHONE, value=val))
    for val in _split_targets(domain_val):
        queries.append(QueryItem(type=InputType.DOMAIN, value=val))
    for val in _split_targets(image_val, allow_existing_path=True):
        queries.append(QueryItem(type=InputType.IMAGE, value=val))
    if not queries:
        state.console.print("[red]Provide at least one target (--nick, --email, --phone, --domain, --image).[/red]")
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    _run_job(state, queries)


@app.command()
def serve(
    ctx: typer.Context,
    host: Annotated[str, typer.Option("--host", help="Bind address (default 127.0.0.1)")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind port")] = 8080,
    auth_token: Annotated[str | None, typer.Option("--auth-token", help="Optional API/UI auth token")] = None,
) -> None:
    """Start the local Scout Web-UI and REST API server."""
    import uvicorn

    from scout.web.app import create_app

    state: CLIState = ctx.obj
    web_app = create_app(config=state.config, auth_token=auth_token or os.getenv("SCOUT_AUTH_TOKEN"))
    state.console.print(f"[bold cyan]Scout Web-UI[/bold cyan] running at http://{host}:{port}")
    uvicorn.run(web_app, host=host, port=port, log_level="warning" if state.quiet else "info")


def _parse_config_value(raw: str) -> object:
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in {"null", "none"}:
        return None
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        return float(raw)
    except ValueError:
        return raw


@config_app.command("show")
def config_show(ctx: typer.Context) -> None:
    """Display active configuration with secrets masked."""
    state: CLIState = ctx.obj
    state.console.print_json(json.dumps(state.config.safe_dump(), ensure_ascii=False))


@config_app.command("list")
def config_list(ctx: typer.Context) -> None:
    """Alias for `config show` — display active configuration with secrets masked."""
    config_show(ctx)


@config_app.command("get")
def config_get(
    ctx: typer.Context,
    key: Annotated[str, typer.Argument(help="Dotted config key (e.g. app.profile, net.timeout)")],
) -> None:
    """Read a single configuration value (secrets are masked)."""
    state: CLIState = ctx.obj
    data: object = state.config.safe_dump()
    for part in key.split("."):
        if isinstance(data, dict) and part in data:
            data = data[part]
        else:
            state.console.print(f"[red]Error:[/red] Unknown config key '{key}'.")
            raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    if isinstance(data, (dict, list)):
        state.console.print_json(json.dumps(data, ensure_ascii=False))
    else:
        typer.echo(str(data))


@config_app.command("set")
def config_set(
    ctx: typer.Context,
    key: Annotated[str, typer.Argument(help="Dotted config key (e.g. app.profile, net.timeout)")],
    value: Annotated[str, typer.Argument(help="New value")],
    config_file: Annotated[Path | None, typer.Option("--file", help="Target YAML config file")] = None,
) -> None:
    """Update a non-secret configuration value in config/config.yaml."""
    state: CLIState = ctx.obj
    parts = [p.strip() for p in key.split(".") if p.strip()]
    if not parts:
        state.console.print("[red]Error:[/red] Empty config key.")
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    if parts[0] == "secrets":
        state.console.print(
            "[red]Error:[/red] Refusing to write secrets to YAML in plaintext.\n"
            "Set secret keys via `.env`, environment variables (e.g. `HIBP_API_KEY`), or system keyring."
        )
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))

    target_path = config_file or Path("config/config.yaml")
    raw: dict[str, object]
    if target_path.exists():
        loaded = yaml.safe_load(target_path.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            state.console.print(f"[red]Error:[/red] '{target_path}' must contain a YAML mapping.")
            raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
        raw = loaded
    else:
        raw = state.config.model_dump()
        # Never persist actual secret values from environment into YAML
        raw["secrets"] = {
            "hibp_api_key": "${HIBP_API_KEY}",
            "shodan_api_key": "${SHODAN_API_KEY}",
            "virustotal_api_key": "${VIRUSTOTAL_API_KEY}",
            "urlscan_api_key": "${URLSCAN_API_KEY}",
            "numverify_api_key": "${NUMVERIFY_API_KEY}",
        }

    cursor: dict[str, object] = raw
    for part in parts[:-1]:
        existing = cursor.get(part)
        if not isinstance(existing, dict):
            existing = {}
            cursor[part] = existing
        cursor = existing
    cursor[parts[-1]] = _parse_config_value(value)

    try:
        ScoutConfig.model_validate(raw)
    except Exception as exc:
        state.console.print(f"[red]Error:[/red] Invalid value for '{key}': {exc}")
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR)) from exc

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8")
    set_private_permissions(target_path)
    state.console.print(f"[green]Updated {key} = {value} in {target_path}[/green]")


@config_app.command("validate")
def config_validate(ctx: typer.Context) -> None:
    """Validate configuration file and print status."""
    state: CLIState = ctx.obj
    state.console.print("[green]Configuration is valid.[/green]")


@plugins_app.command("list")
def plugins_list(ctx: typer.Context) -> None:
    """List all discovered Scout plugins."""
    state: CLIState = ctx.obj
    reg = PluginRegistry()
    reg.discover(disabled=state.config.modules.disabled)
    table = Table(title="Scout Plugins")
    table.add_column("Name", style="cyan")
    table.add_column("Version")
    table.add_column("Inputs")
    table.add_column("Enabled")
    table.add_column("Description")
    for p in reg.list_all():
        table.add_row(
            str(p["name"]),
            str(p["version"]),
            ", ".join(p["inputs"]) if isinstance(p["inputs"], list) else str(p["inputs"]),
            "[green]yes[/green]" if p["enabled"] else "[red]no[/red]",
            str(p["description"]),
        )
    state.console.print(table)


@plugins_app.command("info")
def plugins_info(
    ctx: typer.Context,
    name: Annotated[str, typer.Argument(help="Plugin name (e.g. username, domain)")],
) -> None:
    """Show full manifest metadata for a Scout plugin."""
    state: CLIState = ctx.obj
    reg = PluginRegistry()
    reg.discover(disabled=state.config.modules.disabled)
    mod = reg.get(name)
    if mod is None:
        state.console.print(f"[red]Error:[/red] Plugin '{name}' not found.")
        raise typer.Exit(int(ExitCode.VALIDATION_ERROR))
    manifest = mod.manifest().model_dump(mode="json")
    manifest["enabled"] = reg.is_enabled(name)
    manifest["priority"] = mod.priority
    state.console.print_json(json.dumps(manifest, ensure_ascii=False))


@cache_app.command("stats")
def cache_stats(ctx: typer.Context) -> None:
    """Show SQLite cache statistics."""
    state: CLIState = ctx.obj
    cache = SQLiteCache(state.config.cache.path, default_ttl=state.config.cache.ttl_seconds)
    state.console.print_json(json.dumps(cache.stats(), ensure_ascii=False))


@cache_app.command("purge")
def cache_purge(
    ctx: typer.Context,
    older_than: Annotated[str | None, typer.Option("--older-than", help="Purge entries older than (e.g. 7d, 24h)")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation prompt")] = False,
) -> None:
    """Purge cached entries."""
    state: CLIState = ctx.obj
    if not yes:
        confirmed = typer.confirm("Are you sure you want to purge the Scout cache?")
        if not confirmed:
            raise typer.Exit(0)
    cache = SQLiteCache(state.config.cache.path, default_ttl=state.config.cache.ttl_seconds)
    seconds = _parse_duration_seconds(older_than) if older_than else None
    removed = cache.purge(older_than_seconds=seconds)
    state.console.print(f"[green]{t('cache_purged', state.locale, count=removed)}[/green]")


@cache_app.command("export")
def cache_export(
    ctx: typer.Context,
    dest: Annotated[Path, typer.Argument(help="Output JSON file path")],
) -> None:
    """Export active cache entries to a JSON file."""
    state: CLIState = ctx.obj
    cache = SQLiteCache(state.config.cache.path, default_ttl=state.config.cache.ttl_seconds)
    dest.write_text(json.dumps(cache.export_all(), indent=2, ensure_ascii=False), encoding="utf-8")
    state.console.print(f"[green]Exported cache to {dest}[/green]")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(Exception):
                reconfigure(encoding="utf-8", errors="replace")
    app()
