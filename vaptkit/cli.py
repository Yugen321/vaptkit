"""vaptkit CLI.

Every scanning command requires BOTH a scope file with `authorized: true`
and the --confirm-authorized flag. This is not configurable away — see
vaptkit/core/scope.py.
"""
from __future__ import annotations

import sys

import click
import yaml

from .core.httpclient import ScopedSession
from .core.scope import ScopeError, load_scope
from .modules import OWASP_COVERED_BY, REGISTRY
from .report.generator import ReportBuilder

SCOPE_TEMPLATE = """\
# vaptkit scope file
# You must set authorized: true AND pass --confirm-authorized on the CLI.
# Both together are the explicit acknowledgement that you are authorized to
# test every host listed below (your own system, a signed pentest
# engagement, or a designated lab/training target).
authorized: false

allowed_hosts:
  - example.com
  - "*.example.com"
  # - 203.0.113.0/24

excluded_hosts: []

max_requests_per_second: 5

notes: "Describe the engagement / authorization reference here."
"""


@click.group()
def cli():
    """vaptkit - modular VAPT recon & scanning toolkit (authorized use only)."""


@cli.command("init-scope")
@click.argument("path", default="scope.yaml")
def init_scope(path: str):
    """Write a starter scope.yaml you must edit and set authorized: true in."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(SCOPE_TEMPLATE)
    click.echo(f"Wrote scope template to {path}. Edit it and set authorized: true before scanning.")


@cli.command("list-modules")
def list_modules():
    """List all available modules and the OWASP Top 10:2025 mapping."""
    click.echo("Modules:")
    for name, cls in REGISTRY.items():
        click.echo(f"  {name:<12} {cls.description}")
    click.echo("\nOWASP Top 10:2025 coverage:")
    for cat, mods in OWASP_COVERED_BY.items():
        click.echo(f"  {cat:<10} -> {', '.join(mods)}")


def _build_session(scope_path: str, confirm: bool, rate: float):
    guard = load_scope(scope_path, confirm)
    guard.config.max_requests_per_second = rate or guard.config.max_requests_per_second
    session = ScopedSession(guard, max_per_second=guard.config.max_requests_per_second)
    return guard, session


@cli.command()
@click.argument("module_name", metavar="MODULE")
@click.argument("target")
@click.option("--scope", "scope_path", default="scope.yaml", help="Path to scope file.")
@click.option("--confirm-authorized", is_flag=True, help="Required: confirms you are authorized to test TARGET.")
@click.option("--rate", default=5.0, help="Max requests/second.")
@click.option("--json-out", default=None, help="Write JSON report to this path.")
@click.option("--html-out", default=None, help="Write HTML report to this path.")
def run(module_name: str, target: str, scope_path: str, confirm_authorized: bool, rate: float, json_out, html_out):
    """Run a single module against TARGET."""
    if module_name not in REGISTRY:
        click.echo(f"Unknown module '{module_name}'. See `vaptkit list-modules`.", err=True)
        sys.exit(2)

    try:
        guard, session = _build_session(scope_path, confirm_authorized, rate)
    except (ScopeError, FileNotFoundError) as exc:
        click.echo(f"Refusing to run: {exc}", err=True)
        sys.exit(1)

    module = REGISTRY[module_name](guard, session)
    click.echo(f"Running module '{module_name}' against {target} ...")
    try:
        result = module.run(target)
    except ScopeError as exc:
        click.echo(f"Scope violation: {exc}", err=True)
        sys.exit(1)

    _print_summary(result)

    builder = ReportBuilder(target)
    builder.add(result)
    if json_out:
        builder.write_json(json_out)
        click.echo(f"JSON report written to {json_out}")
    if html_out:
        builder.write_html(html_out)
        click.echo(f"HTML report written to {html_out}")


@cli.command()
@click.argument("target")
@click.option("--scope", "scope_path", default="scope.yaml", help="Path to scope file.")
@click.option("--confirm-authorized", is_flag=True, help="Required: confirms you are authorized to test TARGET.")
@click.option("--rate", default=5.0, help="Max requests/second.")
@click.option("--modules", default=None, help="Comma-separated subset of modules to run (default: all).")
@click.option("--json-out", default="reports/report.json", help="Path for combined JSON report.")
@click.option("--html-out", default="reports/report.html", help="Path for combined HTML report.")
def full(target: str, scope_path: str, confirm_authorized: bool, rate: float, modules, json_out, html_out):
    """Run the full module suite (all OWASP Top 10:2025 + recon modules) against TARGET."""
    try:
        guard, session = _build_session(scope_path, confirm_authorized, rate)
    except (ScopeError, FileNotFoundError) as exc:
        click.echo(f"Refusing to run: {exc}", err=True)
        sys.exit(1)

    selected = list(REGISTRY.keys())
    if modules:
        requested = [m.strip() for m in modules.split(",")]
        unknown = [m for m in requested if m not in REGISTRY]
        if unknown:
            click.echo(f"Unknown module(s): {unknown}. See `vaptkit list-modules`.", err=True)
            sys.exit(2)
        selected = requested

    builder = ReportBuilder(target)
    for name in selected:
        click.echo(f"\n=== Running {name} ===")
        module = REGISTRY[name](guard, session)
        try:
            result = module.run(target)
        except ScopeError as exc:
            click.echo(f"Scope violation, aborting: {exc}", err=True)
            sys.exit(1)
        except Exception as exc:  # noqa: BLE001
            click.echo(f"Module '{name}' crashed: {exc}", err=True)
            continue
        _print_summary(result)
        builder.add(result)

    builder.write_json(json_out)
    builder.write_html(html_out)
    click.echo(f"\nCombined reports written:\n  JSON: {json_out}\n  HTML: {html_out}")


def _print_summary(result) -> None:
    if not result.findings:
        click.echo("  No findings.")
    for f in result.findings:
        click.echo(f"  [{f.severity.value:<8}] {f.id}: {f.title}")
    for e in result.errors:
        click.echo(f"  ERROR: {e}", err=True)


if __name__ == "__main__":
    cli()
