"""Combines one or more ModuleResult objects into a JSON + HTML report."""
from __future__ import annotations

import datetime as _dt
import json
import os

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import __version__
from ..core.findings import ModuleResult, Severity

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "templates")

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _now():
    return _dt.datetime.utcnow().isoformat() + "Z"


class ReportBuilder:
    def __init__(self, target: str):
        self.target = target
        self.results: list[ModuleResult] = []

    def add(self, result: ModuleResult) -> None:
        self.results.append(result)

    def to_json_dict(self) -> dict:
        all_findings = [f for r in self.results for f in r.findings]
        severity_counts = {s.value: 0 for s in SEVERITY_ORDER}
        for f in all_findings:
            severity_counts[f.severity.value] += 1

        return {
            "target": self.target,
            "generated_at": _now(),
            "vaptkit_version": __version__,
            "modules_run": [r.module for r in self.results],
            "severity_counts": severity_counts,
            "total_findings": len(all_findings),
            "results": [r.to_dict() for r in self.results],
        }

    def write_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_json_dict(), fh, indent=2)

    def write_html(self, path: str) -> None:
        env = Environment(
            loader=FileSystemLoader(TEMPLATE_DIR),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html.j2")

        severity_counts = {s.value: 0 for s in SEVERITY_ORDER}
        global_notes, global_errors = [], []
        modules = {}

        for r in self.results:
            # sort findings by severity within each module
            sorted_findings = sorted(r.findings, key=lambda f: f.severity.rank)
            modules[r.module] = {
                "findings": [f.to_dict() for f in sorted_findings],
                "notes": r.notes,
            }
            for f in r.findings:
                severity_counts[f.severity.value] += 1
            global_notes.extend(f"[{r.module}] {n}" for n in r.notes)
            global_errors.extend(f"[{r.module}] {e}" for e in r.errors)

        html = template.render(
            target=self.target,
            generated_at=_now(),
            version=__version__,
            modules_run=[r.module for r in self.results],
            severity_counts=severity_counts,
            global_notes=global_notes,
            global_errors=global_errors,
            modules=modules,
        )
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
