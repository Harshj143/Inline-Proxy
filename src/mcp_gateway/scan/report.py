"""Rendering a scan: console, JSON, and SARIF.

SARIF is the reason this module exists as more than a print statement. GitHub
code scanning ingests SARIF 2.1.0 natively, which turns a scan into inline
annotations on the pull request that introduced the weakening — the same place
`policy ci` already comments. A security check nobody sees is a security check
nobody acts on.

Paths are emitted **relative to the scan root** because SARIF consumers resolve
`artifactLocation.uri` against the repository; an absolute local path annotates
nothing.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_gateway import __version__
from mcp_gateway.scan.model import ERROR, NOTE, WARNING, ScanReport
from mcp_gateway.scan.rules import RULES

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFO_URI = "https://github.com/Harshj143/Inline-Proxy"

_MARK = {ERROR: "error  ", WARNING: "warning", NOTE: "note   "}


def _rel(path: Path, root: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except ValueError:
        return str(path)


def format_text(report: ScanReport, *, root: Path | None = None) -> str:
    """Console output: one block per finding, remediation always attached."""
    root = root or report.root
    findings = report.sorted_findings()
    lines = [f"scan: {report.target}  ({report.tools_scanned} tool(s) inventoried)", ""]

    if not findings:
        lines.append("  no findings — the pack's policy matches its inventory")
    for f in findings:
        where = _rel(f.location.path, root)
        anchor = f"{where}:{f.location.line}" if f.location.line else where
        subject = f.tool or "(pack)"
        if f.role:
            subject += f" [role: {f.role}]"
        lines.append(f"  {_MARK.get(f.severity, f.severity)}  {f.rule_id}  {subject}")
        lines.append(f"           {f.message}")
        lines.append(f"           fix: {f.remediation}")
        lines.append(f"           at:  {anchor}")
        lines.append("")

    counts = report.counts()
    lines.append(
        f"{counts[ERROR]} error(s), {counts[WARNING]} warning(s), {counts[NOTE]} note(s)"
    )
    return "\n".join(lines)


def to_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def to_sarif(report: ScanReport, *, root: Path | None = None) -> str:
    """SARIF 2.1.0 for GitHub code scanning.

    Only the rules that actually fired are declared, so the PR's Security tab is
    not padded with checks that found nothing.
    """
    root = root or report.root
    findings = report.sorted_findings()
    fired = sorted({f.rule_id for f in findings})

    rules: list[dict[str, Any]] = []
    for rule_id in fired:
        meta = RULES.get(rule_id, {})
        rules.append({
            "id": rule_id,
            "name": meta.get("title", rule_id),
            "shortDescription": {"text": meta.get("title", rule_id)},
            "fullDescription": {"text": meta.get("help", "")},
            "help": {"text": meta.get("help", "")},
            "properties": {
                "tags": ["security", "mcp", "policy"],
                "owasp": meta.get("owasp", ""),
            },
        })

    results: list[dict[str, Any]] = []
    for f in findings:
        region = {"startLine": f.location.line} if f.location.line else {"startLine": 1}
        text = f"{f.message}. Fix: {f.remediation}"
        results.append({
            "ruleId": f.rule_id,
            "level": f.severity,
            "message": {"text": text},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _rel(f.location.path, root)},
                    "region": region,
                }
            }],
        })

    doc = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mcp-gateway scan",
                "version": __version__,
                "informationUri": _INFO_URI,
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
