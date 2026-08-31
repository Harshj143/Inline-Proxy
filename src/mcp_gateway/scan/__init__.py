"""`mcp-gateway scan` — CI-time posture check over a connector pack.

The gateway's runtime path answers "should this call proceed?". Scan answers the
question that comes first and costs nothing to ask: **"is this policy actually
protecting the surface it claims to?"** It needs no proxy, no upstream server,
no API key — read two YAML files, compile the policy, and report where the
inventory and the rules disagree.

That framing is also the differentiator. A generic MCP scanner stops at "this
tool looks dangerous"; every finding here names the gateway primitive that
contains it, because we ship the enforcement half too — the scan finds it, and
`wrap --connector <pack>` fixes it.

Deliberately NOT here (see docs/PLAN.md Phase 13): no runtime interception, no
LLM-in-the-loop judgement (it destroys the determinism a CI gate depends on, and
is where the industry's false-positive rates come from), no agent-code AST
analysis. Scanning an arbitrary third-party server is 13b.
"""

from __future__ import annotations

from pathlib import Path

from mcp_gateway.connectors.base import POLICY, TOOLS, Connector, load_connector
from mcp_gateway.core.errors import ConnectorError
from mcp_gateway.scan.model import ERROR, NOTE, SEVERITIES, WARNING, Finding, ScanReport
from mcp_gateway.scan.report import format_text, to_json, to_sarif
from mcp_gateway.scan.rules import ALL_RULES, RULES, ScanContext


def _declared_roles(engine) -> list[str]:
    """Role names any rule in the merged policy overlays, sorted."""
    from mcp_gateway.policy.backtest import declared_roles

    return sorted(declared_roles(engine))


def scan_connector(connector: Connector, *, root: Path | None = None) -> ScanReport:
    """Run every rule against a loaded pack.

    The engine is built from the pack's own layers (`policy.yaml` then
    `roles.yaml`) exactly as the runtime resolves them — scanning only the base
    layer would miss every role overlay, which is where privilege escalation
    hides.
    """
    engine = connector.build_engine()
    inventory = connector.tools()
    tools_path = connector.path / TOOLS
    ctx = ScanContext(
        name=connector.name,
        engine=engine,
        inventory=inventory,
        policy_path=connector.path / POLICY,
        tools_path=tools_path if tools_path.is_file() else None,
        roles=_declared_roles(engine),
    )

    report = ScanReport(
        target=connector.name,
        root=Path(root) if root else connector.path,
        tools_scanned=len(inventory),
    )
    for rule in ALL_RULES:
        report.findings.extend(rule(ctx))
    return report


def scan_pack(path: str | Path, *, root: Path | None = None) -> ScanReport:
    """Load the connector directory at `path` and scan it (fail-closed on a bad pack)."""
    return scan_connector(load_connector(path), root=root)


def scan_named(name: str, *, root: Path | None = None) -> ScanReport:
    """Resolve a pack by name across the connector search paths, then scan it."""
    from mcp_gateway.connectors.registry import find_connector

    return scan_connector(find_connector(name), root=root)


__all__ = [
    "ERROR", "WARNING", "NOTE", "SEVERITIES",
    "Finding", "ScanReport", "ScanContext", "RULES",
    "scan_connector", "scan_pack", "scan_named",
    "format_text", "to_json", "to_sarif",
    "ConnectorError",
]
