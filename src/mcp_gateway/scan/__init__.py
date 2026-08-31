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

Phase 13b extends this to servers we ship no pack for: `scan_manifest` /
`scan_server` discover the surface, infer a risk class per tool, and can emit a
reviewable default-deny pack (`--emit-pack`) that closes the loop back to
enforcement.

Deliberately NOT here (see docs/PLAN.md Phase 13): no runtime interception, no
LLM-in-the-loop judgement (it destroys the determinism a CI gate depends on, and
is where the industry's false-positive rates come from), no agent-code AST
analysis.
"""

from __future__ import annotations

from pathlib import Path

from mcp_gateway.connectors.base import POLICY, TOOLS, Connector, load_connector
from mcp_gateway.core.errors import ConnectorError
from mcp_gateway.scan.classify import Classification, classify_all
from mcp_gateway.scan.discover import (
    DiscoveryError,
    ToolSpec,
    describe_source,
    discover_from_manifest,
    discover_from_server,
)
from mcp_gateway.scan.emit import emit_pack
from mcp_gateway.scan.model import ERROR, NOTE, SEVERITIES, WARNING, Finding, ScanReport
from mcp_gateway.scan.pin import (
    Pin,
    PinError,
    build_pin,
    check_drift,
    read_pin,
    write_pin,
)
from mcp_gateway.scan.report import format_text, to_json, to_sarif
from mcp_gateway.scan.rules import (
    ALL_RULES,
    PACK_RULE_IDS,
    RULES,
    SURFACE_RULE_IDS,
    ScanContext,
)
from mcp_gateway.scan.surface import scan_surface, summarize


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


def scan_manifest(
    path: str | Path, *, root: Path | None = None, pin=None
) -> tuple[ScanReport, list]:
    """Scan a static tool-table export. Nothing is executed (the CI-safe path)."""
    specs = discover_from_manifest(path)
    report = scan_surface(
        specs, source=str(path), root=root, location=Path(path), pin=pin
    )
    return report, specs


def scan_server(
    command: list[str], *, root: Path | None = None, timeout: float = 20.0, pin=None
) -> tuple[ScanReport, list]:
    """Launch an MCP server, read its surface, and scan it.

    THIS RUNS `command` — see `discover.py`. Opt-in, never inferred.
    """
    specs = discover_from_server(command, timeout=timeout)
    source = describe_source(command, None)
    return scan_surface(specs, source=source, root=root, pin=pin), specs


__all__ = [
    "ERROR", "WARNING", "NOTE", "SEVERITIES",
    "Finding", "ScanReport", "ScanContext", "RULES",
    "PACK_RULE_IDS", "SURFACE_RULE_IDS",
    "scan_connector", "scan_pack", "scan_named",
    "scan_manifest", "scan_server", "scan_surface", "summarize",
    "ToolSpec", "DiscoveryError", "Classification", "classify_all",
    "emit_pack",
    "Pin", "PinError", "build_pin", "write_pin", "read_pin", "check_drift",
    "format_text", "to_json", "to_sarif",
    "ConnectorError",
]
