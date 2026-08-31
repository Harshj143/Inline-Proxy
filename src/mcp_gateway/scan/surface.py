"""Scan a server we ship no pack for — the third-party path (Phase 13b).

A pack scan compares two authored documents: what the tools DO (`tools.yaml`)
against what policy DOES ABOUT IT (`policy.yaml`). A third-party server hands us
neither, so this path answers a different, blunter question: **what can this
thing do, and is it telling me the truth about it?**

Only two rules survive the loss of an authored inventory, and it is worth being
explicit that the rest are *not silently passing* — they had no input to run on:

  * **MCG005** — the description checks, unchanged and shared with the pack path.
  * **MCG007** — the server's own annotations contradict the tool's evident
    behaviour. Unique to this path, because a pack's risk classes were written by
    a reviewer; here the only claim available is the server's, and checking a
    claim against behaviour is the one piece of leverage we have.

The real deliverable is not the finding list, though — it is `--emit-pack`.
A scan that ends in "here are 40 tools, 6 of them destructive" leaves the
operator exactly where they started; a scan that ends in a default-deny pack
they can run through `wrap --connector` closes the loop. That is the whole
argument for building this inside the gateway rather than as a standalone
linter: we can hand back the fix, not just the diagnosis.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from mcp_gateway.scan.classify import (
    DESTRUCTIVE,
    RISK_ORDER,
    SECRET_ADJACENT,
    UNKNOWN,
    Classification,
    classify_all,
)
from mcp_gateway.scan.discover import ToolSpec
from mcp_gateway.scan.model import ERROR, NOTE, WARNING, Finding, Location, ScanReport
from mcp_gateway.scan.rules import description_findings


def _mismatch_findings(
    specs: list[ToolSpec], classes: dict[str, Classification], loc: Location
) -> list[Finding]:
    """MCG007 — the server understates what a tool plainly does."""
    out = []
    for spec in specs:
        cls = classes[spec.name]
        if not cls.mismatch:
            continue
        out.append(Finding(
            rule_id="MCG007", severity=ERROR, tool=spec.name,
            message=(
                f"{cls.mismatch}. MCP annotations are self-asserted, so this is "
                f"either broken metadata or a tool understating its own reach"
            ),
            remediation=(
                f"treat {spec.name!r} as {cls.risk} regardless of the annotation; "
                f"the emitted pack already does"
            ),
            location=loc,
        ))
    return out


def _posture_findings(
    classes: dict[str, Classification], loc: Location, *, policed: bool
) -> list[Finding]:
    """What an UNPOLICED surface means, stated once rather than per tool.

    Deliberately one finding per risk class instead of one per tool: an operator
    scanning a 60-tool server does not need 14 identical warnings, they need the
    number and the fix. Per-tool spam is how a scanner trains people to ignore it.
    """
    if policed:
        return []
    counts = Counter(c.risk for c in classes.values())
    out = []
    if counts[DESTRUCTIVE]:
        names = sorted(n for n, c in classes.items() if c.risk == DESTRUCTIVE)
        out.append(Finding(
            rule_id="MCG003", severity=ERROR, tool=None,
            message=(
                f"{counts[DESTRUCTIVE]} tool(s) look irreversible and nothing is "
                f"gating them: {', '.join(names[:6])}"
                + (f", +{len(names) - 6} more" if len(names) > 6 else "")
            ),
            remediation="run `scan --emit-pack` and enforce it with `wrap --connector`",
            location=loc,
        ))
    if counts[SECRET_ADJACENT]:
        out.append(Finding(
            rule_id="MCG004", severity=WARNING, tool=None,
            message=(
                f"{counts[SECRET_ADJACENT]} tool(s) look secret-adjacent (logs, "
                f"tokens, env) and their output is not contained"
            ),
            remediation="quarantine them in the emitted pack before enabling the server",
            location=loc,
        ))
    if counts[UNKNOWN]:
        out.append(Finding(
            rule_id="MCG002", severity=NOTE, tool=None,
            message=(
                f"{counts[UNKNOWN]} tool(s) give no risk signal in their name or "
                f"annotations — they need a human to classify"
            ),
            remediation="review them; the emitted pack fails them closed meanwhile",
            location=loc,
        ))
    return out


def scan_surface(
    specs: list[ToolSpec],
    *,
    source: str,
    root: Path | None = None,
    location: Path | None = None,
    policed: bool = False,
    pin=None,
) -> ScanReport:
    """Run the surface rules over a discovered tool list.

    `policed=True` suppresses the posture findings — used when the caller already
    has a policy for this server and only wants the description/annotation checks.
    `pin` adds drift detection (MCG008) against a previously approved surface.
    """
    loc = Location(location or Path(source), 0)
    classes = classify_all(specs)

    report = ScanReport(
        target=source, root=Path(root) if root else Path.cwd(), tools_scanned=len(specs)
    )
    for spec in specs:
        report.findings.extend(description_findings(spec.name, spec.description, loc))
    report.findings.extend(_mismatch_findings(specs, classes, loc))
    report.findings.extend(_posture_findings(classes, loc, policed=policed))
    if pin is not None:
        from mcp_gateway.scan.pin import check_drift

        report.findings.extend(check_drift(pin, specs, location=loc))
    return report


def summarize(classes: dict[str, Classification]) -> str:
    """One line per risk class — the 'what can this thing do' answer."""
    counts = Counter(c.risk for c in classes.values())
    parts = [f"{counts[r]} {r}" for r in RISK_ORDER if counts[r]]
    return ", ".join(parts) if parts else "no tools"


__all__ = ["scan_surface", "summarize"]
