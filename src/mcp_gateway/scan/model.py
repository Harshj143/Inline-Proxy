"""What a scan produces: findings with a severity, a location, and a fix.

Three properties separate this from a generic linter, and each is a deliberate
constraint on the data model:

  * **Every finding names the rule that would contain it.** `remediation` is not
    prose advice — it points at a gateway primitive (`require_approval`,
    `quarantine`, a `taint_sink` entry). A scanner that only says "this looks
    dangerous" leaves the operator to invent the fix; we already ship it.
  * **Severity gates CI, so it must mean something.** `error` is "this is
    exploitable as configured", `warning` is "this is unreviewed or a dead
    control", `note` is informational. Anything we are not confident enough to
    fail a build on does not get to be an error — that is how a scanner earns
    the right to run in a pipeline.
  * **Locations carry line numbers where we can find them**, so SARIF annotates
    the exact policy line on a PR rather than the file as a whole.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ERROR = "error"
WARNING = "warning"
NOTE = "note"

# Ordered worst-first; used for sorting and for --fail-on thresholds.
SEVERITIES = (ERROR, WARNING, NOTE)
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True, slots=True)
class Location:
    """Where a finding lives. `line` is 1-based; 0 means "file, line unknown"."""

    path: Path
    line: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"path": str(self.path), "line": self.line}


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str                  # MCG001…
    severity: str                 # ERROR | WARNING | NOTE
    tool: str | None              # the tool it concerns, or None for pack-wide
    message: str                  # what is wrong, in one sentence
    remediation: str              # the gateway primitive that fixes it
    location: Location
    role: str | None = None       # set when a ROLE view is what is weak

    @property
    def rank(self) -> int:
        return _RANK.get(self.severity, len(SEVERITIES))

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "severity": self.severity,
            "tool": self.tool,
            "role": self.role,
            "message": self.message,
            "remediation": self.remediation,
            "location": self.location.to_dict(),
        }


@dataclass(slots=True)
class ScanReport:
    target: str                          # pack name, or a path
    root: Path
    findings: list[Finding] = field(default_factory=list)
    tools_scanned: int = 0

    def sorted_findings(self) -> list[Finding]:
        """Worst first, then by rule, then by tool — stable for golden output."""
        return sorted(
            self.findings, key=lambda f: (f.rank, f.rule_id, f.tool or "", f.role or "")
        )

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            if f.severity in out:
                out[f.severity] += 1
        return out

    def worst(self) -> str | None:
        return min((f.severity for f in self.findings), key=lambda s: _RANK[s], default=None)

    def should_fail(self, fail_on: str) -> bool:
        """True when any finding is at or above the `fail_on` threshold.

        `never` disables gating entirely — for the "show me the posture" run that
        must not break a build.
        """
        if fail_on == "never":
            return False
        threshold = _RANK.get(fail_on, _RANK[ERROR])
        return any(f.rank <= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "root": str(self.root),
            "tools_scanned": self.tools_scanned,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
