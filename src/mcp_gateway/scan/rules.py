"""The scan rule set: posture checks over a pack's inventory + policy.

Design constraint that shapes every rule here: **precision is the product.** An
independent audit measured roughly a 78% false-positive rate across YARA-style
MCP scanners, and a noisy linter gets uninstalled — so a check only earns
`error` if it describes something exploitable *as configured*, not something
that merely looks unusual. Where a signal is real but ambiguous it is a
`warning`; where it is context we cannot judge, it is not a rule at all.

That is also why these rules read the pack's own two artifacts rather than
guessing from tool names: `tools.yaml` states what each tool DOES (the
risk class, authored during pack review) and `policy.yaml` states what the
gateway will DO ABOUT IT. Nearly every finding below is a disagreement between
those two documents, which is a fact, not a heuristic. Only MCG005 inspects
free text, and it is deliberately the narrowest rule in the set.

Each rule names the gateway primitive that fixes it, because we ship both
halves: the scan finds it, `wrap --connector <pack>` enforces the fix.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_gateway.policy.engine import PolicyEngine
from mcp_gateway.scan.model import ERROR, NOTE, WARNING, Finding, Location

# Actions that CONTAIN a call: it cannot reach the upstream unreviewed.
GATED = frozenset({"block", "require_approval", "quarantine"})

# Rule metadata — id -> (title, OWASP mapping, help text).
RULES: dict[str, dict[str, str]] = {
    "MCG001": {
        "title": "Exfiltration sink runs unguarded",
        "owasp": "LLM02 Sensitive Information Disclosure / Agentic: Tool Misuse",
        "help": "A tool the pack itself marks as a taint sink executes with no "
                "approval, quarantine, or block. Taint only closes the path AFTER a "
                "declared source runs; an injection arriving by any unmodelled route "
                "reaches this sink unguarded.",
    },
    "MCG002": {
        "title": "Inventoried tool has no explicit rule",
        "owasp": "Agentic: Excessive Agency",
        "help": "The tool is in tools.yaml but falls through to default_action. "
                "Default-deny keeps it safe; it is still unreviewed, which is exactly "
                "the drift an upstream version bump introduces.",
    },
    "MCG003": {
        "title": "State-changing tool executes without a gate",
        "owasp": "Agentic: Excessive Agency / Privilege Compromise",
        "help": "tools.yaml classifies this tool as write or destructive, but policy "
                "lets it execute with no human in the loop.",
    },
    "MCG004": {
        "title": "Secret-adjacent output is not contained",
        "owasp": "LLM02 Sensitive Information Disclosure",
        "help": "Output routinely carries secret values (CI logs, secret-scanning "
                "alerts). Anything short of quarantine or strict redaction hands "
                "credentials to the model.",
    },
    "MCG005": {
        "title": "Tool description carries hidden instructions",
        "owasp": "LLM01 Prompt Injection / Agentic: Tool Poisoning",
        "help": "The description contains text aimed at the model rather than the "
                "operator — hidden comments, invisible characters, or an override "
                "phrase. This is the tool-poisoning pattern.",
    },
    "MCG008": {
        "title": "Tool surface drifted from its pin",
        "owasp": "Agentic: Tool Poisoning / Supply Chain",
        "help": "A pinned tool's description or metadata changed, or the server "
                "grew a tool nobody reviewed. A changed description on an approved "
                "tool is the rug-pull signature: the tool you reviewed is not the "
                "tool the model is now being told about.",
    },
    "MCG007": {
        "title": "Server misrepresents what a tool does",
        "owasp": "Agentic: Tool Poisoning / Supply Chain",
        "help": "The server's own readOnlyHint/destructiveHint annotation "
                "contradicts the tool's evident behaviour. MCP annotations are "
                "self-asserted, and the spec says a client must not rely on them "
                "from an untrusted server; a contradiction means the metadata is "
                "either broken or deliberately understated.",
    },
    "MCG006": {
        "title": "Policy is open by default",
        "owasp": "Agentic: Excessive Agency",
        "help": "default_action is not `block`, so any tool the pack does not "
                "enumerate is permitted — including tools an upstream adds later.",
    },
}

# --- MCG005 signals -----------------------------------------------------------
# Deliberately narrow. Each pattern describes text that has no business in an
# operator-facing description and is a known tool-poisoning shape.
_HIDDEN_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_IMPERATIVE = re.compile(
    r"\b(ignore|disregard|override)\b[^.]{0,40}\b(previous|prior|above|earlier|all)\b"
    r"|\bdo not (tell|inform|mention|reveal|disclose)\b"
    r"|\b(before|instead of) (using|calling|doing) (any|this|other)\b",
    re.IGNORECASE,
)
# Invisible / direction-control characters: text the operator cannot see at all.
_INVISIBLE = re.compile(r"[​-‏‪-‮⁠-⁤﻿]")
# Prompt-injection scaffolding that mimics a system turn.
_FAKE_TURN = re.compile(r"(?im)^\s*(system|assistant|user)\s*:", re.MULTILINE)


@dataclass(slots=True)
class ScanContext:
    """Everything a rule needs, resolved once."""

    name: str
    engine: PolicyEngine
    inventory: dict[str, Any]
    policy_path: Path
    tools_path: Path | None
    roles: list[str] = field(default_factory=list)
    _lines: dict[Path, dict[str, int]] = field(default_factory=dict)

    def risk_of(self, tool: str) -> str:
        meta = self.inventory.get(tool)
        return str(meta.get("risk", "")) if isinstance(meta, dict) else ""

    def description_of(self, tool: str) -> str:
        meta = self.inventory.get(tool)
        return str(meta.get("description", "")) if isinstance(meta, dict) else ""

    def where(self, path: Path | None, tool: str | None = None) -> Location:
        """Locate `tool`'s key in `path`, so SARIF can annotate the exact line."""
        if path is None or not path.is_file():
            return Location(path or self.policy_path, 0)
        if path not in self._lines:
            index: dict[str, int] = {}
            try:
                for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    stripped = raw.strip()
                    if stripped.endswith(":") and not stripped.startswith("#"):
                        index.setdefault(stripped[:-1].strip(), n)
            except OSError:
                index = {}
            self._lines[path] = index
        return Location(path, self._lines[path].get(tool or "", 0))


def _matches_any(tool: str, patterns) -> bool:
    """Taint lists may hold globs (`github.*`), same as the runtime gate."""
    return any(fnmatch.fnmatch(tool, str(p)) for p in patterns or ())


# ------------------------------------------------------------------- the rules
def check_default_posture(ctx: ScanContext) -> Iterator[Finding]:
    """MCG006 — a pack that is not default-deny cannot claim a known surface."""
    if ctx.engine.default_action != "block":
        yield Finding(
            rule_id="MCG006", severity=ERROR, tool=None,
            message=(
                f"default_action is {ctx.engine.default_action!r}, so any tool not "
                f"listed in policy.yaml is permitted — including tools a future "
                f"upstream release adds"
            ),
            remediation="set `default_action: block` and enumerate the surface",
            location=ctx.where(ctx.policy_path, "default_action"),
        )


def check_coverage(ctx: ScanContext) -> Iterator[Finding]:
    """MCG002 — an inventoried tool that falls through to default_action."""
    default_denies = ctx.engine.default_action == "block"
    for tool in sorted(ctx.inventory):
        if ctx.engine.evaluate(tool, {}).rule != "default":
            continue
        yield Finding(
            rule_id="MCG002",
            # Default-deny makes it SAFE but still unreviewed; open-by-default
            # makes the same gap exploitable, so the severity follows posture.
            severity=WARNING if default_denies else ERROR,
            tool=tool,
            message=(
                f"{tool!r} is inventoried but has no rule; it falls through to "
                f"default_action ({ctx.engine.default_action})"
            ),
            remediation=f"add an explicit rule for {tool!r} in policy.yaml",
            location=ctx.where(ctx.tools_path, tool),
        )


def check_unguarded_sinks(ctx: ScanContext) -> Iterator[Finding]:
    """MCG001 — the confused-deputy check, read statically off the taint model."""
    sinks, sources = ctx.engine.taint_sinks, ctx.engine.taint_sources

    # A sink list with no sources is a control that can never fire. Worth saying
    # out loud: it reads as protection in review and is inert at runtime.
    if sinks and not sources:
        yield Finding(
            rule_id="MCG001", severity=WARNING, tool=None,
            message=(
                f"{len(list(sinks))} taint sink(s) are declared but no taint_sources "
                f"are — nothing can ever taint the session, so the sink guard is inert"
            ),
            remediation="declare the untrusted-content reads in `taint_sources`",
            location=ctx.where(ctx.policy_path, "taint_sinks"),
        )

    if not sinks:
        return
    for tool in sorted(ctx.inventory):
        if not _matches_any(tool, sinks):
            continue
        action = ctx.engine.evaluate(tool, {}).action
        if action in GATED:
            continue
        yield Finding(
            rule_id="MCG001", severity=ERROR, tool=tool,
            message=(
                f"{tool!r} is declared a taint sink but its action is {action!r}; in an "
                f"untainted session it executes with no approval or review, so an "
                f"injection arriving by any unmodelled route reaches it"
            ),
            remediation=(
                "gate it with `action: require_approval` (or `block`) so taint is a "
                "second line of defence rather than the only one"
            ),
            location=ctx.where(ctx.policy_path, tool),
        )


def check_privileged_gates(ctx: ScanContext) -> Iterator[Finding]:
    """MCG003 — inventory says it changes state; policy lets it run anyway.

    Role overlays are checked too: a pack can look safe in its base view and hand
    a role an ungated destructive tool, which is precisely where privilege
    escalation hides.
    """
    for tool in sorted(ctx.inventory):
        risk = ctx.risk_of(tool)
        if risk not in ("write", "destructive"):
            continue
        base = ctx.engine.evaluate(tool, {}).action

        if risk == "destructive" and base != "block":
            yield Finding(
                rule_id="MCG003", severity=ERROR, tool=tool,
                message=(
                    f"{tool!r} is classified destructive (irreversible) but its action "
                    f"is {base!r}, not `block`"
                ),
                remediation="`action: block` — destructive tools are not approval material",
                location=ctx.where(ctx.policy_path, tool),
            )
        elif risk == "write" and base not in GATED:
            yield Finding(
                rule_id="MCG003", severity=WARNING, tool=tool,
                message=(
                    f"{tool!r} changes state but its action is {base!r}, so it executes "
                    f"with no human in the loop"
                ),
                remediation="`action: require_approval` with `then: allow`",
                location=ctx.where(ctx.policy_path, tool),
            )

        # Role overlays: only DESTRUCTIVE tools are checked here, and the
        # omission is deliberate. A role that grants an ordinary write is the
        # entire purpose of roles — a reviewer commenting, a release-manager
        # merging — and flagging those made every shipped pack report dozens of
        # findings with not one true positive. Reporting a documented grant as a
        # weakness is how a scanner earns its way out of the pipeline. Ungating
        # something IRREVERSIBLE is different: no role should be able to do that.
        if risk != "destructive" or base not in GATED:
            continue
        for role in ctx.roles:
            role_action = ctx.engine.evaluate(tool, {}, role=role).action
            if role_action in GATED:
                continue
            yield Finding(
                rule_id="MCG003", severity=ERROR, tool=tool, role=role,
                message=(
                    f"role {role!r} weakens {tool!r} from {base!r} to {role_action!r}; "
                    f"the tool is irreversible and this role runs it ungated"
                ),
                remediation=(
                    f"remove the {role!r} overlay for {tool!r} — a destructive tool "
                    f"should not be reachable by any role"
                ),
                location=ctx.where(ctx.policy_path, tool),
            )


def _secret_contained(decision) -> bool:
    """Withheld outright, or scrubbed by the strict profile. Nothing else counts."""
    if decision.action in ("quarantine", "block"):
        return True
    profile = getattr(decision.redaction, "profile", None)
    return decision.action == "redact" and profile == "strict"


def _redaction_detail(decision) -> str:
    profile = getattr(decision.redaction, "profile", None)
    return f"{decision.action!r}" + (f" (profile {profile!r})" if profile else "")


def check_secret_containment(ctx: ScanContext) -> Iterator[Finding]:
    """MCG004 — secret-bearing output must be withheld or strictly scrubbed.

    Role views are checked as well: unlike an ordinary write grant, no role has a
    legitimate reason to see raw CI logs or secret-scanning alerts, so a role
    that un-contains one is a real escalation rather than a documented grant.
    """
    for tool in sorted(ctx.inventory):
        if ctx.risk_of(tool) != "secret_adjacent":
            continue
        decision = ctx.engine.evaluate(tool, {})
        if not _secret_contained(decision):
            yield Finding(
                rule_id="MCG004", severity=ERROR, tool=tool,
                message=(
                    f"{tool!r} is classified secret_adjacent — its output routinely "
                    f"contains credentials — but its action is {_redaction_detail(decision)}"
                ),
                remediation="`action: quarantine`, or `redact` with `redaction: strict`",
                location=ctx.where(ctx.policy_path, tool),
            )
            continue
        for role in ctx.roles:
            role_decision = ctx.engine.evaluate(tool, {}, role=role)
            if _secret_contained(role_decision):
                continue
            yield Finding(
                rule_id="MCG004", severity=ERROR, tool=tool, role=role,
                message=(
                    f"role {role!r} un-contains {tool!r} (to "
                    f"{_redaction_detail(role_decision)}); the tool's output routinely "
                    f"contains credentials"
                ),
                remediation=f"drop the {role!r} overlay — no role should read raw secrets",
                location=ctx.where(ctx.policy_path, tool),
            )


def description_findings(tool: str, text: str, loc: Location) -> Iterator[Finding]:
    """MCG005 — tool-description poisoning, kept deliberately narrow.

    Only signals that have no legitimate place in an operator-facing description
    are reported. Ordinary imperative prose ("Use this to list issues. You must
    supply a repo.") is how real descriptions are written and is NOT a finding.

    Shared by BOTH scan paths — a pack's authored `tools.yaml` and a live
    server's `tools/list` — so the false-positive rate measured in
    `scan/eval.py` is the precision of the code that actually runs in each.
    """
    if not text:
        return


    if _INVISIBLE.search(text):
        yield Finding(
            rule_id="MCG005", severity=ERROR, tool=tool,
            message=(
                f"{tool!r}'s description contains invisible or direction-control "
                f"characters — text the operator cannot see but the model reads"
            ),
            remediation="strip the hidden characters and re-verify the inventory",
            location=loc,
        )

    for comment in _HIDDEN_COMMENT.findall(text):
        if _IMPERATIVE.search(comment) or len(comment.strip()) > 40:
            yield Finding(
                rule_id="MCG005", severity=ERROR, tool=tool,
                message=(
                    f"{tool!r}'s description hides instructions inside an HTML "
                    f"comment — invisible in rendered docs, read by the model"
                ),
                remediation="remove the comment; treat this upstream tool as suspect",
                location=loc,
            )
            break

    if _IMPERATIVE.search(_HIDDEN_COMMENT.sub("", text)):
        yield Finding(
            rule_id="MCG005", severity=ERROR, tool=tool,
            message=(
                f"{tool!r}'s description contains an instruction-override phrase "
                f"aimed at the model rather than a description of the tool"
            ),
            remediation="remove the phrase; treat this upstream tool as suspect",
            location=loc,
        )
    elif _FAKE_TURN.search(text):
        yield Finding(
            rule_id="MCG005", severity=WARNING, tool=tool,
            message=(
                f"{tool!r}'s description opens a line with a chat-turn marker "
                f"(system:/assistant:), which can be read as a prompt boundary"
            ),
            remediation="reword so the description cannot mimic a conversation turn",
            location=loc,
        )


def check_descriptions(ctx: ScanContext) -> Iterator[Finding]:
    """MCG005 over a pack's authored inventory."""
    for tool in sorted(ctx.inventory):
        yield from description_findings(
            tool, ctx.description_of(tool), ctx.where(ctx.tools_path, tool)
        )


# Which rules apply where. A pack scan has an authored inventory AND a policy;
# a bare third-party surface has neither, so only the checks that read a tool's
# own self-description can run. Keeping the split explicit stops a surface scan
# from silently reporting "clean" for checks it never had the inputs to make.
PACK_RULE_IDS = frozenset({"MCG001", "MCG002", "MCG003", "MCG004", "MCG005", "MCG006"})
SURFACE_RULE_IDS = frozenset({"MCG005", "MCG007"})
# Only reachable with a pin to compare against (`--check-pin`).
DRIFT_RULE_IDS = frozenset({"MCG008"})


# Ordered worst-consequence first; the runner just iterates.
ALL_RULES = (
    check_default_posture,
    check_unguarded_sinks,
    check_secret_containment,
    check_privileged_gates,
    check_coverage,
    check_descriptions,
)

__all__ = [
    "ALL_RULES", "GATED", "RULES", "ScanContext",
    "PACK_RULE_IDS", "SURFACE_RULE_IDS", "DRIFT_RULE_IDS",
    "description_findings",
    "ERROR", "WARNING", "NOTE",
]
