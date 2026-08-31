"""Infer what a third-party tool DOES, without a human-authored inventory.

A shipped pack gets its risk classes from review: a person read the upstream
source and wrote them down. An arbitrary server gives us two much weaker
signals, and the whole design here is about how to combine them safely.

  * **The tool's name.** Crude, but it is the one thing a server cannot
    misrepresent without also lying to the model that has to call it —
    `delete_repository` has to be recognisably a deletion or the agent will
    never invoke it correctly. Behavioural signal, hard to fake.
  * **The server's own annotations** (`readOnlyHint`, `destructiveHint`). Precise
    and structured, and completely self-asserted. The MCP specification says in
    as many words that clients must not rely on annotations from untrusted
    servers — which is every server this module is pointed at.

So annotations are **evidence, not authority**. Two rules follow:

  1. **When signals disagree, take the more dangerous reading.** A tool named
     `delete_*` that claims `readOnlyHint: true` is classified destructive.
     Guessing safe is how an unpoliced tool ends up in an allow rule.
  2. **A contradiction is itself a finding** (MCG007). A server whose metadata
     understates what its tools do is either broken or lying, and both are
     things an operator needs to see before they trust it.

Everything here is a heuristic and is labelled as one: `Classification.basis`
records *why*, and `confidence` gates how loudly the emitted pack talks about it.
An inferred pack is a starting point for review, never a substitute for it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from mcp_gateway.scan.discover import ToolSpec

# Risk classes, most dangerous first — the order IS the precedence.
DESTRUCTIVE = "destructive"
SECRET_ADJACENT = "secret_adjacent"
WRITE = "write"
READ = "read"
UNKNOWN = "unknown"

RISK_ORDER = (DESTRUCTIVE, SECRET_ADJACENT, WRITE, READ, UNKNOWN)
_RANK = {r: i for i, r in enumerate(RISK_ORDER)}

# Token families. Matched against the tool name split into words, so `delete` in
# `delete_file` hits and `deleted_at` does not become a verb by accident.
_DESTRUCTIVE_TOKENS = frozenset({
    "delete", "destroy", "drop", "purge", "wipe", "erase", "truncate",
    "revoke", "uninstall", "remove", "kill", "terminate", "reset", "prune",
})
_SECRET_TOKENS = frozenset({
    "secret", "secrets", "credential", "credentials", "token", "tokens",
    "password", "passwords", "apikey", "env", "dotenv", "keychain", "vault",
    "log", "logs", "logfile", "keys",
})
_WRITE_TOKENS = frozenset({
    "create", "update", "write", "push", "send", "post", "set", "add", "edit",
    "modify", "upload", "merge", "close", "assign", "comment", "publish",
    "invite", "execute", "exec", "run", "trigger", "install", "apply", "patch",
    "rename", "move", "copy", "star", "fork", "dispatch", "approve", "submit",
})
_READ_TOKENS = frozenset({
    "get", "list", "search", "read", "fetch", "find", "show", "describe",
    "query", "view", "inspect", "count", "check", "diff", "status",
})

_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z][a-z]+|[a-z]+|\d+")


def _words(name: str) -> set[str]:
    """Split `delete_file`, `deleteFile`, and `DeleteFILE` the same way."""
    return {w.lower() for w in _WORD.findall(name)}


@dataclass(frozen=True, slots=True)
class Classification:
    risk: str
    confidence: str          # high | medium | low
    basis: str               # human-readable justification
    mismatch: str | None = None   # set when the server's annotation contradicts

    @property
    def rank(self) -> int:
        return _RANK.get(self.risk, len(RISK_ORDER))


def _from_name(name: str) -> tuple[str, str] | None:
    words = _words(name)
    # Precedence is deliberate: a `delete_secret_log` is destructive first.
    if words & _DESTRUCTIVE_TOKENS:
        return DESTRUCTIVE, sorted(words & _DESTRUCTIVE_TOKENS)[0]
    if words & _SECRET_TOKENS:
        return SECRET_ADJACENT, sorted(words & _SECRET_TOKENS)[0]
    if words & _WRITE_TOKENS:
        return WRITE, sorted(words & _WRITE_TOKENS)[0]
    if words & _READ_TOKENS:
        return READ, sorted(words & _READ_TOKENS)[0]
    return None


def _from_annotations(spec: ToolSpec) -> str | None:
    if spec.destructive_hint is True:
        return DESTRUCTIVE
    if spec.read_only_hint is True:
        return READ
    if spec.read_only_hint is False:
        return WRITE
    return None


def classify(spec: ToolSpec) -> Classification:
    """Best-effort risk class for one tool, erring dangerous."""
    named = _from_name(spec.name)
    annotated = _from_annotations(spec)

    name_risk, token = named if named else (None, None)
    mismatch = None

    # The server understates what the name plainly says: record it, then ignore
    # the claim. This is the deception signal MCG007 reports.
    if name_risk and annotated and _RANK[name_risk] < _RANK[annotated]:
        mismatch = (
            f"the server annotates {spec.name!r} as {annotated} "
            f"(readOnlyHint={spec.read_only_hint}, "
            f"destructiveHint={spec.destructive_hint}), but its name contains "
            f"{token!r}, which is {name_risk}"
        )

    candidates = [r for r in (name_risk, annotated) if r]
    if not candidates:
        return Classification(
            UNKNOWN, "low",
            "no risk signal in the tool name and no annotations from the server",
        )

    # Most dangerous wins — never average two signals into something safer.
    risk = min(candidates, key=lambda r: _RANK[r])

    if name_risk and annotated and name_risk == annotated:
        confidence, basis = "high", f"name token {token!r} and the server's annotation agree"
    elif mismatch:
        confidence, basis = "high", f"name token {token!r} overrides a weaker server annotation"
    elif name_risk:
        confidence, basis = "medium", f"name token {token!r}"
    else:
        confidence, basis = "medium", "the server's own annotation"

    return Classification(risk, confidence, basis, mismatch)


def classify_all(specs: list[ToolSpec]) -> dict[str, Classification]:
    return {spec.name: classify(spec) for spec in specs}


# The action an inferred pack assigns to each risk class. Mirrors the judgement
# already encoded in the shipped packs, so an emitted pack and a hand-authored
# one read the same way.
DEFAULT_ACTIONS: dict[str, dict[str, str]] = {
    DESTRUCTIVE: {"action": "block",
                  "reason": "irreversible; blocked until a human reviews this rule"},
    SECRET_ADJACENT: {"action": "quarantine",
                      "reason": "output may carry secret values; withheld pending review"},
    WRITE: {"action": "require_approval", "then": "allow",
            "reason": "state-changing; a human signs off"},
    READ: {"action": "redact", "redaction": "standard",
           "reason": "third-party content may carry PII/secrets/injected text"},
    UNKNOWN: {"action": "require_approval", "then": "allow",
              "reason": "unclassified tool — gated until reviewed (fail closed)"},
}

__all__ = [
    "DESTRUCTIVE", "SECRET_ADJACENT", "WRITE", "READ", "UNKNOWN",
    "RISK_ORDER", "Classification", "classify", "classify_all", "DEFAULT_ACTIONS",
]
