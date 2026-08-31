"""Pin a server's tool surface and detect drift — the rug-pull guard.

A rug pull is the attack that a one-shot scan cannot catch by construction. You
review a server, you approve it, and *later* the server changes what a tool's
description tells the model to do. Nothing in the transport changes, no new tool
appears, the pack still lists the same names — and the agent starts following
new instructions. Detecting it needs a memory of what you approved, which is
what a pin file is.

The hash construction is deliberately **borrowed, not invented**:
`policy/bundle.py` already canonicalises and hashes policy for signing, and the
project has exactly one rule about that (`don't add a second signing scheme;
extend this one`). So a pin hashes through `bundle.canonical_bytes` /
`bundle.hash_payload`, byte-for-byte the same way a signed bundle does. A pin is
not signed today — it is a local record, not a distributed artifact — but when
it needs to be, it slots into the existing envelope rather than a parallel one.

What is hashed per tool: **name, description, and annotations**. That is exactly
the material a rug pull mutates and the material the model reads. Input schemas
are excluded on purpose: they churn for benign reasons (a new optional filter),
and a scanner that cries drift on every upstream release gets ignored before it
ever catches the real thing.

Severity follows *who benefits from the change*:

  * a **changed description** on a pinned tool is the rug-pull signature — error;
  * an **annotation that got safer** (a write now claiming `readOnlyHint`) is the
    deceptive direction — error;
  * a **new tool** is unreviewed surface, but a default-deny pack already blocks
    it, so it is a warning, not a crisis;
  * a **removed tool** is a note.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_gateway.core.errors import GatewayError
from mcp_gateway.policy.bundle import hash_payload
from mcp_gateway.scan.discover import ToolSpec
from mcp_gateway.scan.model import ERROR, NOTE, WARNING, Finding, Location

PIN_FORMAT = 1


class PinError(GatewayError):
    """The pin file is missing or malformed — never treated as 'no drift'."""


def _tool_payload(spec: ToolSpec) -> dict[str, Any]:
    """The material a rug pull would change; schemas deliberately excluded."""
    return {
        "name": spec.name,
        "description": spec.description,
        "annotations": dict(spec.annotations),
    }


@dataclass(frozen=True, slots=True)
class Pin:
    source: str
    created: str
    content_hash: str
    tools: dict[str, str]                     # tool name -> per-tool hash
    descriptions: dict[str, str]              # name -> description, for a useful diff

    def to_dict(self) -> dict[str, Any]:
        return {
            "pin_format": PIN_FORMAT,
            "source": self.source,
            "created": self.created,
            "content_hash": self.content_hash,
            "tools": self.tools,
            "descriptions": self.descriptions,
        }


def build_pin(specs: list[ToolSpec], *, source: str) -> Pin:
    """Record the surface as it is right now."""
    if not specs:
        raise PinError("refusing to pin an empty tool surface")
    tools = {s.name: hash_payload(_tool_payload(s)) for s in specs}
    return Pin(
        source=source,
        created=datetime.now(UTC).isoformat(timespec="seconds"),
        # One hash over the whole surface, so a single comparison answers
        # "did anything at all change?" before any per-tool work.
        content_hash=hash_payload(tools),
        tools=tools,
        descriptions={s.name: s.description for s in specs},
    )


def write_pin(pin: Pin, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(pin.to_dict(), indent=2, sort_keys=True) + "\n",
                 encoding="utf-8")
    return p


def read_pin(path: str | Path) -> Pin:
    """Load a pin, failing closed: a broken pin is not 'nothing changed'."""
    p = Path(path)
    if not p.is_file():
        raise PinError(f"pin file not found: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PinError(f"{p}: unreadable pin file: {exc}") from None
    if not isinstance(doc, dict) or doc.get("pin_format") != PIN_FORMAT:
        raise PinError(f"{p}: not a pin file (pin_format {PIN_FORMAT} expected)")
    tools = doc.get("tools")
    if not isinstance(tools, dict) or not tools:
        raise PinError(f"{p}: pin records no tools")
    return Pin(
        source=str(doc.get("source", "")),
        created=str(doc.get("created", "")),
        content_hash=str(doc.get("content_hash", "")),
        tools={str(k): str(v) for k, v in tools.items()},
        descriptions={str(k): str(v)
                      for k, v in (doc.get("descriptions") or {}).items()},
    )


def _annotation_got_safer(before: str, after: str) -> bool:
    """Did the tool start claiming to be *less* dangerous than it was?"""
    return ("readOnlyHint': True" in after and "readOnlyHint': True" not in before) or (
        "destructiveHint': False" in after and "destructiveHint': False" not in before
    )


def check_drift(pin: Pin, specs: list[ToolSpec], *, location: Location) -> list[Finding]:
    """Compare a live surface against what was approved."""
    current = {s.name: s for s in specs}
    current_hashes = {name: hash_payload(_tool_payload(s)) for name, s in current.items()}

    # Cheap path: one comparison settles the common case.
    if hash_payload(current_hashes) == pin.content_hash:
        return []

    findings: list[Finding] = []

    for name, pinned_hash in sorted(pin.tools.items()):
        if name not in current:
            findings.append(Finding(
                rule_id="MCG008", severity=NOTE, tool=name,
                message=f"{name!r} was pinned but the server no longer exposes it",
                remediation="re-pin once you have confirmed the removal is expected",
                location=location,
            ))
            continue
        if current_hashes[name] == pinned_hash:
            continue

        spec = current[name]
        before = pin.descriptions.get(name, "")
        annotations_changed = _annotation_got_safer(before, str(spec.annotations))
        if spec.description != before:
            findings.append(Finding(
                rule_id="MCG008", severity=ERROR, tool=name,
                message=(
                    f"{name!r}'s description changed since it was pinned — this is the "
                    f"rug-pull signature: the tool you reviewed is not the tool the "
                    f"model is now being told about"
                ),
                remediation=(
                    "diff the description, re-review the tool, and only then re-pin; "
                    "do not re-pin to make the finding go away"
                ),
                location=location,
            ))
        else:
            findings.append(Finding(
                rule_id="MCG008",
                severity=ERROR if annotations_changed else WARNING,
                tool=name,
                message=(
                    f"{name!r}'s metadata changed since it was pinned"
                    + (" and it now claims to be safer than before"
                       if annotations_changed else "")
                ),
                remediation="re-review the tool before re-pinning",
                location=location,
            ))

    for name in sorted(set(current) - set(pin.tools)):
        findings.append(Finding(
            rule_id="MCG008", severity=WARNING, tool=name,
            message=(
                f"{name!r} is new since the pin — the server grew a capability nobody "
                f"has reviewed"
            ),
            remediation=(
                "classify it and add a rule; a default-deny pack blocks it meanwhile"
            ),
            location=location,
        ))
    return findings


__all__ = [
    "PIN_FORMAT", "Pin", "PinError",
    "build_pin", "write_pin", "read_pin", "check_drift",
]
