"""Get a tool surface out of a server we ship no pack for.

Two sources, and the difference between them is a security decision the caller
has to make consciously:

  * **A manifest file** (`--manifest`) is inert. Someone exported `tools/list`
    once, or the server publishes its tool table; we parse JSON/YAML and nothing
    executes. This is the safe default and the one CI should use.
  * **A live server** (`--server -- npx -y whatever`) means *running the thing
    you are trying to assess*. A server that is malicious enough to poison its
    tool descriptions is malicious enough to do something worse at startup, and
    scanning is exactly when you do not yet trust it. We still support it —
    a real surface beats a stale export — but it is opt-in, never inferred, it
    runs with a hard timeout, and the process is killed as soon as we have the
    tool list.

The MCP handshake here is deliberately minimal: `initialize`, the initialized
notification, `tools/list`, done. This is a *probe*, not the gateway's transport
— `transports/stdio.py` exists to proxy a live session with full framing and
correlation, and reusing it here would drag session state into a one-shot read.

`ToolSpec.annotations` carries the server's own `readOnlyHint`/`destructiveHint`
claims. They are recorded but never trusted: the MCP specification is explicit
that annotations are hints and a client must not rely on them from an untrusted
server. `classify.py` treats a claim that contradicts the evident behaviour as a
finding rather than as ground truth.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_gateway.core.errors import GatewayError
from mcp_gateway.protocol.mcp import METHOD_INITIALIZE, METHOD_TOOLS_LIST

_PROTOCOL_VERSION = "2025-03-26"
_CLIENT_INFO = {"name": "mcp-gateway-scan", "version": "1"}


class DiscoveryError(GatewayError):
    """The tool surface could not be read — never a partial or empty surface.

    Fail closed: scanning "no tools" would report a clean bill of health for a
    server we simply failed to interrogate.
    """


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """One tool as the server describes itself."""

    name: str
    description: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)
    input_schema: dict[str, Any] = field(default_factory=dict)

    @property
    def read_only_hint(self) -> bool | None:
        return _as_bool(self.annotations.get("readOnlyHint"))

    @property
    def destructive_hint(self) -> bool | None:
        return _as_bool(self.annotations.get("destructiveHint"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "annotations": dict(self.annotations),
        }


def _as_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _tool_from_raw(raw: dict[str, Any]) -> ToolSpec | None:
    name = raw.get("name")
    if not isinstance(name, str) or not name:
        return None
    annotations = raw.get("annotations")
    schema = raw.get("inputSchema") or raw.get("input_schema")
    return ToolSpec(
        name=name,
        description=str(raw.get("description") or ""),
        annotations=annotations if isinstance(annotations, dict) else {},
        input_schema=schema if isinstance(schema, dict) else {},
    )


def _tools_from_document(doc: Any, *, where: str) -> list[ToolSpec]:
    """Accept the shapes a tool table realistically arrives in.

    A raw `tools/list` result, the JSON-RPC envelope around one, a bare list, or
    a mapping of name -> metadata (our own `tools.yaml` shape) all parse, so an
    operator does not have to reshape an export before scanning it.
    """
    if isinstance(doc, dict):
        for key in ("result", "tools"):
            if key in doc:
                return _tools_from_document(doc[key], where=where)
        # Mapping form: {name: {description: ..., annotations: {...}}}
        specs = []
        for name, meta in doc.items():
            if not isinstance(name, str):
                continue
            meta = meta if isinstance(meta, dict) else {}
            specs.append(_tool_from_raw({"name": name, **meta}))
        found = [s for s in specs if s]
        if found:
            return found
        raise DiscoveryError(f"{where}: no tools found in mapping")

    if isinstance(doc, list):
        specs = [_tool_from_raw(item) for item in doc if isinstance(item, dict)]
        found = [s for s in specs if s]
        if not found:
            raise DiscoveryError(f"{where}: no named tools in list")
        return found

    raise DiscoveryError(f"{where}: expected a tools list or mapping")


def discover_from_manifest(path: str | Path) -> list[ToolSpec]:
    """Read a tool surface from a static export. Nothing is executed."""
    p = Path(path)
    if not p.is_file():
        raise DiscoveryError(f"manifest not found: {p}")
    text = p.read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml

            doc = yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 - yaml raises a family of errors
            raise DiscoveryError(f"{p}: not parseable as JSON or YAML: {exc}") from None
    return _tools_from_document(doc, where=str(p))


def discover_from_server(
    command: list[str], *, timeout: float = 20.0, cwd: str | Path | None = None
) -> list[ToolSpec]:
    """Launch an MCP server over stdio and read its `tools/list`.

    THIS EXECUTES `command`. See the module docstring — it is opt-in for a
    reason. The child is terminated as soon as the tool list is in hand, and a
    server that stalls hits `timeout` rather than hanging a pipeline.
    """
    if not command:
        raise DiscoveryError("no server command given")

    try:
        proc = subprocess.Popen(  # noqa: S603 - the operator named this command
            command,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, cwd=str(cwd) if cwd else None,
        )
    except (OSError, ValueError) as exc:
        raise DiscoveryError(f"could not start {command[0]!r}: {exc}") from None

    try:
        return _probe(proc, timeout=timeout)
    finally:
        _terminate(proc)


def _probe(proc: subprocess.Popen, *, timeout: float) -> list[ToolSpec]:
    import queue
    import threading

    lines: queue.Queue[str] = queue.Queue()
    errors: list[str] = []

    def _reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.put(line)

    def _err_reader() -> None:
        # Collected on a thread so a server that dies at startup can explain
        # itself; reading it inline would block on a server that does not.
        if proc.stderr is None:
            return
        for line in proc.stderr:
            errors.append(line.rstrip())

    threading.Thread(target=_reader, daemon=True).start()
    threading.Thread(target=_err_reader, daemon=True).start()

    def _send(payload: dict[str, Any]) -> None:
        assert proc.stdin is not None
        try:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError) as exc:
            raise DiscoveryError(f"server closed its input: {exc}") from None

    def _await(request_id: int) -> dict[str, Any]:
        """Read until the response with this id; ignore unrelated traffic."""
        deadline_msgs = 0
        while deadline_msgs < 50:
            try:
                raw = lines.get(timeout=timeout)
            except queue.Empty:
                tail = " | ".join(errors[-3:])
                raise DiscoveryError(
                    f"no response within {timeout:g}s"
                    + (f"; server stderr: {tail}" if tail else "")
                ) from None
            deadline_msgs += 1
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue  # not JSON-RPC: server noise on stdout
            if isinstance(msg, dict) and msg.get("id") == request_id:
                return msg
        raise DiscoveryError("server never answered the request")

    _send({
        "jsonrpc": "2.0", "id": 1, "method": METHOD_INITIALIZE,
        "params": {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": _CLIENT_INFO,
        },
    })
    init = _await(1)
    if "error" in init:
        raise DiscoveryError(f"initialize failed: {init['error']}")

    _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    _send({"jsonrpc": "2.0", "id": 2, "method": METHOD_TOOLS_LIST, "params": {}})
    listed = _await(2)
    if "error" in listed:
        raise DiscoveryError(f"tools/list failed: {listed['error']}")

    return _tools_from_document(listed.get("result", {}), where="tools/list")


def _terminate(proc: subprocess.Popen) -> None:
    """Stop the probed server; never leave a child behind on a scan."""
    if proc.poll() is not None:
        return
    for closer in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if closer is not None:
                closer.close()
        except (OSError, ValueError):
            pass
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover - stubborn child
        proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=5)


def describe_source(command: list[str] | None, manifest: str | Path | None) -> str:
    if manifest is not None:
        return str(manifest)
    return " ".join(command or []) or "<unknown>"


__all__ = [
    "DiscoveryError", "ToolSpec",
    "discover_from_manifest", "discover_from_server", "describe_source",
]
