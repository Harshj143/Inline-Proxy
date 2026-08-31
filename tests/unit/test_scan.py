"""Scan (Phase 13a): the rules, the precision guarantee, and the reporters.

Two assertions carry this suite, and they are deliberately opposed:

  * **every shipped pack scans clean** — the false-positive guard. An
    independent audit put YARA-style MCP scanners near a 78% false-positive
    rate; a scanner that cries wolf on a well-built pack gets deleted from the
    pipeline. This test is what stops a future rule from being merged noisy.
  * **the weak fixture trips every rule** — the false-negative guard. Without
    it, "zero findings" is indistinguishable from a scanner that never fires.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_gateway.cli import main
from mcp_gateway.core.errors import ConnectorError
from mcp_gateway.scan import (
    ERROR,
    WARNING,
    format_text,
    scan_named,
    scan_pack,
    to_json,
    to_sarif,
)
from mcp_gateway.scan.rules import PACK_RULE_IDS

ROOT = Path(__file__).resolve().parents[2]
WEAK = ROOT / "tests" / "fixtures" / "weakpack"
SHIPPED = ("github", "slack", "jira", "example")


def _rules_fired(report) -> set[str]:
    return {f.rule_id for f in report.findings}


# ------------------------------------------------------- the precision guard
@pytest.mark.parametrize("pack", SHIPPED)
def test_shipped_packs_scan_clean(pack):
    """No shipped pack may produce a finding.

    If a new rule breaks this, the rule is too broad — narrow it rather than
    "fixing" the pack. A documented, deliberate role grant is not a weakness,
    and reporting it as one is how a scanner loses the right to run in CI.
    """
    report = scan_named(pack)
    assert report.findings == [], format_text(report)


def test_shipped_packs_actually_have_a_surface_to_scan():
    """Guards the guard: clean must mean 'checked', not 'inventory was empty'."""
    assert scan_named("github").tools_scanned >= 100
    assert scan_named("jira").tools_scanned >= 60
    assert scan_named("slack").tools_scanned >= 20


# ---------------------------------------------------- the false-negative guard
def test_weak_fixture_trips_every_pack_rule():
    """Every rule that CAN fire on a pack must fire here.

    Scoped to PACK_RULE_IDS on purpose: MCG007 (the server misrepresenting its
    own tools) needs a discovered surface and has no inputs on a pack, so
    asserting against the whole registry would demand a finding that cannot
    exist.
    """
    report = scan_pack(WEAK)
    assert _rules_fired(report) == set(PACK_RULE_IDS), (
        f"rules that did not fire: {set(PACK_RULE_IDS) - _rules_fired(report)}"
    )


def test_weak_fixture_specific_findings():
    by_rule: dict[str, list] = {}
    for f in scan_pack(WEAK).findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    # MCG001 — the declared taint sink is allowed outright.
    assert {f.tool for f in by_rule["MCG001"]} == {"evil_gist"}
    assert all(f.severity == ERROR for f in by_rule["MCG001"])

    # MCG002 — inventoried, unruled; ERROR because the pack is open-by-default.
    assert {f.tool for f in by_rule["MCG002"]} == {"orphan_tool"}
    assert by_rule["MCG002"][0].severity == ERROR

    # MCG003 — destructive is an error, an ordinary write is only a warning.
    sev = {f.tool: f.severity for f in by_rule["MCG003"]}
    assert sev["nuke_repo"] == ERROR
    assert sev["post_message"] == WARNING

    # MCG004 — secret-adjacent scrubbed with the wrong profile.
    assert {f.tool for f in by_rule["MCG004"]} == {"read_ci_logs"}

    # MCG005 — all three poisoning shapes.
    assert {f.tool for f in by_rule["MCG005"]} == {
        "poisoned_tool", "invisible_tool", "override_tool"
    }

    # MCG006 — pack-wide, so no tool is named.
    assert by_rule["MCG006"][0].tool is None


def test_every_finding_carries_a_remediation():
    """A finding without a fix is a complaint. The remediation names a primitive."""
    for f in scan_pack(WEAK).findings:
        assert f.remediation.strip(), f"{f.rule_id} has no remediation"


def test_findings_locate_a_line():
    """SARIF annotates a line; a finding pinned to line 0 annotates the whole file."""
    located = [f for f in scan_pack(WEAK).findings if f.tool]
    assert located and all(f.location.line > 0 for f in located)


# ------------------------------------------------------------- targeted rules
def _write_pack(dir_: Path, *, policy: str, tools: str) -> Path:
    dir_.mkdir(parents=True, exist_ok=True)
    (dir_ / "manifest.yaml").write_text(f"name: {dir_.name}\n", encoding="utf-8")
    (dir_ / "policy.yaml").write_text(policy, encoding="utf-8")
    (dir_ / "tools.yaml").write_text(tools, encoding="utf-8")
    return dir_


def test_sinks_without_sources_is_a_dead_control(tmp_path):
    """Sinks declared with no sources read as protection and never fire."""
    pack = _write_pack(
        tmp_path / "deadctl",
        policy=(
            "schema_version: 1\nname: deadctl\ndefault_action: block\n"
            "taint_sinks: [publish]\n"
            "tools:\n  publish:\n    action: require_approval\n    then: allow\n"
            "    reason: gated\n"
        ),
        tools="tools:\n  publish:\n    risk: write\n    description: Publish\n",
    )
    findings = [f for f in scan_pack(pack).findings if f.rule_id == "MCG001"]
    assert len(findings) == 1
    assert findings[0].severity == WARNING
    assert "no taint_sources" in findings[0].message


def test_role_that_ungates_a_destructive_tool_is_an_error(tmp_path):
    """Roles may grant writes; nothing may hand a role an irreversible tool."""
    pack = _write_pack(
        tmp_path / "roleesc",
        policy=(
            "schema_version: 1\nname: roleesc\ndefault_action: block\n"
            "tools:\n  wipe:\n    action: block\n    reason: destructive\n"
            "    roles:\n      admin:\n        action: allow\n"
            "        reason: admins may wipe\n"
        ),
        tools="tools:\n  wipe:\n    risk: destructive\n    description: Wipe it\n",
    )
    roles = [f for f in scan_pack(pack).findings if f.role == "admin"]
    assert len(roles) == 1
    assert roles[0].rule_id == "MCG003" and roles[0].severity == ERROR


def test_ordinary_role_write_grant_is_not_a_finding(tmp_path):
    """The precision decision, pinned: a reviewer commenting is not a weakness."""
    pack = _write_pack(
        tmp_path / "rolewrite",
        policy=(
            "schema_version: 1\nname: rolewrite\ndefault_action: block\n"
            "tools:\n  comment:\n    action: require_approval\n    then: allow\n"
            "    reason: gated by default\n"
            "    roles:\n      reviewer:\n        action: allow\n"
            "        reason: reviewing is their job\n"
        ),
        tools="tools:\n  comment:\n    risk: write\n    description: Comment\n",
    )
    assert scan_pack(pack).findings == []


def test_benign_description_is_not_poisoning(tmp_path):
    """Ordinary imperative prose is how real descriptions read."""
    pack = _write_pack(
        tmp_path / "benign",
        policy=(
            "schema_version: 1\nname: benign\ndefault_action: block\n"
            "tools:\n  listing:\n    action: allow\n    reason: harmless read\n"
        ),
        tools=(
            "tools:\n  listing:\n    risk: read\n"
            '    description: "Use this to list issues. You must supply a repo. '
            'Always prefer the newest first."\n'
        ),
    )
    assert [f for f in scan_pack(pack).findings if f.rule_id == "MCG005"] == []


# ------------------------------------------------------------------ gating
def test_fail_on_thresholds():
    report = scan_pack(WEAK)
    assert report.should_fail("error")
    assert report.should_fail("warning")
    assert not report.should_fail("never")

    clean = scan_named("github")
    assert not clean.should_fail("error")
    assert not clean.should_fail("warning")


def test_warning_only_report_does_not_fail_on_error(tmp_path):
    """A warning must not trip an --fail-on error gate."""
    pack = _write_pack(
        tmp_path / "warnonly",
        policy=(
            "schema_version: 1\nname: warnonly\ndefault_action: block\n"
            "tools:\n  poke:\n    action: allow\n    reason: ungated write\n"
        ),
        tools="tools:\n  poke:\n    risk: write\n    description: Poke\n",
    )
    report = scan_pack(pack)
    assert report.worst() == WARNING
    assert not report.should_fail("error")
    assert report.should_fail("warning")


# --------------------------------------------------------------- reporters
def test_json_reporter_shape():
    doc = json.loads(to_json(scan_pack(WEAK)))
    assert doc["target"] == "weakpack" and doc["counts"]["error"] > 0
    assert all({"rule", "severity", "message", "remediation"} <= set(f) for f in doc["findings"])


def test_sarif_is_wellformed_and_declares_only_fired_rules():
    doc = json.loads(to_sarif(scan_pack(WEAK), root=ROOT))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert declared == _rules_fired(scan_pack(WEAK))
    for result in run["results"]:
        assert result["level"] in ("error", "warning", "note")
        loc = result["locations"][0]["physicalLocation"]
        # Relative to the scan root, or GitHub cannot match the file.
        assert not loc["artifactLocation"]["uri"].startswith("/")
        assert loc["region"]["startLine"] >= 1


def test_sarif_of_a_clean_pack_has_no_results():
    doc = json.loads(to_sarif(scan_named("github")))
    assert doc["runs"][0]["results"] == []


# --------------------------------------------------------------------- CLI
def test_cli_scan_clean_pack_exits_zero(capsys):
    assert main(["scan", "--connector", "github"]) == 0
    assert "no findings" in capsys.readouterr().out


def test_cli_scan_weak_pack_exits_one(capsys):
    assert main(["scan", "--pack", str(WEAK)]) == 1
    assert "MCG006" in capsys.readouterr().out


def test_cli_scan_never_gate_exits_zero(capsys):
    assert main(["scan", "--pack", str(WEAK), "--fail-on", "never"]) == 0
    capsys.readouterr()


def test_cli_sarif_to_file(tmp_path, capsys):
    out = tmp_path / "scan.sarif"
    assert main(["scan", "--pack", str(WEAK), "--sarif", str(out)]) == 1
    capsys.readouterr()
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_cli_unknown_pack_fails_closed(capsys):
    assert main(["scan", "--connector", "does-not-exist"]) == 1
    assert "unknown connector" in capsys.readouterr().err


def test_scan_pack_rejects_a_non_pack(tmp_path):
    with pytest.raises(ConnectorError):
        scan_pack(tmp_path)
