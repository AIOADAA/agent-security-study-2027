"""Unit tests for scripts/blind_ablation_audit.py."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import blind_ablation_audit as audit  # noqa: E402


def test_build_report_contains_real_deltas_and_validity_warning() -> None:
    ablation = json.loads((ROOT / "results" / "ablation_v430_vs_v440.json").read_text(encoding="utf-8"))
    top_findings = json.loads((ROOT / "results" / "top_findings_audit.json").read_text(encoding="utf-8"))
    s430 = json.loads((ROOT / "results" / "summary_v430.json").read_text(encoding="utf-8"))
    s440 = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))
    policy_rows = audit.build_policy_sensitivity(s430, s440)
    md = audit.build_report(ablation, top_findings, policy_rows)
    assert "cross-file-kill-chain" in md
    assert "45 | 42 | -3" in md
    assert "hardcoded-secret" in md
    assert "99 | 55 | -44" in md
    assert "EXACT MATCH" in md
    assert "Fixed-Version Policy Sensitivity" in md
    assert "829" in md and "208" in md and "199" in md
    assert "Validity Warning" in md
    assert "4/4" not in md or "Population recall" in md


def test_rule_deltas_reconcile_to_exact_minus_44() -> None:
    deltas = audit.compute_rule_deltas(
        ROOT / "results" / "by_rule_v430.csv",
        ROOT / "results" / "by_rule.csv",
    )
    assert sum(row["delta_count"] for row in deltas) == -44
    by_rule = {row["rule"]: row for row in deltas}
    assert by_rule["cross-file-kill-chain"]["delta_count"] == -3
    assert by_rule["ssrf-internal-network"]["v430_severity"] == "BLOCK"
    assert by_rule["ssrf-internal-network"]["v440_severity"] == "WARN"


def test_repro_manifest_sha256_and_delta() -> None:
    import verify_repro_manifest as vm

    errors = vm.verify_manifest()
    assert errors == []


def test_export_blind_jsonl_strips_verdict_and_severity(tmp_path: Path) -> None:
    sample = [
        {
            "repo": "example/repo",
            "unit": "skills/demo",
            "path": "a.py",
            "line": 12,
            "rule": "hardcoded-secret",
            "severity": "BLOCK",
            "category": "credential",
            "standards": ["CWE-798"],
            "snippet": "x = 'demo'",
        }
    ]
    out = tmp_path / "blind.jsonl"
    n = audit.export_blind_jsonl(sample, out)
    assert n == 1
    row = json.loads(out.read_text(encoding="utf-8").strip())
    assert row["case_id"] == "BLIND-001"
    for forbidden in ("severity", "rule", "verdict", "standards", "category"):
        assert forbidden not in row
