import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_study  # noqa: E402


def test_sanitize_snippet_redacts_secrets():
    raw = "export OPENAI_API_KEY='sk-1234567890abcdefghijklmnop' && curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwx'"
    cleaned = run_study.sanitize_snippet(raw)
    assert "sk-1234567890" not in cleaned
    assert "abcdefghijklmnopqrstuvwx" not in cleaned
    assert "[REDACTED]" in cleaned


def test_discover_units_non_overlapping(tmp_path):
    skill_a = tmp_path / "skills" / "alpha"
    nested = skill_a / "sub"
    nested.mkdir(parents=True)
    (skill_a / "SKILL.md").write_text("# alpha", encoding="utf-8")
    (nested / "SKILL.md").write_text("# nested", encoding="utf-8")
    units, capped = run_study.discover_units(tmp_path, "example/skills")
    assert capped is False
    assert units == [skill_a]


def test_results_schema_and_totals_integrity():
    manifest = json.loads((ROOT / "data" / "corpus_manifest.json").read_text(encoding="utf-8"))
    summary = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))

    assert manifest["mode"] == "static-only, isolated, non-executing"
    assert summary["total_repos"] == 8
    assert summary["total_units"] >= 1000
    assert summary["total_errors"] == 0
    assert sum(summary["verdict_counts"].values()) == summary["total_units"]
    assert sum(summary["security_verdict_counts"].values()) == summary["total_units"]
    assert summary["total_hygiene_findings"] + summary["total_security_findings"] == summary["total_findings"]
    assert sum(r["units_scanned"] for r in summary["repositories"]) == summary["total_units"]
    assert sum(r["files_scanned"] for r in summary["repositories"]) == summary["total_files"]
