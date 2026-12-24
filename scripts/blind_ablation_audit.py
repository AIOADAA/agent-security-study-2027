"""Generate transparent case-level ablation diffs and blind review JSONL exports.

Directly addresses peer-review Objection #04: aggregate count drops cannot prove
removed alerts were false positives. This script prints every rule-level delta,
checks retained true-positive controls, and exports a verdict-stripped JSONL file
so an external reviewer can inspect findings without confirmation bias.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"


def load_rule_csv(path: Path) -> dict[str, dict[str, str]]:
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8-sig", newline="") as fp:
        rows = list(csv.DictReader(fp))
    out: dict[str, dict[str, str]] = {}
    for row in rows:
        key = row.get("rule") or row.get("rule_id") or ""
        if key:
            out[key] = row
    return out


def compute_rule_deltas(v430_csv: Path, v440_csv: Path) -> list[dict]:
    """Reconcile every rule count or severity change directly from the CSV exports."""
    before = load_rule_csv(v430_csv)
    after = load_rule_csv(v440_csv)
    deltas: list[dict] = []
    for rule in sorted(set(before) | set(after)):
        b = before.get(rule, {})
        a = after.get(rule, {})
        b_cnt = int(b.get("count", 0))
        a_cnt = int(a.get("count", 0))
        b_units = int(b.get("affected_units", 0))
        a_units = int(a.get("affected_units", 0))
        b_sev = b.get("severity", "NONE")
        a_sev = a.get("severity", "NONE")
        if b_cnt != a_cnt or b_sev != a_sev or b_units != a_units:
            deltas.append(
                {
                    "rule": rule,
                    "v430_count": b_cnt,
                    "v440_count": a_cnt,
                    "delta_count": a_cnt - b_cnt,
                    "v430_severity": b_sev,
                    "v440_severity": a_sev,
                    "v430_units": b_units,
                    "v440_units": a_units,
                }
            )
    return deltas


def build_policy_sensitivity(summary_v430: dict, summary_v440: dict) -> list[dict]:
    """Separate policy-preset filtering effects from scanner engine rule changes."""
    return [
        {
            "config": "v4.3.0 default (incl. hygiene)",
            "findings": summary_v430["total_findings"],
            "block_units": summary_v430["verdict_counts"]["BLOCK"],
            "warn_units": summary_v430["verdict_counts"]["WARN"],
            "pass_units": summary_v430["verdict_counts"]["PASS"],
            "block_rate_pct": summary_v430["verdict_rates"]["BLOCK"],
        },
        {
            "config": "v4.3.0 filtered (security-signal only)",
            "findings": summary_v430["total_security_findings"],
            "block_units": summary_v430["security_verdict_counts"]["BLOCK"],
            "warn_units": summary_v430["security_verdict_counts"]["WARN"],
            "pass_units": summary_v430["security_verdict_counts"]["PASS"],
            "block_rate_pct": summary_v430["security_verdict_rates"]["BLOCK"],
        },
        {
            "config": "v4.4.0 default (incl. hygiene)",
            "findings": summary_v440["total_findings"],
            "block_units": summary_v440["verdict_counts"]["BLOCK"],
            "warn_units": summary_v440["verdict_counts"]["WARN"],
            "pass_units": summary_v440["verdict_counts"]["PASS"],
            "block_rate_pct": summary_v440["verdict_rates"]["BLOCK"],
        },
        {
            "config": "v4.4.0 filtered (security-signal only)",
            "findings": summary_v440["total_security_findings"],
            "block_units": summary_v440["security_verdict_counts"]["BLOCK"],
            "warn_units": summary_v440["security_verdict_counts"]["WARN"],
            "pass_units": summary_v440["security_verdict_counts"]["PASS"],
            "block_rate_pct": summary_v440["security_verdict_rates"]["BLOCK"],
        },
    ]


def build_report(
    ablation: dict,
    top_findings: list[dict],
    policy_rows: list[dict] | None = None,
) -> str:
    corpus = ablation["corpus"]
    before = ablation["before_v430"]
    after = ablation["after_v440"]
    deltas = ablation["deltas"]
    rule_deltas = ablation.get("rule_deltas", [])
    delta_sum = sum(rd["delta_count"] for rd in rule_deltas)
    reconciled = delta_sum == deltas["security_findings_delta"]
    lines = [
        "# Case-Level Ablation Diff Report (`v4.3.0` → `v4.4.0`)",
        "",
        f"- **Corpus:** {corpus['repos']} public repos · {corpus['units']} units · {corpus['files']} files",
        f"- **Security-signal findings:** `{before['security_findings']}` → `{after['security_findings']}` (`{deltas['security_findings_delta']:+d}`, `{deltas['security_findings_pct']:+.1f}%`)",
        f"- **Security-signal BLOCK units:** `{before['sec_verdicts']['BLOCK']}` → `{after['sec_verdicts']['BLOCK']}` (`{deltas['sec_block_units_delta']:+d}`, `{deltas['sec_block_units_pct']:+.1f}%`)",
        f"- **Security-signal PASS units:** `{before['sec_verdicts']['PASS']}` → `{after['sec_verdicts']['PASS']}` (`{deltas['sec_pass_units_delta']:+d}`)",
        f"- **Rule-delta reconciliation:** `sum(rule_deltas) = {delta_sum:+d}` vs aggregate `{deltas['security_findings_delta']:+d}` ({'✅ EXACT MATCH' if reconciled else '❌ MISMATCH'})",
        "",
        "> **Validity Warning:** Aggregate reductions cannot prove removed alerts were false positives. Population recall across all unflagged units remains unknown. Use `--blind-export` to generate a verdict-stripped file for independent manual review.",
        "",
        "## Rule-Level Deltas (Full CSV Reconciliation)",
        "",
        "| Rule | v4.3.0 Hits | v4.4.0 Hits | Delta | v4.3.0 Units | v4.4.0 Units | Severity Shift |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for rd in rule_deltas:
        sev = (
            rd["v430_severity"]
            if rd["v430_severity"] == rd["v440_severity"]
            else f"{rd['v430_severity']} → {rd['v440_severity']}"
        )
        lines.append(
            f"| `{rd['rule']}` | {rd['v430_count']} | {rd['v440_count']} | "
            f"{rd['delta_count']:+d} | {rd['v430_units']} | {rd['v440_units']} | {sev} |"
        )
    lines.append(
        f"| **Total** | — | — | **{delta_sum:+d}** | — | — | Reconciled against `by_rule_v430.csv` & `by_rule.csv` |"
    )

    if policy_rows:
        lines.extend([
            "",
            "## Fixed-Version Policy Sensitivity (Policy Filtering vs Engine Changes)",
            "",
            "Separates the effect of excluding hygiene rules (`unregistered-domain`, `license-review`) on a **fixed** scanner version from the `v4.3.0 → v4.4.0` engine changes.",
            "",
            "| Configuration | Findings | BLOCK Units | WARN Units | PASS Units | BLOCK Rate |",
            "|---|---:|---:|---:|---:|---:|",
        ])
        for row in policy_rows:
            lines.append(
                f"| {row['config']} | {row['findings']:,} | {row['block_units']:,} | "
                f"{row['warn_units']:,} | {row['pass_units']:,} | {row['block_rate_pct']:.1f}% |"
            )

    lines.extend([
        "",
        "## Retained Known Controls (Must Remain BLOCK)",
        "",
        "| Control Case | Retained BLOCK |",
        "|---|---|",
    ])
    for tp in ablation.get("true_positive_retention", []):
        lines.append(f"| {tp['check']} | {'✅ True' if tp['retained_block'] else '❌ False'} |")

    lines.extend([
        "",
        f"## Manual Audit Pool (`top_findings_audit.json`, `{len(top_findings)}` sampled records)",
        "",
        "Review these records **blind** (without displaying scanner severity/verdict) before claiming precision or false-positive rates.",
        "",
    ])
    return "\n".join(lines) + "\n"


def export_blind_jsonl(top_findings: list[dict], out_path: Path) -> int:
    """Strip scanner severity/verdict fields to prevent reviewer anchoring bias."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out_path.open("w", encoding="utf-8") as fp:
        for idx, item in enumerate(top_findings, start=1):
            blind = {
                "case_id": f"BLIND-{idx:03d}",
                "repo": item.get("repo", ""),
                "unit": item.get("unit", ""),
                "path": item.get("path", ""),
                "line": item.get("line"),
                "snippet": item.get("snippet", ""),
                "reviewer_label": "",
                "reviewer_notes": "",
            }
            fp.write(json.dumps(blind, ensure_ascii=False) + "\n")
            count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Build transparent ablation diff report & blind review JSONL.")
    parser.add_argument("--report", type=Path, default=RESULTS_DIR / "CASE_LEVEL_DIFF_REPORT.md")
    parser.add_argument("--blind-export", type=Path, default=None)
    parser.add_argument("--refresh-json", action="store_true", help="Update ablation_v430_vs_v440.json from CSVs and summaries.")
    args = parser.parse_args()

    ablation_path = RESULTS_DIR / "ablation_v430_vs_v440.json"
    ablation = json.loads(ablation_path.read_text(encoding="utf-8"))
    v430_csv = RESULTS_DIR / "by_rule_v430.csv"
    v440_csv = RESULTS_DIR / "by_rule.csv"
    if v430_csv.is_file() and v440_csv.is_file():
        ablation["rule_deltas"] = compute_rule_deltas(v430_csv, v440_csv)

    s430_path = RESULTS_DIR / "summary_v430.json"
    s440_path = RESULTS_DIR / "summary.json"
    policy_rows: list[dict] | None = None
    if s430_path.is_file() and s440_path.is_file():
        s430 = json.loads(s430_path.read_text(encoding="utf-8"))
        s440 = json.loads(s440_path.read_text(encoding="utf-8"))
        policy_rows = build_policy_sensitivity(s430, s440)
        ablation["policy_sensitivity"] = policy_rows

    if args.refresh_json:
        ablation_path.write_text(json.dumps(ablation, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"ABLATION_JSON_UPDATED: {ablation_path}")

    top_path = RESULTS_DIR / "top_findings_audit.json"
    top_findings = json.loads(top_path.read_text(encoding="utf-8")) if top_path.is_file() else []

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(build_report(ablation, top_findings, policy_rows), encoding="utf-8")
    print(f"REPORT_WRITTEN: {args.report}")

    if args.blind_export is not None:
        n = export_blind_jsonl(top_findings, args.blind_export)
        print(f"BLIND_JSONL_WRITTEN: {args.blind_export} ({n} cases, verdicts stripped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
