"""Compute exact Fleiss' kappa (3 raters), pairwise Cohen's kappa, majority consensus,
Wilson 95% CIs, and per-rule precision table for the n=300 blind review.
"""
from __future__ import annotations

import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
sys.path.insert(0, str(ROOT / "scripts"))

from compute_fleiss_100 import LABELS, cohen_kappa, fleiss_kappa, load_jsonl, majority_label, wilson_ci  # noqa: E402


def main() -> int:
    key_data = json.loads((RESULTS / "blind_review_300_key.json").read_text(encoding="utf-8"))
    key_map = key_data["items"]
    raters = {
        "gpt-6.3-astra": load_jsonl(RESULTS / "blind_review_300_gpt63astra.jsonl"),
        "gpt-6.2-sol": load_jsonl(RESULTS / "blind_review_300_gpt62sol.jsonl"),
        "gpt-6.1-terra": load_jsonl(RESULTS / "blind_review_300_gpt61terra.jsonl"),
    }
    names = list(raters.keys())
    common = sorted(set(key_map) & set.intersection(*(set(r.keys()) for r in raters.values())))
    if not common:
        raise SystemExit("No overlapping case_ids across all 3 raters")

    # Track API errors honestly
    api_error_counts = {
        n: sum(1 for cid in common if str(raters[n][cid].get("reason", "")).startswith("api_error:"))
        for n in names
    }
    clean = [
        cid for cid in common
        if all(not str(raters[n][cid].get("reason", "")).startswith("api_error:") for n in names)
    ]

    tri_rows = [[raters[n][cid]["label"] for n in names] for cid in clean]
    bin_rows = [["review_worthy" if lbl == "review_worthy" else "other" for lbl in row] for row in tri_rows]

    fleiss_tri = fleiss_kappa(tri_rows, LABELS)
    fleiss_bin = fleiss_kappa(bin_rows, ("review_worthy", "other"))

    pairwise: dict[str, dict] = {}
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            pairs = [(raters[a][cid]["label"], raters[b][cid]["label"]) for cid in clean]
            bpairs = [
                ("review_worthy" if x == "review_worthy" else "other", "review_worthy" if y == "review_worthy" else "other")
                for x, y in pairs
            ]
            pairwise[f"{a} vs {b}"] = {
                "three_class": cohen_kappa(pairs, LABELS),
                "binary_review_worthy": cohen_kappa(bpairs, ("review_worthy", "other")),
            }

    maj_counts = Counter()
    by_rule: dict[str, Counter] = defaultdict(Counter)
    by_repo: dict[str, Counter] = defaultdict(Counter)
    by_sev: dict[str, Counter] = defaultdict(Counter)
    unanimous_rw = 0

    for cid, row in zip(clean, tri_rows):
        ml = majority_label(row)
        maj_counts[ml] += 1
        meta = key_map[cid]
        by_rule[meta["rule"]][ml] += 1
        by_repo[meta["repo"]][ml] += 1
        by_sev[meta["severity"]][ml] += 1
        if all(x == "review_worthy" for x in row):
            unanimous_rw += 1

    n_clean = len(clean)
    per_rater_dist = {
        n: dict(Counter(raters[n][cid]["label"] for cid in clean))
        for n in names
    }
    consensus_cis = {
        lbl: {"count": maj_counts[lbl], **wilson_ci(maj_counts[lbl], n_clean)}
        for lbl in (*LABELS, "no_majority")
    }

    rule_table = []
    for rule in sorted(by_rule):
        c = by_rule[rule]
        tot = sum(c.values())
        rw = c["review_worthy"]
        ci = wilson_ci(rw, tot)
        rule_table.append({
            "rule": rule,
            "n": tot,
            "review_worthy": rw,
            "apparently_benign": c["apparently_benign"],
            "uncertain": c["uncertain"],
            "no_majority": c["no_majority"],
            "rw_rate": ci["p"],
            "rw_wilson95": [ci["low"], ci["high"]],
        })
    rule_table.sort(key=lambda r: (-r["n"], -r["rw_rate"], r["rule"]))

    s430 = json.loads((RESULTS / "summary_v430.json").read_text(encoding="utf-8")) if (RESULTS / "summary_v430.json").is_file() else {}
    s440 = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8")) if (RESULTS / "summary.json").is_file() else {}
    s460 = json.loads((RESULTS / "summary_v460.json").read_text(encoding="utf-8")) if (RESULTS / "summary_v460.json").is_file() else {}
    ablation = {
        "v4.3.0": {
            "total_findings": s430.get("total_findings"),
            "security_findings": s430.get("total_security_findings"),
            "security_block_units": (s430.get("security_verdict_counts") or {}).get("BLOCK"),
            "default_pass": (s430.get("verdict_counts") or {}).get("PASS"),
        },
        "v4.4.0": {
            "total_findings": s440.get("total_findings"),
            "security_findings": s440.get("total_security_findings"),
            "security_block_units": (s440.get("security_verdict_counts") or {}).get("BLOCK"),
            "default_pass": (s440.get("verdict_counts") or {}).get("PASS"),
        },
        "v4.6.0": {
            "total_findings": s460.get("total_findings"),
            "security_findings": s460.get("security_findings"),
            "security_block_units": (s460.get("security_only_verdicts") or {}).get("BLOCK"),
            "default_pass": (s460.get("default_verdicts") or {}).get("PASS"),
            "new_v460_rule_hits": s460.get("new_v460_rule_hits"),
        },
    }
    (RESULTS / "ablation_v430_v440_v460.json").write_text(json.dumps(ablation, indent=2) + "\n", encoding="utf-8")
    out = {
        "n_total": len(common),
        "n_clean": n_clean,
        "api_error_counts": api_error_counts,
        "seed": key_data.get("seed"),
        "scanner_version": key_data.get("scanner_version"),
        "total_candidates": key_data.get("total_candidates"),
        "rule_count": key_data.get("rule_count"),
        "unanimous_review_worthy": unanimous_rw,
        "fleiss_three_class": fleiss_tri,
        "fleiss_binary_review_worthy": fleiss_bin,
        "pairwise_cohen": pairwise,
        "per_rater_distribution": per_rater_dist,
        "majority_consensus": consensus_cis,
        "by_severity": {s: dict(by_sev[s]) for s in sorted(by_sev)},
        "by_repo": {r: dict(by_repo[r]) for r in sorted(by_repo)},
        "by_rule": rule_table,
        "longitudinal_ablation": ablation,
        "note": "LLM-assisted blind triage (3 distinct models from one provider family) — NOT human ground-truth labels.",
    }
    (RESULTS / "inter_rater_kappa_300.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")

    # Markdown report
    lines = [
        "# Stratified Blind 3-Model Triage (`n=300`, `900` Judgments, `skill-audit-guard v4.6.0`)",
        "",
        f"> **Honesty Note:** {out['note']}",
        "",
        f"- **Sample:** `n={n_clean}` clean (`{len(common)}` total, API errors={api_error_counts}) stratified from **`{key_data.get('total_candidates')}`** unique non-hygiene security findings across **`{key_data.get('rule_count')}`** rules (`seed={key_data.get('seed')}`).",
        f"- **3-Class Fleiss' κ:** **`{fleiss_tri['kappa']:.4f}`** (`P̄={fleiss_tri['p_bar']:.4f}`, `P_e={fleiss_tri['p_e']:.4f}`)",
        f"- **Binary `review_worthy` Fleiss' κ:** **`{fleiss_bin['kappa']:.4f}`** (`P̄={fleiss_bin['p_bar']:.4f}`, `P_e={fleiss_bin['p_e']:.4f}`)",
        f"- **Unanimous `review_worthy` (3/3 models):** `{unanimous_rw}/{n_clean}` (`{unanimous_rw / n_clean:.1%}`)" if n_clean else "",
        "",
        "## Majority Consensus (Wilson 95% CI)",
        "",
        "| Majority Label | Count | Rate | Wilson 95% CI |",
        "|---|---:|---:|---:|",
    ]
    for lbl in (*LABELS, "no_majority"):
        c = consensus_cis[lbl]
        lines.append(f"| `{lbl}` | {c['count']} | {c['p']:.1%} | `[{c['low']:.3f}, {c['high']:.3f}]` |")

    lines.extend([
        "",
        "## Pairwise Cohen's κ",
        "",
        "| Pair | 3-Class κ (Agree) | Binary `review_worthy` κ (Agree) |",
        "|---|---:|---:|",
    ])
    for pair_name, p in pairwise.items():
        t3, tb = p["three_class"], p["binary_review_worthy"]
        lines.append(f"| `{pair_name}` | `{t3['kappa']:.4f}` ({t3['p_o']:.1%}) | `{tb['kappa']:.4f}` ({tb['p_o']:.1%}) |")

    lines.extend([
        "",
        "## Per-Rule Majority Breakdown (rules with `n >= 5`)",
        "",
        "| Rule | n | `review_worthy` | `apparently_benign` | `uncertain` | `no_majority` | RW Rate (95% CI) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for r in rule_table:
        if r["n"] >= 5:
            lines.append(
                f"| `{r['rule']}` | {r['n']} | {r['review_worthy']} | {r['apparently_benign']} | "
                f"{r['uncertain']} | {r['no_majority']} | {r['rw_rate']:.1%} `[{r['rw_wilson95'][0]:.2f}, {r['rw_wilson95'][1]:.2f}]` |"
            )

    if ablation:
        lines.extend([
            "",
            "## Longitudinal Ablation (`v4.3.0 → v4.4.0 → v4.6.0`, 1,340 units)",
            "",
            "| Version | Total Findings | Security Findings | Security `BLOCK` Units | Default `PASS` |",
            "|---|---:|---:|---:|---:|",
        ])
        for ver in ("v4.3.0", "v4.4.0", "v4.6.0"):
            a = ablation.get(ver, {})
            lines.append(
                f"| `{ver}` | {a.get('total_findings')} | {a.get('security_findings')} | "
                f"{a.get('security_block_units')} | {a.get('default_pass')} |"
            )
        nv = ablation.get("v4.6.0", {}).get("new_v460_rule_hits") or {}
        if nv:
            lines.append(f"\nNew `v4.6.0` rules fired in the wild: `{nv}`")

    (RESULTS / "INTER_RATER_AGREEMENT_300.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"COMPUTED_300: n_clean={n_clean} tri_k={fleiss_tri['kappa']} bin_k={fleiss_bin['kappa']} rw={maj_counts['review_worthy']} benign={maj_counts['apparently_benign']} errors={api_error_counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
