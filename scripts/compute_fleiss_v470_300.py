"""Compute exact Fleiss' kappa (3 raters), pairwise Cohen's kappa, majority consensus,
Wilson 95% CIs, and v4.6.0 -> v4.7.0 precision lift for blind_review_v470_300 (900 judgments).
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
sys.path.insert(0, str(ROOT / "scripts"))

from compute_fleiss_100 import LABELS, cohen_kappa, fleiss_kappa, load_jsonl, majority_label, wilson_ci  # noqa: E402


def main() -> int:
    key_data = json.loads((RESULTS / "blind_review_v470_300_key.json").read_text(encoding="utf-8"))
    key_map = key_data["items"]
    raters = {
        "gpt-6.3-astra": load_jsonl(RESULTS / "blind_review_v470_300_gpt63astra.jsonl"),
        "gpt-6.2-sol": load_jsonl(RESULTS / "blind_review_v470_300_gpt62sol.jsonl"),
        "gpt-6.1-terra": load_jsonl(RESULTS / "blind_review_v470_300_gpt61terra.jsonl"),
    }
    names = list(raters.keys())
    common = sorted(set(key_map) & set.intersection(*(set(r.keys()) for r in raters.values())))
    if not common:
        raise SystemExit("No overlapping case_ids across all 3 raters")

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

    repo_table = []
    for repo in sorted(by_repo):
        c = by_repo[repo]
        tot = sum(c.values())
        ci = wilson_ci(c["review_worthy"], tot)
        repo_table.append({
            "repo": repo,
            "n": tot,
            "review_worthy": c["review_worthy"],
            "apparently_benign": c["apparently_benign"],
            "uncertain": c["uncertain"],
            "no_majority": c["no_majority"],
            "rw_rate": ci["p"],
            "rw_wilson95": [ci["low"], ci["high"]],
        })

    prev_600 = json.loads((RESULTS / "inter_rater_kappa_600.json").read_text(encoding="utf-8"))
    prev_rw = prev_600["consensus_wilson95"]["review_worthy"]["p"]
    new_rw = consensus_cis["review_worthy"]["p"]

    out = {
        "scanner_version": "4.7.0",
        "n_common": len(common),
        "n_clean": n_clean,
        "total_judgments": n_clean * 3,
        "api_error_counts": api_error_counts,
        "unanimous_review_worthy": unanimous_rw,
        "fleiss_kappa_three_class": fleiss_tri,
        "fleiss_kappa_binary_review_worthy": fleiss_bin,
        "pairwise_cohen_kappa": pairwise,
        "per_rater_distribution": per_rater_dist,
        "consensus_wilson95": consensus_cis,
        "precision_comparison_vs_v460_n600": {
            "v460_n600_rw_rate": prev_rw,
            "v470_n300_rw_rate": new_rw,
            "absolute_delta_pp": round(100.0 * (new_rw - prev_rw), 2),
            "relative_lift_pct": round(100.0 * (new_rw - prev_rw) / prev_rw, 1) if prev_rw else None,
        },
        "by_severity": {k: dict(v) for k, v in sorted(by_sev.items())},
        "by_rule": rule_table,
        "by_repo": repo_table,
        "caveat": "LLM-assisted blind proxy triage across 3 frontier models — NOT human ground truth.",
    }
    (RESULTS / "inter_rater_kappa_v470_300.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md = [
        "# Blind 3-Model Inter-Rater Agreement — `skill-audit-guard v4.7.0` Post-Calibration (`n=300`, 900 Judgments)",
        "",
        "> **Caveat:** Strictly blind LLM-assisted proxy triage across `gpt-6.3-astra`, `gpt-6.2-sol`, and `gpt-6.1-terra` — **NOT human ground truth**.",
        "",
        f"- **Sample size:** `n = {n_clean}` clean overlapping cases (`{n_clean * 3}` judgments; API errors: `{api_error_counts}`)",
        f"- **3-class Fleiss' κ:** **`{fleiss_tri['kappa']:.4f}`** (p_bar=`{fleiss_tri['p_bar']:.4f}`, p_e=`{fleiss_tri['p_e']:.4f}`)",
        f"- **Binary `review_worthy` Fleiss' κ:** **`{fleiss_bin['kappa']:.4f}`** (p_bar=`{fleiss_bin['p_bar']:.4f}`, p_e=`{fleiss_bin['p_e']:.4f}`)",
        f"- **Unanimous `review_worthy` (3/3):** `{unanimous_rw}` (`{100*unanimous_rw/n_clean:.1f}%`)",
        f"- **Majority `review_worthy`:** `{maj_counts['review_worthy']}/{n_clean}` = **`{100*new_rw:.1f}%`** (Wilson 95% CI `[{100*consensus_cis['review_worthy']['low']:.1f}%, {100*consensus_cis['review_worthy']['high']:.1f}%]`)",
        f"- **Majority `apparently_benign`:** `{maj_counts['apparently_benign']}/{n_clean}` = **`{100*consensus_cis['apparently_benign']['p']:.1f}%`** (Wilson 95% CI `[{100*consensus_cis['apparently_benign']['low']:.1f}%, {100*consensus_cis['apparently_benign']['high']:.1f}%]`)",
        f"- **vs v4.6.0 `n=600` baseline (`{100*prev_rw:.1f}%`):** `{100*(new_rw - prev_rw):+.2f} pp`",
        "",
        "## Pairwise Cohen's κ",
        "",
        "| Pair | 3-Class κ | Binary `review_worthy` κ |",
        "|---|---:|---:|",
        *[
            f"| {pair} | {v['three_class']['kappa']:.4f} | {v['binary_review_worthy']['kappa']:.4f} |"
            for pair, v in pairwise.items()
        ],
        "",
        "## Breakdown by Repository",
        "",
        "| Repo | n | Review-worthy | Benign | Uncertain | No majority | RW Rate [95% CI] |",
        "|---|---:|---:|---:|---:|---:|---:|",
        *[
            f"| `{r['repo']}` | {r['n']} | {r['review_worthy']} | {r['apparently_benign']} | {r['uncertain']} | {r['no_majority']} | {100*r['rw_rate']:.1f}% [{100*r['rw_wilson95'][0]:.1f}%, {100*r['rw_wilson95'][1]:.1f}%] |"
            for r in repo_table
        ],
        "",
        "## Top Rules (by sample count)",
        "",
        "| Rule | n | Review-worthy | Benign | Uncertain | RW Rate [95% CI] |",
        "|---|---:|---:|---:|---:|---:|",
        *[
            f"| `{r['rule']}` | {r['n']} | {r['review_worthy']} | {r['apparently_benign']} | {r['uncertain']} | {100*r['rw_rate']:.1f}% [{100*r['rw_wilson95'][0]:.1f}%, {100*r['rw_wilson95'][1]:.1f}%] |"
            for r in rule_table[:25]
        ],
    ]
    (RESULTS / "INTER_RATER_AGREEMENT_V470_300.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"COMPUTED_V470_300 n={n_clean} tri_kappa={fleiss_tri['kappa']:.4f} bin_kappa={fleiss_bin['kappa']:.4f} rw={maj_counts['review_worthy']} ({100*new_rw:.1f}%) benign={maj_counts['apparently_benign']} ({100*consensus_cis['apparently_benign']['p']:.1f}%) delta_pp={100*(new_rw - prev_rw):+.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
