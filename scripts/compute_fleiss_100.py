"""Compute exact Fleiss' kappa (3 raters), pairwise Cohen's kappa, majority consensus, and Wilson 95% CIs.

Input:
  - results/blind_review_100_key.json
  - results/blind_review_100_gpt63astra.jsonl
  - results/blind_review_100_gpt62sol.jsonl
  - results/blind_review_100_gpt61terra.jsonl

Output:
  - results/inter_rater_kappa_100.json
  - results/INTER_RATER_AGREEMENT_100.md
"""
from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
LABELS = ("apparently_benign", "review_worthy", "uncertain")
Z95 = 1.959963984540054


def load_jsonl(path: Path) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        rows[obj["case_id"]] = obj
    return rows


def wilson_ci(successes: int, total: int, z: float = Z95) -> dict[str, float]:
    if total <= 0:
        return {"p": 0.0, "low": 0.0, "high": 0.0}
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return {"p": round(p, 4), "low": round(max(0.0, center - half), 4), "high": round(min(1.0, center + half), 4)}


def cohen_kappa(pairs: list[tuple[str, str]], classes: tuple[str, ...]) -> dict:
    n = len(pairs)
    if n == 0:
        return {"n": 0, "agree": 0, "p_o": 0.0, "p_e": 0.0, "kappa": 0.0}
    agree = sum(1 for a, b in pairs if a == b)
    p_o = agree / n
    ca = Counter(a for a, _ in pairs)
    cb = Counter(b for _, b in pairs)
    p_e = sum((ca[c] / n) * (cb[c] / n) for c in classes)
    kappa = (p_o - p_e) / (1.0 - p_e) if (1.0 - p_e) > 1e-12 else 1.0
    return {"n": n, "agree": agree, "p_o": round(p_o, 4), "p_e": round(p_e, 4), "kappa": round(kappa, 4)}


def fleiss_kappa(items_ratings: list[list[str]], classes: tuple[str, ...]) -> dict:
    """Exact Fleiss' kappa for N items rated by k fixed raters over given classes."""
    n = len(items_ratings)
    if n == 0:
        return {"n": 0, "k": 0, "p_bar": 0.0, "p_e": 0.0, "kappa": 0.0}
    k = len(items_ratings[0])
    if k < 2:
        return {"n": n, "k": k, "p_bar": 1.0, "p_e": 1.0, "kappa": 1.0}
    totals = Counter()
    p_i_sum = 0.0
    for row in items_ratings:
        counts = Counter(row)
        for c in classes:
            totals[c] += counts[c]
        p_i = (sum(counts[c] * counts[c] for c in classes) - k) / (k * (k - 1))
        p_i_sum += p_i
    p_bar = p_i_sum / n
    denom = n * k
    p_e = sum((totals[c] / denom) ** 2 for c in classes)
    kappa = (p_bar - p_e) / (1.0 - p_e) if (1.0 - p_e) > 1e-12 else 1.0
    return {"n": n, "k": k, "p_bar": round(p_bar, 4), "p_e": round(p_e, 4), "kappa": round(kappa, 4)}


def majority_label(labels: list[str]) -> str:
    counts = Counter(labels).most_common()
    if len(counts) == 1 or counts[0][1] > counts[1][1]:
        return counts[0][0]
    return "no_majority"


def main() -> int:
    key_data = json.loads((RESULTS / "blind_review_100_key.json").read_text(encoding="utf-8"))
    key_map = {r["case_id"]: r for r in key_data["cases"]}
    raters = {
        "gpt-6.3-astra": load_jsonl(RESULTS / "blind_review_100_gpt63astra.jsonl"),
        "gpt-6.2-sol": load_jsonl(RESULTS / "blind_review_100_gpt62sol.jsonl"),
        "gpt-6.1-terra": load_jsonl(RESULTS / "blind_review_100_gpt61terra.jsonl"),
    }
    names = list(raters.keys())
    common = sorted(set(key_map) & set.intersection(*(set(r.keys()) for r in raters.values())))
    if not common:
        raise SystemExit("No overlapping case_ids across all 3 raters")

    tri_rows = [[raters[n][cid]["label"] for n in names] for cid in common]
    bin_rows = [["review_worthy" if lbl == "review_worthy" else "other" for lbl in row] for row in tri_rows]

    fleiss_tri = fleiss_kappa(tri_rows, LABELS)
    fleiss_bin = fleiss_kappa(bin_rows, ("review_worthy", "other"))

    pairwise: dict[str, dict] = {}
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            pairs = [(raters[a][cid]["label"], raters[b][cid]["label"]) for cid in common]
            bpairs = [
                ("review_worthy" if x == "review_worthy" else "other", "review_worthy" if y == "review_worthy" else "other")
                for x, y in pairs
            ]
            pairwise[f"{a} vs {b}"] = {
                "three_class": cohen_kappa(pairs, LABELS),
                "binary_review_worthy": cohen_kappa(bpairs, ("review_worthy", "other")),
            }

    consensus_counts: Counter = Counter()
    unanimous = 0
    by_sev: dict[str, Counter] = defaultdict(Counter)
    by_repo: dict[str, Counter] = defaultdict(Counter)
    by_rule: dict[str, Counter] = defaultdict(Counter)
    disagreements = []

    for cid, row in zip(common, tri_rows):
        maj = majority_label(row)
        consensus_counts[maj] += 1
        meta = key_map[cid]
        by_sev[meta["severity"]][maj] += 1
        by_repo[meta["repo"]][maj] += 1
        by_rule[meta["rule"]][maj] += 1
        if len(set(row)) == 1:
            unanimous += 1
        else:
            disagreements.append({
                "case_id": cid,
                "repo": meta["repo"],
                "rule": meta["rule"],
                "severity": meta["severity"],
                "votes": dict(zip(names, row)),
                "majority": maj,
            })

    n = len(common)
    rw_n = consensus_counts["review_worthy"]
    ab_n = consensus_counts["apparently_benign"]
    rw_ci = wilson_ci(rw_n, n)
    ab_ci = wilson_ci(ab_n, n)
    blk_total = sum(by_sev["BLOCK"].values())
    blk_rw_ci = wilson_ci(by_sev["BLOCK"]["review_worthy"], blk_total)
    wrn_total = sum(by_sev["WARN"].values())
    wrn_rw_ci = wilson_ci(by_sev["WARN"]["review_worthy"], wrn_total)

    summary = {
        "schema": "inter-rater-fleiss-100-v1",
        "disclaimer": (
            "LLM-assisted 3-model blind review (gpt-6.3-astra, gpt-6.2-sol, gpt-6.1-terra) "
            "over stratified static findings. NOT human ground truth."
        ),
        "scanner": key_data["scanner"],
        "seed": key_data["seed"],
        "n_cases": n,
        "unanimous_count": unanimous,
        "rater_counts": {rn: dict(Counter(raters[rn][c]["label"] for c in common)) for rn in names},
        "majority_counts": dict(consensus_counts),
        "wilson_95ci": {
            "overall_review_worthy": rw_ci,
            "overall_apparently_benign": ab_ci,
            "block_review_worthy": blk_rw_ci,
            "warn_review_worthy": wrn_rw_ci,
        },
        "fleiss_three_class": fleiss_tri,
        "fleiss_binary_review_worthy": fleiss_bin,
        "pairwise_cohen": pairwise,
        "by_severity": {k: dict(v) for k, v in sorted(by_sev.items())},
        "by_repo": {k: dict(v) for k, v in sorted(by_repo.items())},
        "by_rule": {k: dict(v) for k, v in sorted(by_rule.items())},
        "disagreement_count": len(disagreements),
    }
    (RESULTS / "inter_rater_kappa_100.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# 3-Model Stratified Blind Review Inter-Rater Agreement (`n=100`)",
        "",
        f"> **Validity Note:** {summary['disclaimer']}",
        f"> **Scanner:** `{key_data['scanner']}` · **Seed:** `{key_data['seed']}` · **Repos:** `{len(by_repo)}/8` · **Distinct Rules:** `{len(by_rule)}`",
        "",
        "## Fleiss' κ (All 3 Independent Models)",
        "",
        "| Metric | Observed (`p̄`) | Expected (`p_e`) | Fleiss' κ | Unanimous |",
        "|---|---:|---:|---:|---:|",
        f"| **3-class (`apparently_benign` / `review_worthy` / `uncertain`)** | `{fleiss_tri['p_bar']:.4f}` | `{fleiss_tri['p_e']:.4f}` | **`{fleiss_tri['kappa']:.4f}`** | `{unanimous}/{n}` |",
        f"| **Binary (`review_worthy` vs other)** | `{fleiss_bin['p_bar']:.4f}` | `{fleiss_bin['p_e']:.4f}` | **`{fleiss_bin['kappa']:.4f}`** | — |",
        "",
        "## Pairwise Cohen's κ",
        "",
        "| Pair | 3-Class κ | 3-Class Agree | Binary κ | Binary Agree |",
        "|---|---:|---:|---:|---:|",
    ]
    for label, vals in pairwise.items():
        t3, tb = vals["three_class"], vals["binary_review_worthy"]
        lines.append(f"| `{label}` | **`{t3['kappa']:.4f}`** | `{t3['agree']}/{t3['n']}` | **`{tb['kappa']:.4f}`** | `{tb['agree']}/{tb['n']}` |")

    lines.extend([
        "",
        "## Majority Consensus & Wilson 95% Confidence Intervals",
        "",
        "| Slice | Count | Rate | Wilson 95% CI |",
        "|---|---:|---:|---:|",
        f"| Overall `review_worthy` | `{rw_n}/{n}` | `{rw_ci['p']*100:.1f}%` | `[{rw_ci['low']*100:.1f}%, {rw_ci['high']*100:.1f}%]` |",
        f"| Overall `apparently_benign` | `{ab_n}/{n}` | `{ab_ci['p']*100:.1f}%` | `[{ab_ci['low']*100:.1f}%, {ab_ci['high']*100:.1f}%]` |",
        f"| `BLOCK` findings → `review_worthy` | `{by_sev['BLOCK']['review_worthy']}/{blk_total}` | `{blk_rw_ci['p']*100:.1f}%` | `[{blk_rw_ci['low']*100:.1f}%, {blk_rw_ci['high']*100:.1f}%]` |",
        f"| `WARN` findings → `review_worthy` | `{by_sev['WARN']['review_worthy']}/{wrn_total}` | `{wrn_rw_ci['p']*100:.1f}%` | `[{wrn_rw_ci['low']*100:.1f}%, {wrn_rw_ci['high']*100:.1f}%]` |",
        "",
        "## By Repository (Majority Vote)",
        "",
        "| Repository | `review_worthy` | `apparently_benign` | `uncertain` | `no_majority` |",
        "|---|---:|---:|---:|---:|",
    ])
    for repo, cnts in sorted(by_repo.items()):
        lines.append(f"| `{repo}` | {cnts['review_worthy']} | {cnts['apparently_benign']} | {cnts['uncertain']} | {cnts['no_majority']} |")

    lines.extend(["", "## Per-Rater Label Distributions", ""])
    for rn in names:
        lines.append(f"- **`{rn}`:** `{summary['rater_counts'][rn]}`")

    (RESULTS / "INTER_RATER_AGREEMENT_100.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"FLEISS_100_READY n={n} tri_fleiss={fleiss_tri['kappa']} bin_fleiss={fleiss_bin['kappa']} unanimous={unanimous}/{n} rw={rw_n}/{n} ab={ab_n}/{n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
