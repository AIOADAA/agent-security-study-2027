"""Compute exact inter-rater agreement (Cohen's kappa) between two blind LLM reviewers."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
LABELS = ("apparently_benign", "review_worthy", "uncertain")


def load_jsonl(path: Path) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        rows[obj["case_id"]] = obj
    return rows


def cohen_kappa(pairs: list[tuple[str, str]], classes: tuple[str, ...]) -> dict:
    n = len(pairs)
    if n == 0:
        return {"n": 0, "p_o": 0.0, "p_e": 0.0, "kappa": 0.0}
    agree = sum(1 for a, b in pairs if a == b)
    p_o = agree / n
    ca = Counter(a for a, _ in pairs)
    cb = Counter(b for _, b in pairs)
    p_e = sum((ca[c] / n) * (cb[c] / n) for c in classes)
    kappa = (p_o - p_e) / (1.0 - p_e) if (1.0 - p_e) > 1e-12 else 1.0
    return {"n": n, "agree": agree, "p_o": round(p_o, 4), "p_e": round(p_e, 4), "kappa": round(kappa, 4)}


def main() -> int:
    a_path = RESULTS / "blind_review_30_gpt62sol.jsonl"
    b_path = RESULTS / "blind_review_30_gpt63astra.jsonl"
    ra = load_jsonl(a_path)
    rb = load_jsonl(b_path)
    common = sorted(set(ra) & set(rb))
    pairs = [(ra[k]["label"], rb[k]["label"]) for k in common]
    bin_pairs = [
        ("review_worthy" if a == "review_worthy" else "other", "review_worthy" if b == "review_worthy" else "other")
        for a, b in pairs
    ]

    tri = cohen_kappa(pairs, LABELS)
    bi = cohen_kappa(bin_pairs, ("review_worthy", "other"))

    matrix = {la: {lb: 0 for lb in LABELS} for la in LABELS}
    disagreements = []
    for k in common:
        la, lb = ra[k]["label"], rb[k]["label"]
        matrix[la][lb] += 1
        if la != lb:
            disagreements.append({
                "case_id": k,
                "gpt62sol": la,
                "gpt63astra": lb,
                "sol_reason": ra[k].get("reason", ""),
                "astra_reason": rb[k].get("reason", ""),
            })

    summary = {
        "schema": "inter-rater-kappa-v1",
        "disclaimer": "LLM-assisted dual-model blind review (gpt-6.2-sol vs gpt-6.3-astra). NOT human ground truth.",
        "n_cases": len(common),
        "gpt62sol_counts": dict(Counter(ra[k]["label"] for k in common)),
        "gpt63astra_counts": dict(Counter(rb[k]["label"] for k in common)),
        "three_class": tri,
        "binary_review_worthy": bi,
        "confusion_matrix": matrix,
        "disagreements": disagreements,
    }
    (RESULTS / "inter_rater_kappa.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "# Dual-Model Blind Review Inter-Rater Agreement (`n=30`)",
        "",
        f"> **Validity Note:** {summary['disclaimer']}",
        "",
        "| Metric | Observed (`p_o`) | Expected (`p_e`) | Cohen's κ | Agreements |",
        "|---|---:|---:|---:|---:|",
        f"| **3-class (`apparently_benign` / `review_worthy` / `uncertain`)** | `{tri['p_o']:.4f}` | `{tri['p_e']:.4f}` | **`{tri['kappa']:.4f}`** | `{tri['agree']}/{tri['n']}` |",
        f"| **Binary (`review_worthy` vs other)** | `{bi['p_o']:.4f}` | `{bi['p_e']:.4f}` | **`{bi['kappa']:.4f}`** | `{bi['agree']}/{bi['n']}` |",
        "",
        "## Label Distributions",
        f"- **`gpt-6.2-sol`:** `{summary['gpt62sol_counts']}`",
        f"- **`gpt-6.3-astra`:** `{summary['gpt63astra_counts']}`",
        "",
        "## 3×3 Confusion Matrix (Rows: `gpt-6.2-sol`, Cols: `gpt-6.3-astra`)",
        "",
        "| `gpt-6.2-sol` \\ `gpt-6.3-astra` | `apparently_benign` | `review_worthy` | `uncertain` |",
        "|---|---:|---:|---:|",
    ]
    for la in LABELS:
        lines.append(f"| `{la}` | {matrix[la]['apparently_benign']} | {matrix[la]['review_worthy']} | {matrix[la]['uncertain']} |")
    lines.extend(["", f"## Disagreements ({len(disagreements)})", ""])
    for d in disagreements:
        lines.append(f"- **`{d['case_id']}`:** `sol={d['gpt62sol']}` vs `astra={d['gpt63astra']}` — {d['sol_reason']} // {d['astra_reason']}")
    (RESULTS / "INTER_RATER_AGREEMENT_30.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"KAPPA_READY n={len(common)} tri_kappa={tri['kappa']} bi_kappa={bi['kappa']} disagree={len(disagreements)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
