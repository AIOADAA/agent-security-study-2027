"""Sample n=300 strictly disjoint non-hygiene security findings from the 8-repo corpus
under skill-audit-guard v4.7.0 (excluding all keys in blind_review_v470_300_key.json).

Combined with blind_review_v470_300.jsonl, produces a disjoint v4.7.0 n=600 stratified sample
for apples-to-apples comparison against v4.6.0 n=600 (3,600 cumulative blind judgments).
"""
from __future__ import annotations

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
sys.path.insert(0, str(ROOT / "scripts"))

import run_study as rs  # noqa: E402
from run_v460_ablation_and_sample300 import read_context_snippet  # noqa: E402

SAG_DIR = Path(r"C:\Users\dohye\Projects\_github_export\skill-audit-guard")
if SAG_DIR.is_dir():
    sys.path.insert(0, str(SAG_DIR))
import skill_audit_guard as sag  # noqa: E402

SEED = 20261229
TARGET_N = 300


def main() -> int:
    print(f"SAG_VERSION={sag.__version__} RULES={len(sag.RULES)}")
    prev_key = json.loads((RESULTS / "blind_review_v470_300_key.json").read_text(encoding="utf-8"))
    excluded = {
        (v["repo"], v["path"], int(v["line"]), v["rule"])
        for v in prev_key["items"].values()
    }
    print(f"EXCLUDED_PREV={len(excluded)}")
    rng = random.Random(SEED)
    by_repo_rule: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    seen = set(excluded)

    for cfg in rs.REPOS:
        slug = cfg["slug"]
        repo_dir = rs.CORPUS_CACHE / slug.replace("/", "__")
        if not repo_dir.is_dir():
            continue
        units, _ = rs.discover_units(repo_dir, slug)
        for unit in units:
            try:
                res = sag.audit(unit)
            except Exception:
                continue
            unit_rel = str(unit.relative_to(repo_dir)).replace("\\", "/")
            for f in res.get("findings", []):
                rule = str(f.get("rule", "")).strip()
                if rule in rs.HYGIENE_RULES:
                    continue
                sev = str(f.get("severity", "WARN")).upper()
                rel_path = str(f.get("path") or f.get("file") or "").replace("\\", "/")
                line_no = int(f.get("line", 0) or 0)
                fp = (slug, rel_path, line_no, rule)
                if fp in seen:
                    continue
                seen.add(fp)
                snippet = read_context_snippet(unit, rel_path, line_no)
                if not snippet:
                    snippet = rs.sanitize_snippet(str(f.get("evidence", f.get("message", ""))), 220)
                if not snippet:
                    continue
                by_repo_rule[slug][rule].append({
                    "repo": slug,
                    "ecosystem": cfg.get("ecosystem", ""),
                    "unit": unit_rel,
                    "path": rel_path,
                    "line": line_no,
                    "rule": rule,
                    "severity": sev,
                    "snippet": snippet,
                })

    buckets = []
    for slug in sorted(by_repo_rule):
        for rule in sorted(by_repo_rule[slug]):
            items = list(by_repo_rule[slug][rule])
            rng.shuffle(items)
            buckets.append((slug, rule, items))
    rng.shuffle(buckets)

    picked = []
    ridx = 0
    while len(picked) < TARGET_N:
        progressed = False
        for _slug, _rule, items in buckets:
            if ridx < len(items):
                picked.append(items[ridx])
                progressed = True
                if len(picked) >= TARGET_N:
                    break
        if not progressed:
            break
        ridx += 1

    rows, items_map = [], {}
    for i, item in enumerate(picked, 1):
        cid = f"V47B-{i:03d}"
        rows.append({
            "case_id": cid, "repo": item["repo"], "unit": item["unit"],
            "path": item["path"], "line": item["line"], "snippet": item["snippet"],
        })
        items_map[cid] = {
            "repo": item["repo"], "ecosystem": item["ecosystem"], "unit": item["unit"],
            "path": item["path"], "line": item["line"], "rule": item["rule"], "severity": item["severity"],
        }

    (RESULTS / "blind_review_v470_300b.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8"
    )
    (RESULTS / "blind_review_v470_300b_key.json").write_text(
        json.dumps({
            "seed": SEED,
            "scanner_version": sag.__version__,
            "n": len(items_map),
            "repo_dist": dict(Counter(v["repo"] for v in items_map.values())),
            "rule_count": len({v["rule"] for v in items_map.values()}),
            "severity_dist": dict(Counter(v["severity"] for v in items_map.values())),
            "items": items_map,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    combined_items = {**prev_key["items"], **items_map}
    (RESULTS / "blind_review_v470_600_key.json").write_text(
        json.dumps({
            "scanner_version": sag.__version__,
            "n": len(combined_items),
            "repo_dist": dict(Counter(v["repo"] for v in combined_items.values())),
            "rule_count": len({v["rule"] for v in combined_items.values()}),
            "severity_dist": dict(Counter(v["severity"] for v in combined_items.values())),
            "items": combined_items,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"V470_300B_SAMPLED={len(picked)} UNIQUE_RULES={len({v['rule'] for v in items_map.values()})} COMBINED_N={len(combined_items)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
