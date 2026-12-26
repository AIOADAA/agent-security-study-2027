"""Deterministically sample +300 DISJOINT stratified non-hygiene security findings
from the 8 cached flagship repositories using skill-audit-guard v4.6.0 (c81e2fa),
bringing the blind 3-model empirical sample from n=300 to n=600 (1,800 total judgments).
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

SEED = 20261227
ADD_N = 300


def main() -> int:
    print(f"SAG_VERSION={sag.__version__} RULES={len(sag.RULES)}")
    old_key = json.loads((RESULTS / "blind_review_300_key.json").read_text(encoding="utf-8"))
    old_items = old_key["items"]
    existing_fps = {
        (v["repo"], v["path"].replace("\\", "/"), int(v["line"]), v["rule"])
        for v in old_items.values()
    }
    print(f"EXISTING_N={len(old_items)} UNIQUE_FPS={len(existing_fps)}")

    rng = random.Random(SEED)
    by_repo_rule: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    seen_fp = set(existing_fps)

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
                sev = str(f.get("severity", "WARN")).upper()
                if rule in rs.HYGIENE_RULES:
                    continue
                rel_path = str(f.get("path") or f.get("file") or "").replace("\\", "/")
                line_no = int(f.get("line", 0) or 0)
                fp = (slug, rel_path, line_no, rule)
                if fp in seen_fp:
                    continue
                seen_fp.add(fp)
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

    total_new_candidates = sum(len(v) for rm in by_repo_rule.values() for v in rm.values())
    print(f"NEW_DISJOINT_CANDIDATES={total_new_candidates}")

    # Round-robin stratified selection across (repo, rule) buckets for broad coverage.
    buckets = []
    for slug in sorted(by_repo_rule):
        for rule in sorted(by_repo_rule[slug]):
            items = list(by_repo_rule[slug][rule])
            rng.shuffle(items)
            buckets.append((slug, rule, items))
    rng.shuffle(buckets)

    picked = []
    round_idx = 0
    while len(picked) < ADD_N:
        progressed = False
        for _slug, _rule, items in buckets:
            if round_idx < len(items):
                picked.append(items[round_idx])
                progressed = True
                if len(picked) >= ADD_N:
                    break
        if not progressed:
            break
        round_idx += 1

    print(f"PICKED_DISJOINT={len(picked)}")
    add_blind_path = RESULTS / "blind_review_300b.jsonl"
    add_key_path = RESULTS / "blind_review_300b_key.json"
    full_key_path = RESULTS / "blind_review_600_key.json"
    full_blind_path = RESULTS / "blind_review_600.jsonl"

    blind_rows = []
    add_key_items = {}
    for i, item in enumerate(picked, 1):
        cid = f"B600-{i:03d}"
        blind_rows.append({
            "case_id": cid,
            "repo": item["repo"],
            "unit": item["unit"],
            "path": item["path"],
            "line": item["line"],
            "snippet": item["snippet"],
        })
        add_key_items[cid] = {
            "repo": item["repo"],
            "ecosystem": item["ecosystem"],
            "unit": item["unit"],
            "path": item["path"],
            "line": item["line"],
            "rule": item["rule"],
            "severity": item["severity"],
        }

    add_blind_path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in blind_rows) + "\n", encoding="utf-8")
    add_key_path.write_text(json.dumps({
        "seed": SEED,
        "scanner_version": sag.__version__,
        "total_disjoint_candidates": total_new_candidates,
        "n": len(add_key_items),
        "repo_dist": dict(Counter(v["repo"] for v in add_key_items.values())),
        "rule_count": len({v["rule"] for v in add_key_items.values()}),
        "severity_dist": dict(Counter(v["severity"] for v in add_key_items.values())),
        "items": add_key_items,
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Also emit combined n=600 key and blind JSONL
    combined_items = dict(old_items)
    combined_items.update(add_key_items)
    old_blind_lines = (RESULTS / "blind_review_300.jsonl").read_text(encoding="utf-8").splitlines()
    new_blind_lines = [json.dumps(r, ensure_ascii=False) for r in blind_rows]
    full_blind_path.write_text("\n".join([ln for ln in old_blind_lines if ln.strip()] + new_blind_lines) + "\n", encoding="utf-8")
    full_key_path.write_text(json.dumps({
        "seed_part1": old_key["seed"],
        "seed_part2": SEED,
        "scanner_version": sag.__version__,
        "n": len(combined_items),
        "repo_dist": dict(Counter(v["repo"] for v in combined_items.values())),
        "rule_count": len({v["rule"] for v in combined_items.values()}),
        "severity_dist": dict(Counter(v["severity"] for v in combined_items.values())),
        "items": combined_items,
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"WROTE {add_blind_path.name} ({len(blind_rows)}), COMBINED={len(combined_items)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
