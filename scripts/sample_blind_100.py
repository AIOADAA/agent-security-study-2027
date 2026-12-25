"""Deterministically sample n=100 stratified non-hygiene security findings across all 8 cached repos.

Produces:
- results/blind_review_100.jsonl (verdict/rule/severity stripped for blind review)
- results/blind_review_100_key.json (unblinded metadata strictly for post-review aggregation)
"""
from __future__ import annotations

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_study as rs  # noqa: E402

RESULTS = ROOT / "results"
SEED = 20261225
TARGET_N = 100


def read_context_snippet(unit_path: Path, rel_path: str, line_no: int) -> str:
    try:
        target = unit_path if unit_path.is_file() else (unit_path / rel_path)
        if not target.is_file():
            return ""
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        if not lines:
            return ""
        idx = max(0, min(len(lines) - 1, (line_no or 1) - 1))
        lo = max(0, idx - 1)
        hi = min(len(lines), idx + 2)
        chunk = " | ".join(f"L{i+1}: {rs.sanitize_snippet(lines[i], 140)}" for i in range(lo, hi))
        return chunk[:420]
    except Exception:
        return ""


def main() -> int:
    rng = random.Random(SEED)
    by_repo_rule: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    seen_fingerprints: set[tuple[str, str, int, str]] = set()
    total_candidates = 0

    for cfg in rs.REPOS:
        slug = cfg["slug"]
        repo_dir = rs.CORPUS_CACHE / slug.replace("/", "__")
        if not repo_dir.is_dir():
            print(f"SKIP missing cache: {slug}")
            continue
        units, _ = rs.discover_units(repo_dir, slug)
        repo_count = 0
        for unit in units:
            try:
                res = rs._audit_unit(unit)
            except Exception:
                continue
            unit_rel = str(unit.relative_to(repo_dir)).replace("\\", "/")
            for f in res.get("findings", []):
                rule = str(f.get("rule", "")).strip()
                if not rule or rule in rs.HYGIENE_RULES:
                    continue
                sev = str(f.get("severity", "WARN")).upper()
                rel_path = str(f.get("path") or f.get("file") or "").replace("\\", "/")
                line_no = int(f.get("line", 0) or 0)
                fp = (slug, rel_path, line_no, rule)
                if fp in seen_fingerprints:
                    continue
                seen_fingerprints.add(fp)
                snippet = read_context_snippet(unit, rel_path, line_no)
                if not snippet:
                    snippet = rs.sanitize_snippet(f.get("evidence", f.get("message", "")), 220)
                if not snippet:
                    continue
                by_repo_rule[slug][rule].append({
                    "repo": slug,
                    "ecosystem": cfg["ecosystem"],
                    "unit": unit_rel,
                    "path": rel_path,
                    "line": line_no,
                    "rule": rule,
                    "severity": sev,
                    "snippet": snippet,
                })
                repo_count += 1
                total_candidates += 1
        print(f"SCANNED {slug}: {len(units)} units, {repo_count} unique security findings, {len(by_repo_rule[slug])} rules")

    # Round-robin stratified selection across repos and rules so all 8 repos & diverse rules appear
    selected: list[dict] = []
    # First guarantee at least 1 finding per rule globally (up to 40 rules)
    all_rules: dict[str, list[dict]] = defaultdict(list)
    for slug, rmap in by_repo_rule.items():
        for rule, items in rmap.items():
            rng.shuffle(items)
            all_rules[rule].extend(items)
    for rule in sorted(all_rules):
        rng.shuffle(all_rules[rule])

    used_fp: set[tuple[str, str, int, str]] = set()
    def _pick(item: dict) -> bool:
        fp = (item["repo"], item["path"], item["line"], item["rule"])
        if fp in used_fp:
            return False
        used_fp.add(fp)
        selected.append(item)
        return True

    # Phase 1: 1 sample per distinct security rule (breadth)
    for rule in sorted(all_rules, key=lambda r: (-len(all_rules[r]), r)):
        if len(selected) >= TARGET_N:
            break
        for cand in all_rules[rule]:
            if _pick(cand):
                break

    # Phase 2: fill remaining via round-robin across repos (balancing BLOCK and WARN)
    repo_pools: dict[str, list[dict]] = {}
    for slug in sorted(by_repo_rule):
        flat = [it for items in by_repo_rule[slug].values() for it in items]
        blocks = [it for it in flat if it["severity"] == "BLOCK"]
        warns = [it for it in flat if it["severity"] != "BLOCK"]
        rng.shuffle(blocks)
        rng.shuffle(warns)
        interleaved: list[dict] = []
        bi = wi = 0
        while bi < len(blocks) or wi < len(warns):
            if bi < len(blocks):
                interleaved.append(blocks[bi]); bi += 1
            if wi < len(warns):
                interleaved.append(warns[wi]); wi += 1
        repo_pools[slug] = interleaved

    progress = True
    while len(selected) < TARGET_N and progress:
        progress = False
        for slug in sorted(repo_pools):
            if len(selected) >= TARGET_N:
                break
            pool = repo_pools[slug]
            while pool:
                cand = pool.pop(0)
                if _pick(cand):
                    progress = True
                    break

    selected = selected[:TARGET_N]
    rng.shuffle(selected)

    blind_lines: list[str] = []
    key_rows: list[dict] = []
    for idx, item in enumerate(selected, start=1):
        cid = f"B100-{idx:03d}"
        blind_lines.append(json.dumps({
            "case_id": cid,
            "repo": item["repo"],
            "unit": item["unit"],
            "path": item["path"],
            "line": item["line"],
            "snippet": item["snippet"],
        }, ensure_ascii=False))
        key_rows.append({"case_id": cid, **item})

    (RESULTS / "blind_review_100.jsonl").write_text("\n".join(blind_lines) + "\n", encoding="utf-8")
    (RESULTS / "blind_review_100_key.json").write_text(
        json.dumps({
            "schema": "blind-review-100-key-v1",
            "seed": SEED,
            "scanner": f"skill-audit-guard v{rs.sag.__version__}",
            "total_candidates": total_candidates,
            "n_selected": len(key_rows),
            "repo_counts": dict(Counter(r["repo"] for r in key_rows)),
            "severity_counts": dict(Counter(r["severity"] for r in key_rows)),
            "rule_counts": dict(Counter(r["rule"] for r in key_rows).most_common()),
            "cases": key_rows,
        }, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"SAMPLED n={len(key_rows)} from {total_candidates} candidates")
    print("  repos:", dict(Counter(r["repo"] for r in key_rows)))
    print("  severities:", dict(Counter(r["severity"] for r in key_rows)))
    print("  distinct_rules:", len(set(r["rule"] for r in key_rows)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
