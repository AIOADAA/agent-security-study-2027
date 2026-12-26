"""Re-scan the 8 cached flagship repositories with skill-audit-guard v4.6.0,
compute longitudinal v4.3.0 -> v4.4.0 -> v4.6.0 ablation, and deterministically
sample n=300 stratified non-hygiene security findings for blind 3-model review.
"""
from __future__ import annotations

import csv
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
sys.path.insert(0, str(ROOT / "scripts"))

import run_study as rs  # noqa: E402

SAG_DIR = Path(r"C:\Users\dohye\Projects\_github_export\skill-audit-guard")
if SAG_DIR.is_dir():
    sys.path.insert(0, str(SAG_DIR))
import skill_audit_guard as sag  # noqa: E402

SEED = 20261226
TARGET_N = 300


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
    print(f"SAG_VERSION={sag.__version__} RULES={len(sag.RULE_STANDARDS)}")
    rng = random.Random(SEED)

    total_units = 0
    total_files = 0
    verdicts = Counter()
    sec_verdicts = Counter()
    total_findings = 0
    sec_findings = 0
    hygiene_findings = 0
    rule_counts = Counter()
    rule_block_counts = Counter()
    by_repo_stats: list[dict] = []

    by_repo_rule: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    seen_fp: set[tuple[str, str, int, str]] = set()
    scan_errors = 0

    for cfg in rs.REPOS:
        slug = cfg["slug"]
        repo_dir = rs.CORPUS_CACHE / slug.replace("/", "__")
        if not repo_dir.is_dir():
            print(f"SKIP missing cache: {slug}")
            continue
        units, _truncated = rs.discover_units(repo_dir, slug)
        r_verdicts = Counter()
        r_sec_blocks = 0
        r_files = 0
        r_sec_hits = 0
        r_unique = 0

        for unit in units:
            total_units += 1
            try:
                res = sag.audit(unit)
            except Exception:
                scan_errors += 1
                continue
            r_files += int(res.get("files", 0) or 0)
            total_files += int(res.get("files", 0) or 0)
            verdicts[res["verdict"]] += 1
            r_verdicts[res["verdict"]] += 1

            unit_rel = str(unit.relative_to(repo_dir)).replace("\\", "/")
            has_sec_block = False
            has_sec_warn = False

            for f in res.get("findings", []):
                rule = str(f.get("rule", "")).strip()
                sev = str(f.get("severity", "WARN")).upper()
                total_findings += 1
                rule_counts[rule] += 1
                if sev == "BLOCK":
                    rule_block_counts[rule] += 1
                if rule in rs.HYGIENE_RULES:
                    hygiene_findings += 1
                    continue
                sec_findings += 1
                r_sec_hits += 1
                if sev == "BLOCK":
                    has_sec_block = True
                else:
                    has_sec_warn = True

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
                    "ecosystem": cfg["ecosystem"],
                    "unit": unit_rel,
                    "path": rel_path,
                    "line": line_no,
                    "rule": rule,
                    "severity": sev,
                    "snippet": snippet,
                })
                r_unique += 1

            if has_sec_block:
                sec_verdicts["BLOCK"] += 1
                r_sec_blocks += 1
            elif has_sec_warn:
                sec_verdicts["WARN"] += 1
            else:
                sec_verdicts["PASS"] += 1

        by_repo_stats.append({
            "repo": slug,
            "units": len(units),
            "files": r_files,
            "default_pass": r_verdicts["PASS"],
            "default_warn": r_verdicts["WARN"],
            "default_block": r_verdicts["BLOCK"],
            "security_block_units": r_sec_blocks,
            "security_findings": r_sec_hits,
            "unique_security_findings": r_unique,
        })
        print(f"SCANNED {slug}: units={len(units)} sec_hits={r_sec_hits} unique={r_unique} sec_block_units={r_sec_blocks}")

    v460_summary = {
        "scanner_version": sag.__version__,
        "rules_count": len(sag.RULE_STANDARDS),
        "repos_scanned": len(by_repo_stats),
        "units_scanned": total_units,
        "files_scanned": total_files,
        "scan_errors": scan_errors,
        "total_findings": total_findings,
        "hygiene_findings": hygiene_findings,
        "security_findings": sec_findings,
        "default_verdicts": dict(verdicts),
        "security_only_verdicts": dict(sec_verdicts),
        "new_v460_rule_hits": {
            r: int(rule_counts.get(r, 0))
            for r in ("SAG-TAINT-001", "SAG-TAINT-002", "SAG-TAINT-003", "SR-09")
        },
        "by_repo": by_repo_stats,
    }
    (RESULTS / "summary_v460.json").write_text(json.dumps(v460_summary, indent=2) + "\n", encoding="utf-8")

    with (RESULTS / "by_rule_v460.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rule", "category", "count", "block_count"])
        for rule, cnt in rule_counts.most_common():
            cat = "hygiene" if rule in rs.HYGIENE_RULES else "security"
            w.writerow([rule, cat, cnt, rule_block_counts.get(rule, 0)])

    # Longitudinal comparison table (v4.3.0 vs v4.4.0 vs v4.6.0)
    s430 = json.loads((RESULTS / "summary_v430.json").read_text(encoding="utf-8")) if (RESULTS / "summary_v430.json").is_file() else {}
    s440 = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8")) if (RESULTS / "summary.json").is_file() else {}
    ablation = {
        "v4.3.0": {
            "total_findings": s430.get("total_findings"),
            "security_findings": s430.get("security_findings"),
            "security_block_units": (s430.get("security_only_verdicts") or s430.get("security_verdicts") or {}).get("BLOCK"),
            "default_pass": (s430.get("default_verdicts") or s430.get("verdicts") or {}).get("PASS"),
        },
        "v4.4.0": {
            "total_findings": s440.get("total_findings"),
            "security_findings": s440.get("security_findings"),
            "security_block_units": (s440.get("security_only_verdicts") or s440.get("security_verdicts") or {}).get("BLOCK"),
            "default_pass": (s440.get("default_verdicts") or s440.get("verdicts") or {}).get("PASS"),
        },
        "v4.6.0": {
            "total_findings": total_findings,
            "security_findings": sec_findings,
            "security_block_units": sec_verdicts["BLOCK"],
            "default_pass": verdicts["PASS"],
            "new_v460_rule_hits": v460_summary["new_v460_rule_hits"],
        },
    }
    (RESULTS / "ablation_v430_v440_v460.json").write_text(json.dumps(ablation, indent=2) + "\n", encoding="utf-8")

    # Stratified sample n=300: guarantee coverage across all rules (up to 3 per rule first, then round-robin across repos)
    all_rules: dict[str, list[dict]] = defaultdict(list)
    for slug, rmap in by_repo_rule.items():
        for rule, items in rmap.items():
            rng.shuffle(items)
            all_rules[rule].extend(items)
    for rule in all_rules:
        rng.shuffle(all_rules[rule])

    selected: list[dict] = []
    chosen_fp: set[tuple[str, str, int, str]] = set()

    def _add(item: dict) -> bool:
        fp = (item["repo"], item["path"], item["line"], item["rule"])
        if fp in chosen_fp:
            return False
        chosen_fp.add(fp)
        selected.append(item)
        return True

    # Pass 1: up to 3 samples per rule (prioritize new v4.6.0 rules too)
    for rname in sorted(all_rules, key=lambda r: (0 if r.startswith(("SAG-TAINT", "SR-09")) else 1, r)):
        added = 0
        for item in all_rules[rname]:
            if len(selected) >= TARGET_N:
                break
            if _add(item):
                added += 1
            if added >= 3:
                break

    # Pass 2: round-robin across repos so all 8 flagship repos are proportionally represented
    repo_queues: dict[str, list[dict]] = {}
    for slug in sorted(by_repo_rule):
        pool: list[dict] = []
        for rname, items in by_repo_rule[slug].items():
            for it in items:
                if (it["repo"], it["path"], it["line"], it["rule"]) not in chosen_fp:
                    pool.append(it)
        rng.shuffle(pool)
        repo_queues[slug] = pool

    while len(selected) < TARGET_N:
        progressed = False
        for slug in sorted(repo_queues):
            if len(selected) >= TARGET_N:
                break
            q = repo_queues[slug]
            while q:
                it = q.pop()
                if _add(it):
                    progressed = True
                    break
        if not progressed:
            break

    rng.shuffle(selected)
    blind_rows = []
    key_map = {}
    for idx, item in enumerate(selected, 1):
        cid = f"B300-{idx:03d}"
        blind_rows.append({
            "case_id": cid,
            "repo": item["repo"],
            "unit": item["unit"],
            "path": item["path"],
            "line": item["line"],
            "snippet": item["snippet"],
        })
        key_map[cid] = {
            "repo": item["repo"],
            "ecosystem": item["ecosystem"],
            "unit": item["unit"],
            "path": item["path"],
            "line": item["line"],
            "rule": item["rule"],
            "severity": item["severity"],
        }

    (RESULTS / "blind_review_300.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in blind_rows) + "\n",
        encoding="utf-8",
    )
    (RESULTS / "blind_review_300_key.json").write_text(
        json.dumps(
            {
                "seed": SEED,
                "scanner_version": sag.__version__,
                "total_candidates": len(seen_fp),
                "n": len(blind_rows),
                "repo_dist": dict(Counter(v["repo"] for v in key_map.values())),
                "rule_count": len({v["rule"] for v in key_map.values()}),
                "severity_dist": dict(Counter(v["severity"] for v in key_map.values())),
                "items": key_map,
            },
            indent=2,
            ensure_ascii=False,
        ) + "\n",
        encoding="utf-8",
    )
    print(f"DONE_V460: units={total_units} files={total_files} total={total_findings} sec={sec_findings} sec_block={sec_verdicts['BLOCK']} pass={verdicts['PASS']} new_v460={v460_summary['new_v460_rule_hits']}")
    print(f"SAMPLE_300: n={len(blind_rows)} candidates={len(seen_fp)} rules={len({v['rule'] for v in key_map.values()})} repos={len({v['repo'] for v in key_map.values()})}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
