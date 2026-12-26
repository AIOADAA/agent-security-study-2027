"""Re-scan all 8 cached flagship repositories with skill-audit-guard v4.7.0,
compute 4-release longitudinal ablation (v4.3.0 -> v4.4.0 -> v4.6.0 -> v4.7.0),
and deterministically sample n=300 stratified non-hygiene findings for fresh blind 3-model verification.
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
from run_v460_ablation_and_sample300 import read_context_snippet  # noqa: E402

SAG_DIR = Path(r"C:\Users\dohye\Projects\_github_export\skill-audit-guard")
if SAG_DIR.is_dir():
    sys.path.insert(0, str(SAG_DIR))
import skill_audit_guard as sag  # noqa: E402

SEED = 20261228
TARGET_N = 300


def main() -> int:
    print(f"SAG_VERSION={sag.__version__} RULES={len(sag.RULES)}")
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
            continue
        units, _ = rs.discover_units(repo_dir, slug)
        r_verdicts = Counter()
        r_sec_blocks = 0
        r_files = 0
        r_sec_hits = 0

        for unit in units:
            total_units += 1
            try:
                res = sag.audit(unit)
            except Exception:
                scan_errors += 1
                continue
            r_files += sum(1 for f in unit.rglob("*") if f.is_file())
            total_files += sum(1 for f in unit.rglob("*") if f.is_file())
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
                    "ecosystem": cfg.get("ecosystem", ""),
                    "unit": unit_rel,
                    "path": rel_path,
                    "line": line_no,
                    "rule": rule,
                    "severity": sev,
                    "snippet": snippet,
                })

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
            "verdicts": dict(r_verdicts),
            "security_block_units": r_sec_blocks,
            "security_findings": r_sec_hits,
        })

    summary = {
        "scanner_version": sag.__version__,
        "total_units": total_units,
        "total_files": total_files,
        "scan_errors": scan_errors,
        "total_findings": total_findings,
        "total_hygiene_findings": hygiene_findings,
        "total_security_findings": sec_findings,
        "verdict_counts": dict(verdicts),
        "security_verdict_counts": dict(sec_verdicts),
        "by_repo": by_repo_stats,
    }
    (RESULTS / "summary_v470.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    with (RESULTS / "by_rule_v470.csv").open("w", encoding="utf-8", newline="") as fp:
        w = csv.writer(fp)
        w.writerow(["rule", "count", "block_count", "is_hygiene"])
        for rule, cnt in rule_counts.most_common():
            w.writerow([rule, cnt, rule_block_counts[rule], int(rule in rs.HYGIENE_RULES)])

    # 4-release longitudinal comparison table
    def _extract(d: dict) -> dict:
        v = d.get("verdict_counts") or d.get("default_verdicts") or {}
        sv = d.get("security_verdict_counts") or d.get("security_only_verdicts") or {}
        return {
            "total_findings": d["total_findings"],
            "security_findings": d.get("total_security_findings", d.get("security_findings")),
            "security_block_units": sv["BLOCK"],
            "default_pass": v.get("PASS", 0),
        }

    s430 = json.loads((RESULTS / "summary_v430.json").read_text(encoding="utf-8"))
    s440 = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    s460 = json.loads((RESULTS / "summary_v460.json").read_text(encoding="utf-8"))
    ablation4 = {
        "v4.3.0": _extract(s430),
        "v4.4.0": _extract(s440),
        "v4.6.0": _extract(s460),
        "v4.7.0": _extract(summary),
    }
    (RESULTS / "ablation_v430_v440_v460_v470.json").write_text(json.dumps(ablation4, indent=2) + "\n", encoding="utf-8")

    # Round-robin stratified sample n=300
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

    blind_rows, key_items = [], {}
    for i, item in enumerate(picked, 1):
        cid = f"V47-{i:03d}"
        blind_rows.append({
            "case_id": cid, "repo": item["repo"], "unit": item["unit"],
            "path": item["path"], "line": item["line"], "snippet": item["snippet"],
        })
        key_items[cid] = {
            "repo": item["repo"], "ecosystem": item["ecosystem"], "unit": item["unit"],
            "path": item["path"], "line": item["line"], "rule": item["rule"], "severity": item["severity"],
        }
    (RESULTS / "blind_review_v470_300.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in blind_rows) + "\n", encoding="utf-8"
    )
    (RESULTS / "blind_review_v470_300_key.json").write_text(
        json.dumps({
            "seed": SEED,
            "scanner_version": sag.__version__,
            "n": len(key_items),
            "repo_dist": dict(Counter(v["repo"] for v in key_items.values())),
            "rule_count": len({v["rule"] for v in key_items.values()}),
            "severity_dist": dict(Counter(v["severity"] for v in key_items.values())),
            "items": key_items,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print("ABLATION_4:", json.dumps(ablation4))
    print(f"V470_SAMPLED={len(picked)} UNIQUE_RULES={len({v['rule'] for v in key_items.values()})}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
