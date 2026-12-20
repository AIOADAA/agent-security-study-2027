"""Static-only empirical security study of flagship public AI agent skill & MCP repositories.

Safety boundary:
- Never executes any code, script, installer, or binary from cloned third-party repositories.
- Runs purely static text/AST/config inspection via `skill-audit-guard`.
- Redacts secret-like substrings before writing any audit sample snippet.
"""
from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CORPUS_CACHE = PROJECT_ROOT / "_corpus_cache"
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_DIR = PROJECT_ROOT / "results"
MAX_UNITS_PER_REPO = 400

DEFAULT_SAG_PATH = os.environ.get(
    "SKILL_AUDIT_GUARD_PATH",
    r"C:\Users\dohye\Projects\_github_export\skill-audit-guard",
)
if DEFAULT_SAG_PATH not in sys.path:
    sys.path.insert(0, DEFAULT_SAG_PATH)

import skill_audit_guard as sag  # noqa: E402

REPOS: list[dict[str, Any]] = [
    {"slug": "obra/superpowers", "ecosystem": "claude-agents", "fallback_stars": 341019},
    {"slug": "anthropics/skills", "ecosystem": "anthropic-official", "fallback_stars": 209997},
    {"slug": "modelcontextprotocol/servers", "ecosystem": "mcp-official", "fallback_stars": 93021},
    {"slug": "ComposioHQ/awesome-claude-skills", "ecosystem": "claude-community", "fallback_stars": 81945},
    {"slug": "wshobson/agents", "ecosystem": "multi-agent-plugins", "fallback_stars": 43965},
    {"slug": "github/awesome-copilot", "ecosystem": "copilot-official", "fallback_stars": 42283},
    {"slug": "PatrickJS/awesome-cursorrules", "ecosystem": "cursor-rules", "fallback_stars": 41259},
    {"slug": "openai/skills", "ecosystem": "openai-codex-skills", "fallback_stars": 30522},
]

EXCLUDED_LINK_INDICES = [
    {
        "repo": "VoltAgent/awesome-agent-skills",
        "reason": "Curated Markdown link index only (README.md, 0 inline skill bundles).",
    }
]

# Rules representing policy/allowlist/packaging hygiene rather than standalone exploit/injection signals.
HYGIENE_RULES = frozenset({
    "unregistered-domain",
    "missing-instructions",
    "license-review",
    "missing-license",
    "unreadable-or-unsupported",
    "no-lockfile",
    "external-link-review",
    "missing-version",
    "large-bundle",
})

SECRET_REDACT_RE = re.compile(
    r"(?i)(?:sk-[a-z0-9_\-]{12,}|gh[pousr]_[a-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z\-]{10,}|Bearer\s+[A-Za-z0-9._\-]{16,}|"
    r"(?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?([A-Za-z0-9/+=._\-]{12,})['\"]?)"
)

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", "coverage"}


def sanitize_snippet(text: Any, limit: int = 180) -> str:
    raw = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    raw = re.sub(r"\s+", " ", raw)

    def _mask(match: re.Match[str]) -> str:
        if match.lastindex:
            return match.group(0).replace(match.group(1), "[REDACTED]")
        return "[REDACTED]"

    return SECRET_REDACT_RE.sub(_mask, raw)[:limit]


def read_evidence_line(unit_path: Path, rel_path: str, line_no: int) -> str:
    try:
        target = unit_path if unit_path.is_file() else (unit_path / rel_path)
        if not target.is_file():
            return ""
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        if 1 <= line_no <= len(lines):
            return sanitize_snippet(lines[line_no - 1], 180)
    except Exception:
        pass
    return ""


def fetch_repo_stars(slug: str, fallback: int) -> int:
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{slug}",
            headers={"User-Agent": "agent-security-study-2027/1.0"},
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            return int(payload.get("stargazers_count", fallback))
    except Exception:
        return fallback


def clone_repo(slug: str, dest: Path) -> str:
    if not dest.exists():
        url = f"https://github.com/{slug}.git"
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", url, str(dest)],
            check=True,
            env=env,
            timeout=240,
            capture_output=True,
            text=True,
        )
    return subprocess.check_output(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        text=True,
        timeout=15,
    ).strip()


def _is_skipped(path: Path, repo_root: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.relative_to(repo_root).parts)


def discover_units(repo_dir: Path, slug: str) -> tuple[list[Path], bool]:
    """Discover non-overlapping auditable skill / MCP server / rule units inside a repo."""
    units: list[Path] = []
    seen_dirs: set[Path] = set()

    if slug == "modelcontextprotocol/servers" and (repo_dir / "src").is_dir():
        for child in sorted((repo_dir / "src").iterdir()):
            if child.is_dir() and child.name not in SKIP_DIRS and any(child.iterdir()):
                units.append(child)
                seen_dirs.add(child.resolve())

    if slug == "PatrickJS/awesome-cursorrules":
        for base_name in ("rules", "rules-new"):
            base = repo_dir / base_name
            if not base.is_dir():
                continue
            for child in sorted(base.iterdir()):
                if child.name in SKIP_DIRS:
                    continue
                if child.is_dir():
                    if any(f.suffix in {".cursorrules", ".mdc", ".md"} for f in child.rglob("*") if f.is_file()):
                        units.append(child)
                        seen_dirs.add(child.resolve())
                elif child.is_file() and child.suffix in {".cursorrules", ".mdc"}:
                    units.append(child)

    skill_md_dirs: list[Path] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        if "SKILL.md" in files:
            skill_md_dirs.append(Path(root))
    for d in sorted(skill_md_dirs, key=lambda p: (len(p.parts), str(p))):
        rd = d.resolve()
        if rd == repo_dir.resolve() or any(parent in seen_dirs for parent in rd.parents):
            continue
        if rd not in seen_dirs:
            units.append(d)
            seen_dirs.add(rd)

    if len(units) < 20:
        for base_name in ("plugins", "agents", "skills", "commands", "instructions", "prompts"):
            base = repo_dir / base_name
            if not base.is_dir():
                continue
            for child in sorted(base.iterdir()):
                if child.name in SKIP_DIRS:
                    continue
                rc = child.resolve()
                if child.is_dir() and rc not in seen_dirs and not any(p in seen_dirs for p in rc.parents):
                    units.append(child)
                    seen_dirs.add(rc)
                elif child.is_file() and child.suffix.lower() in {".md", ".json", ".py", ".sh"}:
                    if not any(p in seen_dirs for p in rc.parents):
                        units.append(child)

    unique: list[Path] = []
    seen_u: set[Path] = set()
    for u in units:
        ru = u.resolve()
        if ru not in seen_u:
            seen_u.add(ru)
            unique.append(u)

    capped = False
    if len(unique) > MAX_UNITS_PER_REPO:
        unique = unique[:MAX_UNITS_PER_REPO]
        capped = True
    return unique, capped


def _unit_file_count(unit_path: Path) -> int:
    if unit_path.is_file():
        return 1
    total = 0
    for root, dirs, files in os.walk(unit_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        total += len(files)
    return total


def _audit_unit(unit: Path) -> dict[str, Any]:
    """Run static-only `sag.audit()`. Stage single-file rules cleanly inside a temp dir."""
    if unit.is_dir():
        return sag.audit(unit, (), mode="auto")
    with tempfile.TemporaryDirectory(prefix="sag_unit_") as tmp:
        stage = Path(tmp)
        target_name = "SKILL.md" if unit.suffix.lower() in {".md", ".mdc", ".cursorrules"} else unit.name
        shutil.copy2(unit, stage / target_name)
        return sag.audit(stage, (), mode="auto")


def _rule_standards(rule_id: str) -> list[str]:
    raw = sag.RULE_STANDARDS.get(rule_id)
    if not raw:
        return []
    text = str(raw)
    tags: list[str] = []
    for part in text.split("·"):
        p = part.strip()
        if not p:
            continue
        if p.startswith("OWASP ") and "/" in p:
            for code in p.removeprefix("OWASP ").split("/"):
                tags.append(f"OWASP {code.strip()}")
        else:
            tags.append(p)
    return tags


def _rule_category(rule_id: str) -> str:
    try:
        return str(sag.category(rule_id))
    except Exception:
        return rule_id.split("-", 1)[0].lower() if "-" in rule_id else "general"


def run_study() -> dict[str, Any]:
    CORPUS_CACHE.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    manifest_repos: list[dict[str, Any]] = []
    repo_summaries: list[dict[str, Any]] = []
    global_raw_verdicts = Counter({"PASS": 0, "WARN": 0, "BLOCK": 0})
    global_sec_verdicts = Counter({"PASS": 0, "WARN": 0, "BLOCK": 0})
    global_severities = Counter({"BLOCK": 0, "WARN": 0, "INFO": 0})
    rule_counts = Counter()
    rule_severity: dict[str, str] = {}
    rule_units: dict[str, set[str]] = defaultdict(set)
    rule_repos: dict[str, set[str]] = defaultdict(set)
    standard_counts = Counter()
    audit_samples: list[dict[str, Any]] = []
    sample_seen_per_rule: Counter = Counter()
    total_units = 0
    total_files = 0
    total_errors = 0

    for spec in REPOS:
        slug = spec["slug"]
        dest = CORPUS_CACHE / slug.replace("/", "__")
        print(f"[CLONE/CHECK] {slug} ...")
        sha = clone_repo(slug, dest)
        stars = fetch_repo_stars(slug, spec["fallback_stars"])
        units, capped = discover_units(dest, slug)
        print(f"  -> sha={sha[:10]} stars={stars:,} units={len(units)} capped={capped}")

        raw_v = Counter({"PASS": 0, "WARN": 0, "BLOCK": 0})
        sec_v = Counter({"PASS": 0, "WARN": 0, "BLOCK": 0})
        r_sev = Counter()
        r_rules = Counter()
        r_sec_rules = Counter()
        r_files = 0
        r_findings = 0
        r_sec_findings = 0
        r_errors = 0

        for unit in units:
            rel_unit = unit.relative_to(dest).as_posix()
            unit_key = f"{slug}:{rel_unit}"
            r_files += _unit_file_count(unit)
            try:
                report = _audit_unit(unit)
            except Exception as exc:
                r_errors += 1
                total_errors += 1
                print(f"  [SKIP_ERR] {unit_key}: {type(exc).__name__}: {exc}")
                continue

            verdict = str(report.get("verdict") or "PASS").upper()
            if verdict not in {"PASS", "WARN", "BLOCK"}:
                verdict = "PASS"
            raw_v[verdict] += 1
            global_raw_verdicts[verdict] += 1

            sec_max = "PASS"
            for f in report.get("findings") or []:
                rid = str(f.get("rule") or f.get("rule_id") or "UNKNOWN")
                sev = str(f.get("severity") or f.get("level") or "INFO").upper()
                if sev not in {"BLOCK", "WARN", "INFO"}:
                    sev = "INFO"
                rel_p = str(f.get("path") or rel_unit)
                ln = int(f.get("line") or 0)

                r_findings += 1
                r_sev[sev] += 1
                global_severities[sev] += 1
                r_rules[rid] += 1
                rule_counts[rid] += 1
                rule_severity[rid] = sev
                rule_units[rid].add(unit_key)
                rule_repos[rid].add(slug)
                for st in _rule_standards(rid):
                    standard_counts[st] += 1

                if rid not in HYGIENE_RULES:
                    r_sec_findings += 1
                    r_sec_rules[rid] += 1
                    if sev == "BLOCK":
                        sec_max = "BLOCK"
                    elif sev == "WARN" and sec_max != "BLOCK":
                        sec_max = "WARN"

                    # Collect diverse sanitized security-signal BLOCK samples (max 2 per rule, max 30 total)
                    if sev == "BLOCK" and len(audit_samples) < 30 and sample_seen_per_rule[rid] < 2:
                        snippet = read_evidence_line(unit, rel_p, ln)
                        audit_samples.append({
                            "repo": slug,
                            "unit": rel_unit,
                            "path": rel_p,
                            "line": ln,
                            "rule": rid,
                            "severity": sev,
                            "category": _rule_category(rid),
                            "standards": _rule_standards(rid),
                            "snippet": snippet,
                        })
                        sample_seen_per_rule[rid] += 1

            sec_v[sec_max] += 1
            global_sec_verdicts[sec_max] += 1

        scanned = sum(raw_v.values())
        total_units += scanned
        total_files += r_files
        denom = max(scanned, 1)
        repo_summaries.append({
            "repo": slug,
            "ecosystem": spec["ecosystem"],
            "commit_sha": sha,
            "stars": stars,
            "units_scanned": scanned,
            "units_capped": capped,
            "files_scanned": r_files,
            "scan_errors": r_errors,
            "pass_count": raw_v["PASS"],
            "warn_count": raw_v["WARN"],
            "block_count": raw_v["BLOCK"],
            "pass_rate": round(raw_v["PASS"] / denom * 100, 1),
            "warn_rate": round(raw_v["WARN"] / denom * 100, 1),
            "block_rate": round(raw_v["BLOCK"] / denom * 100, 1),
            "sec_pass_count": sec_v["PASS"],
            "sec_warn_count": sec_v["WARN"],
            "sec_block_count": sec_v["BLOCK"],
            "sec_pass_rate": round(sec_v["PASS"] / denom * 100, 1),
            "sec_warn_rate": round(sec_v["WARN"] / denom * 100, 1),
            "sec_block_rate": round(sec_v["BLOCK"] / denom * 100, 1),
            "total_findings": r_findings,
            "security_findings": r_sec_findings,
            "block_findings": r_sev["BLOCK"],
            "warn_findings": r_sev["WARN"],
            "top_rules": [{"rule": k, "count": cnt} for k, cnt in r_rules.most_common(5)],
            "top_security_rules": [{"rule": k, "count": cnt} for k, cnt in r_sec_rules.most_common(5)],
        })
        manifest_repos.append({
            "repo": slug,
            "ecosystem": spec["ecosystem"],
            "commit_sha": sha,
            "stars": stars,
            "units_discovered": len(units),
            "units_capped_at": MAX_UNITS_PER_REPO if capped else None,
            "files_scanned": r_files,
        })
        print(
            f"  [DONE] {slug}: units={scanned} files={r_files} "
            f"RAW(P={raw_v['PASS']}/W={raw_v['WARN']}/B={raw_v['BLOCK']}) "
            f"SEC(P={sec_v['PASS']}/W={sec_v['WARN']}/B={sec_v['BLOCK']}) "
            f"findings={r_findings} sec={r_sec_findings}"
        )

    combined_stars = sum(r["stars"] for r in repo_summaries)
    denom_all = max(total_units, 1)
    by_rule_rows = [
        {
            "rule": rid,
            "severity": rule_severity.get(rid, "INFO"),
            "category": _rule_category(rid),
            "is_hygiene": rid in HYGIENE_RULES,
            "count": cnt,
            "affected_units": len(rule_units[rid]),
            "affected_repos": len(rule_repos[rid]),
            "standards": "; ".join(_rule_standards(rid)),
        }
        for rid, cnt in rule_counts.most_common()
    ]
    by_standard_rows = [{"standard": st, "count": cnt} for st, cnt in standard_counts.most_common()]
    total_sec_findings = sum(r["count"] for r in by_rule_rows if not r["is_hygiene"])
    total_hygiene_findings = sum(r["count"] for r in by_rule_rows if r["is_hygiene"])

    manifest = {
        "study": "State of AI Agent & MCP Ecosystem Security 2027",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scanner": f"skill-audit-guard v{sag.__version__}",
        "rules_count": len(sag.RULE_GUIDANCE),
        "mode": "static-only, isolated, non-executing",
        "max_units_per_repo": MAX_UNITS_PER_REPO,
        "hygiene_rules_excluded_in_sec_view": sorted(HYGIENE_RULES),
        "excluded_link_indices": EXCLUDED_LINK_INDICES,
        "repositories": manifest_repos,
    }
    summary = {
        "study": "State of AI Agent & MCP Ecosystem Security 2027",
        "author": "Dohyeon Kim (김도현) · Department of Information Security, Chosun University",
        "generated_at": manifest["generated_at"],
        "scanner": manifest["scanner"],
        "rules_count": manifest["rules_count"],
        "mode": manifest["mode"],
        "total_repos": len(repo_summaries),
        "combined_stars": combined_stars,
        "total_units": total_units,
        "total_files": total_files,
        "total_findings": int(sum(rule_counts.values())),
        "total_hygiene_findings": total_hygiene_findings,
        "total_security_findings": total_sec_findings,
        "total_errors": total_errors,
        "verdict_counts": dict(global_raw_verdicts),
        "verdict_rates": {
            "PASS": round(global_raw_verdicts["PASS"] / denom_all * 100, 1),
            "WARN": round(global_raw_verdicts["WARN"] / denom_all * 100, 1),
            "BLOCK": round(global_raw_verdicts["BLOCK"] / denom_all * 100, 1),
        },
        "security_verdict_counts": dict(global_sec_verdicts),
        "security_verdict_rates": {
            "PASS": round(global_sec_verdicts["PASS"] / denom_all * 100, 1),
            "WARN": round(global_sec_verdicts["WARN"] / denom_all * 100, 1),
            "BLOCK": round(global_sec_verdicts["BLOCK"] / denom_all * 100, 1),
        },
        "severity_counts": dict(global_severities),
        "excluded_link_indices": EXCLUDED_LINK_INDICES,
        "repositories": repo_summaries,
        "top_rules": by_rule_rows[:25],
        "top_security_rules": [r for r in by_rule_rows if not r["is_hygiene"]][:20],
        "top_standards": by_standard_rows[:20],
    }

    (DATA_DIR / "corpus_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (RESULTS_DIR / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (RESULTS_DIR / "top_findings_audit.json").write_text(json.dumps(audit_samples, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with (RESULTS_DIR / "by_repo.csv").open("w", encoding="utf-8", newline="") as fh:
        cols = [
            "repo", "ecosystem", "commit_sha", "stars", "units_scanned", "units_capped", "files_scanned",
            "pass_count", "warn_count", "block_count", "pass_rate", "warn_rate", "block_rate",
            "sec_pass_count", "sec_warn_count", "sec_block_count", "sec_pass_rate", "sec_warn_rate", "sec_block_rate",
            "total_findings", "security_findings", "block_findings", "warn_findings",
        ]
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for row in repo_summaries:
            w.writerow({k: row[k] for k in cols})

    with (RESULTS_DIR / "by_rule.csv").open("w", encoding="utf-8", newline="") as fh:
        cols = ["rule", "severity", "category", "is_hygiene", "count", "affected_units", "affected_repos", "standards"]
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(by_rule_rows)

    with (RESULTS_DIR / "by_standard.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["standard", "count"])
        w.writeheader()
        w.writerows(by_standard_rows)

    print(
        f"\n[COMPLETE] repos={len(repo_summaries)} stars={combined_stars:,} units={total_units} files={total_files}\n"
        f"  FINDINGS: total={summary['total_findings']} hygiene={total_hygiene_findings} security={total_sec_findings}\n"
        f"  RAW VERDICTS: P={global_raw_verdicts['PASS']} ({summary['verdict_rates']['PASS']}%) "
        f"W={global_raw_verdicts['WARN']} ({summary['verdict_rates']['WARN']}%) "
        f"B={global_raw_verdicts['BLOCK']} ({summary['verdict_rates']['BLOCK']}%)\n"
        f"  SEC VERDICTS: P={global_sec_verdicts['PASS']} ({summary['security_verdict_rates']['PASS']}%) "
        f"W={global_sec_verdicts['WARN']} ({summary['security_verdict_rates']['WARN']}%) "
        f"B={global_sec_verdicts['BLOCK']} ({summary['security_verdict_rates']['BLOCK']}%)"
    )
    return summary


if __name__ == "__main__":
    run_study()
