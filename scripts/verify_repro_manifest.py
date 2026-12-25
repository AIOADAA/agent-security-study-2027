"""Verify SHA-256 integrity of core study artifacts and exact -44 rule-delta reconciliation."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
CORE_FILES = [
    "results/summary_v430.json",
    "results/summary.json",
    "results/by_rule_v430.csv",
    "results/by_rule.csv",
    "results/ablation_v430_vs_v440.json",
    "results/blind_review_30.jsonl",
]
MANIFEST_PATH = RESULTS / "ARTIFACT_SHA256.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_rule_delta_sum() -> int:
    def load(p: Path) -> dict[str, int]:
        with p.open("r", encoding="utf-8-sig", newline="") as fp:
            return {row["rule"]: int(row["count"]) for row in csv.DictReader(fp) if row.get("rule")}

    b = load(RESULTS / "by_rule_v430.csv")
    a = load(RESULTS / "by_rule.csv")
    return sum(a.get(k, 0) - b.get(k, 0) for k in set(a) | set(b))


def write_manifest() -> dict:
    files = {}
    for rel in CORE_FILES:
        p = ROOT / rel
        files[rel] = {
            "sha256": sha256_file(p),
            "bytes": p.stat().st_size,
        }
    delta_sum = compute_rule_delta_sum()
    payload = {
        "schema": "agent-security-study-2027-artifact-manifest-v1",
        "rule_delta_sum": delta_sum,
        "files": files,
    }
    MANIFEST_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def verify_manifest() -> list[str]:
    errors: list[str] = []
    if not MANIFEST_PATH.is_file():
        return ["Missing results/ARTIFACT_SHA256.json"]
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for rel, meta in manifest["files"].items():
        p = ROOT / rel
        if not p.is_file():
            errors.append(f"MISSING: {rel}")
            continue
        actual = sha256_file(p)
        if actual != meta["sha256"]:
            errors.append(f"HASH_MISMATCH: {rel} expected={meta['sha256']} actual={actual}")
    delta_sum = compute_rule_delta_sum()
    if delta_sum != -44:
        errors.append(f"RULE_DELTA_MISMATCH: expected -44, got {delta_sum}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Write or verify SHA-256 manifest for study artifacts.")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write:
        payload = write_manifest()
        print(f"MANIFEST_WRITTEN: {MANIFEST_PATH} ({len(payload['files'])} files, rule_delta_sum={payload['rule_delta_sum']})")
        return 0
    errors = verify_manifest()
    if errors:
        for err in errors:
            print("ERROR:", err)
        return 1
    print(f"MANIFEST_VERIFIED: {len(CORE_FILES)} files SHA-256 match, rule_delta_sum=-44")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
