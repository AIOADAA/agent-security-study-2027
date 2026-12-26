"""Verify a static source release, then replay its controlled quantitative claims."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "MANIFEST_SHA256.json"
REQUIRED = frozenset("""
LICENSE README.md pyproject.toml wheel_backend.py
raw_e2e_bench/__init__.py raw_e2e_bench/corpus.py raw_e2e_bench/generate.py
raw_e2e_bench/adapters.py raw_e2e_bench/metrics.py raw_e2e_bench/e2e_runner.py
raw_e2e_bench/fixtures_e2e_60.jsonl raw_e2e_bench/fixtures_sha256.json
artifact_eval/__init__.py artifact_eval/ARTIFACT_APPENDIX.md artifact_eval/context.json
artifact_eval/reference_results.json artifact_eval/claims.py artifact_eval/verify_bundle.py
artifact_eval/reproduce_all.sh artifact_eval/Dockerfile.repro
tests/__init__.py tests/test_adapters.py tests/test_corpus.py tests/test_metrics.py
tests/test_release.py tests/test_runner.py
""".split())


def read_file(path: Path) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 2_097_152:
        raise ValueError("non-regular or oversized bundle member")
    with path.open("rb") as src:
        data = src.read(2_097_153)
    if len(data) != info.st_size:
        raise ValueError("changed file size")
    return data


def inventory(root: Path) -> dict[str, str]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("invalid release root")
    result = {}

    def walk(folder: Path) -> None:
        with os.scandir(folder) as entries:
            for entry in entries:
                path = Path(entry.path)
                key = path.relative_to(root).as_posix()
                if entry.is_symlink():
                    raise ValueError("symlink in release")
                if entry.is_dir(follow_symlinks=False):
                    if folder.name == "__pycache__" or (entry.name != "__pycache__"
                            and key not in {"raw_e2e_bench", "artifact_eval", "tests"}):
                        raise ValueError("unexpected directory")
                    walk(path)
                elif not entry.is_file(follow_symlinks=False):
                    raise ValueError("special file in release")
                elif folder.name == "__pycache__":
                    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\.[a-z0-9_-]+(?:\.opt-\d+)?\.pyc", entry.name):
                        raise ValueError("unexpected cache member")
                elif key != MANIFEST:
                    if key not in REQUIRED:
                        raise ValueError("unlisted member")
                    result[key] = hashlib.sha256(read_file(path)).hexdigest()

    walk(root)
    if set(result) != REQUIRED:
        raise ValueError("incomplete release")
    return result


def manifest_bytes(root: Path) -> bytes:
    payload = {"schema": "release-sha256/v1", "algorithm": "sha256", "files": inventory(root)}
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def verify_integrity(root: Path) -> int:
    # Reconstruct canonical bytes from a closed inventory. Paths supplied by the
    # manifest never reach the filesystem, even when the manifest is malformed.
    expected = manifest_bytes(root)
    if read_file(root / MANIFEST) != expected:
        raise ValueError("SHA-256 inventory mismatch")
    return len(REQUIRED)


def verify_claims(root: Path) -> dict:
    from artifact_eval.claims import check_markdown, context, measured
    from raw_e2e_bench.adapters import literal, structural
    from raw_e2e_bench.corpus import load_verified, strict_json
    from raw_e2e_bench.e2e_runner import compare, report_bytes

    ae = root / "artifact_eval"
    rows = load_verified(root / "raw_e2e_bench")
    report = compare(rows, literal, structural, ("literal", "structural"))
    if report_bytes(report) != read_file(ae / "reference_results.json"):
        raise ValueError("reference report differs from raw replay")
    status = context(strict_json(read_file(ae / "context.json")))
    table = measured(report)
    check_markdown(read_file(root / "README.md").decode(), {"results": table})
    check_markdown(read_file(ae / "ARTIFACT_APPENDIX.md").decode(),
                   {"results": table, "context": status})
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--checksums-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        n = verify_integrity(ROOT)
    except (ValueError, OSError) as exc:
        print(f"FAIL  integrity ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(f"PASS  SHA-256 inventory ({n} files)")
    if args.checksums_only:
        return 0
    try:
        sys.path.insert(0, str(ROOT))
        report = verify_claims(ROOT)
        print(f"PASS  fixture manifest + regeneration ({report['case_count']} cases)")
        print("PASS  reference replay + README + appendix + context arithmetic")
        return 0
    except (ValueError, TypeError, OSError, LookupError, ArithmeticError, AttributeError,
            ImportError, SyntaxError, RecursionError) as exc:
        print(f"FAIL  claims or replay ({type(exc).__name__})", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
