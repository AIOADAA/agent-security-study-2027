"""Wave 5 Dual-Key Adversarial Code Audit Runner (Oracle).

Hunter: gpt-6.3-astra (CHONNAM_API_KEY)
Verifier: gpt-6.2-sol (CHONNAM_API_KEY_2)
Targets (11 files):
  - mcp-guard-action: cli.py, monitor.py, reporters.py
  - safe-game-compressor core: cli.py, discovery.py, engine.py, journal.py, safety.py, webui.py, windows.py
  - holdout100_v24 validator (read-only audit): validate_corpus.py
Uses max_completion_tokens=4096, reasoning_effort="low", max_workers=2.
NEVER prints, logs, or commits API keys.
"""
from __future__ import annotations

import concurrent.futures
import json
import re
import time
from pathlib import Path

import httpx

ENV_FILE = Path("/home/ubuntu/doflow-v41/jarvis-core/.env")
API_URL = "https://hello.timelyai.io/api/v2/chat/direct/openai/v1/chat/completions"
TARGET_DIR = Path("/tmp/wave5/targets")
OUT_JSONL = Path("/tmp/wave5/dual_key_audit_wave5_results_20261227.jsonl")
OUT_MD = Path("/tmp/wave5/DUAL_KEY_ADVERSARIAL_AUDIT_WAVE5_20261227.md")

HUNTER_MODEL = "gpt-6.3-astra"
VERIFIER_MODEL = "gpt-6.2-sol"


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def call_model(model: str, api_key: str, system: str, user: str) -> tuple[str, int, int]:
    payload = {
        "model": model,
        "max_completion_tokens": 4096,
        "reasoning_effort": "low",
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    headers = {"Authorization": f"Bearer {api_key}", "content-type": "application/json"}
    last_err = ""
    for attempt in range(3):
        try:
            with httpx.Client(timeout=120, trust_env=False) as client:
                r = client.post(API_URL, headers=headers, json=payload)
            if r.status_code == 402:
                return "ERROR:HTTP_402", 402, 0
            if r.status_code in (429, 500, 502, 503, 504):
                last_err = f"HTTP_{r.status_code}"
                time.sleep(3.0 * (attempt + 1))
                continue
            r.raise_for_status()
            data = r.json()
            text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
            tok = int((data.get("usage") or {}).get("total_tokens", 0) or 0)
            return text, 200, tok
        except Exception as exc:
            last_err = type(exc).__name__
            time.sleep(2.5 * (attempt + 1))
    return f"ERROR:{last_err}", 0, 0


def parse_json_list(raw: str) -> list[dict]:
    m = re.search(r"\[.*\]", raw, re.S)
    if not m:
        return []
    try:
        arr = json.loads(m.group(0))
        return [x for x in arr if isinstance(x, dict)]
    except ValueError:
        return []


def audit_one(path: Path, k1: str, k2: str) -> dict:
    rel = str(path.relative_to(TARGET_DIR)).replace("\\", "/")
    code = path.read_text(encoding="utf-8", errors="replace")[:26000]
    hunter_sys = (
        "You are a senior adversarial security code auditor. Find ONLY real, exploitable, or correctness-breaking "
        "bugs (path traversal, symlink/reparse TOCTOU, command injection, ReDoS, resource exhaustion, fail-open error paths, "
        "hash/manifest bypass, auth/CSRF bypass, journal corruption, Windows/POSIX discrepancies). Ignore style nits. "
        'Return ONLY a JSON array of up to 5 objects: '
        '[{"id":"W5-1","severity":"HIGH|MEDIUM|LOW","line":12,"title":"...","evidence":"...","fix":"..."}] '
        "or [] if no real bugs."
    )
    h_raw, h_status, h_tok = call_model(
        HUNTER_MODEL, k1, hunter_sys, f"File: {rel}\n```python\n{code}\n```"
    )
    if h_status != 200:
        return {"file": rel, "status": h_status, "error": h_raw[:120], "tokens": h_tok, "confirmed": [], "rejected": []}
    candidates = parse_json_list(h_raw)
    if not candidates:
        return {"file": rel, "status": 200, "tokens": h_tok, "confirmed": [], "rejected": []}

    ver_sys = (
        "You are an independent strict code-audit verifier. Given source code and candidate bugs proposed by another "
        "auditor, verify EVERY candidate directly against the exact code lines. Reject speculative, unreachable, or "
        "already-mitigated items. Return ONLY a JSON array matching each candidate id: "
        '[{"id":"W5-1","verdict":"CONFIRM|REJECT","severity":"HIGH|MEDIUM|LOW","reason":"1 concise sentence"}]'
    )
    v_user = (
        f"File: {rel}\nCandidates:\n{json.dumps(candidates, ensure_ascii=False, indent=2)}\n\n"
        f"Source:\n```python\n{code}\n```"
    )
    v_raw, v_status, v_tok = call_model(VERIFIER_MODEL, k2, ver_sys, v_user)
    if v_status != 200:
        return {"file": rel, "status": v_status, "error": v_raw[:120], "tokens": h_tok + v_tok, "confirmed": [], "rejected": []}
    verdicts = {str(v.get("id", "")): v for v in parse_json_list(v_raw)}
    confirmed, rejected = [], []
    for c in candidates:
        cid = str(c.get("id", ""))
        v = verdicts.get(cid, {})
        if str(v.get("verdict", "")).upper() == "CONFIRM":
            confirmed.append({**c, "verifier_severity": v.get("severity", c.get("severity")), "verifier_reason": v.get("reason", "")})
        else:
            rejected.append({**c, "verifier_reason": v.get("reason", "not_confirmed")})
    return {"file": rel, "status": 200, "tokens": h_tok + v_tok, "confirmed": confirmed, "rejected": rejected}


def main() -> int:
    env = load_env()
    k1 = env.get("CHONNAM_API_KEY", "")
    k2 = env.get("CHONNAM_API_KEY_2", "")
    if not k1 or not k2:
        raise SystemExit("Missing Chonnam keys")
    files = sorted(p for p in TARGET_DIR.rglob("*.py") if p.is_file())
    print(f"WAVE5_TARGETS={len(files)}", flush=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        for res in ex.map(lambda p: audit_one(p, k1, k2), files):
            results.append(res)
            print(
                f"  [{res['status']}] {res['file']}: confirmed={len(res['confirmed'])} rejected={len(res['rejected'])} tok={res['tokens']}",
                flush=True,
            )
    OUT_JSONL.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in results) + "\n", encoding="utf-8")
    tot_tok = sum(r["tokens"] for r in results)
    tot_ok = sum(1 for r in results if r["status"] == 200)
    tot_conf = sum(len(r["confirmed"]) for r in results)
    tot_rej = sum(len(r["rejected"]) for r in results)
    highs = sum(1 for r in results for c in r["confirmed"] if str(c.get("verifier_severity", c.get("severity", ""))).upper() == "HIGH")
    meds = sum(1 for r in results for c in r["confirmed"] if str(c.get("verifier_severity", c.get("severity", ""))).upper() == "MEDIUM")
    lows = sum(1 for r in results for c in r["confirmed"] if str(c.get("verifier_severity", c.get("severity", ""))).upper() == "LOW")
    md = [
        "# Dual-Key Adversarial Code Audit — Wave 5 (2026-12-27)",
        "",
        f"- **Hunter:** `{HUNTER_MODEL}` · **Verifier:** `{VERIFIER_MODEL}`",
        f"- **Files audited:** `{len(files)}` (`{tot_ok}/{len(files)}` HTTP 200)",
        f"- **Total tokens:** `{tot_tok:,}`",
        f"- **Confirmed defects:** **`{tot_conf}`** (`{highs}` HIGH, `{meds}` MEDIUM, `{lows}` LOW) · **Rejected:** `{tot_rej}`",
        "",
    ]
    for r in results:
        if not r["confirmed"] and r["status"] == 200:
            continue
        md.append(f"## `{r['file']}` (status={r['status']}, tok={r['tokens']})")
        if r.get("error"):
            md.append(f"- Error: `{r['error']}`")
        for c in r["confirmed"]:
            sev = str(c.get("verifier_severity", c.get("severity", "MEDIUM"))).upper()
            md.append(f"- **[{sev}] L{c.get('line', '?')} {c.get('title', '')}**")
            md.append(f"  - Evidence: {c.get('evidence', '')}")
            md.append(f"  - Verifier: {c.get('verifier_reason', '')}")
            md.append(f"  - Fix: {c.get('fix', '')}")
        md.append("")
    OUT_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"WAVE5_DONE ok={tot_ok}/{len(files)} conf={tot_conf} (H={highs}/M={meds}/L={lows}) rej={tot_rej} tok={tot_tok}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
